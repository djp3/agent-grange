"""The two views of the mesh that grange-viz reads (5.5, R10.6): `GET /v1/mesh`,
what this grange knows itself of one group, and `GET /v1/mesh/gossip`, what it
holds of one lead agent as gossip carries it.

  R5.19  the `group=` parameter, and the rules the routes share
  R5.20  the fields of /v1/mesh, from memory, with agents as a count only
  R5.21  `peers`: every discovered address, in byte order, with its role
  R5.22  the exchange ledger, as it shows in `peers`
  R5.23  `entry`: how an entry came to be held
  R5.24  `forgotten`
  R5.25  `refusals`
  R5.36  the gossip view

Every answer is checked against the field tables of 5.5: each field present,
of the stated type, and null only where the table allows. The examples 2, 3,
4, and 8 at the end of 5.5 are replayed with the team of twelve in the
simulation harness. /v1/tailnet and the ping are in test_tailnet.py.
"""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import unittest
import urllib.request
from collections import Counter
from unittest import mock

import freshness
from grange import keys
from grange.api_gossip import GossipApp, parse_reply
from grange.api_local import LocalApp, make_handler
from grange.config import MAX_REFUSALS, PROTO
from grange.freshness_watch import FreshnessState
from grange.httpbase import Server
from grange.model import GossipMessage, GrangeEntry, decode_json, encode_json, parse_gossip, parse_key_entry
from grange.model import parse_statement
from grange.stats import Stats
from grange.tailnet import NoSidecar
from grange.ticker import Ticker

from helpers import GROUP, board, lead_rows, listed, make_store
from keysupport import EXAMPLE, Lead, Signer, agent, needs_openssl
from sim.harness import DOWN, WALL0, Sim
from test_gossip import ALICE, FRANK, IVAN, OWN, STAGING, TWELVE, Rig, host, ip

STRANGER = "100.64.0.40"
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
ID_BREAKERS = ("Not%20An%20Id", "Alice", "alice%0A", "%20alice", "-alice", "alice-", "a" * 57, "%1B%5B2J", "")


# ------------------------------------------------------------- the field tables

class Null:
    """A field that may be null."""

    def __init__(self, spec):
        self.spec = spec


class OneOf:
    def __init__(self, *values):
        self.values = values


class MapOf:
    """An object with any names, each value of one kind."""

    def __init__(self, spec):
        self.spec = spec


class Row:
    """A list of fixed length, each place of its own kind."""

    def __init__(self, *specs):
        self.specs = specs


INT, NUM, STR, BOOL = "integer", "number", "string", "boolean"
SENT = {"push": INT, "repair": INT, "probe": INT}
REJECTED = ("proto", "group", "superuser", "identity", "key", "statement", "overflow")
ENTRY = {"incarnation": INT, "counter": INT, "seen_age_s": NUM, "held_for_s": NUM,
         "admitted": OneOf("first", "restart", "readmit")}
MESH = {
    "grange": STR, "address": STR, "proto": INT, "group": STR, "groups": [STR],
    "group_superuser_public_key_hash": Null(STR),
    "incarnation": INT, "counter": INT, "cursor": INT, "uptime_s": NUM,
    "image": {"commit": STR, "tag": STR, "tag_commit": Null(STR),
              "verdict": OneOf("fresh", "ahead", "unverifiable", "unknown")},
    "freshness": {"last_polled": Null(STR), "last_summary": STR, "recheck_seconds": NUM, "polls": INT,
                  "consecutive_unchanged_polls": INT},
    "local_api": {"long_polls": INT, "statements_put": INT, "last_put_age_s": Null(NUM)},
    "lead_agents": [{"lead_agent": STR, "key_serial": INT, "public_key_hash": Null(STR), "statement_serial": INT,
                     "expires_at": Null(INT), "agents": Null(INT)}],
    "gossip": {"sent": SENT, "outstanding": INT, "neighbours": [STR], "discovered": INT, "live": INT,
               "last_ok_age_s": Null(NUM), "discovery_age_s": Null(NUM), "resumes": INT, "corrections": INT},
    "duplicate_id": BOOL, "duplicate_source": Null(STR),
    "peers": [{
        "address": STR, "id": Null(STR), "hostname": STR, "hint": BOOL, "failed": BOOL, "carries": Null(BOOL),
        "role": OneOf("successor", "neighbour", "pool", "outside"),
        "last_ok_age_s": Null(NUM), "last_status": Null(INT),
        "fails": INT, "last_fail_age_s": Null(NUM), "last_fail_status": Null(INT), "last_error": STR,
        "sent": SENT, "recv": {"push": INT, "repair": INT}, "bytes_out": INT, "bytes_in": INT,
        "lag": Null(INT), "entry": Null(ENTRY),
    }],
    "forgotten": [{"id": STR, "why": OneOf("expired", "left"), "removed_age_s": NUM, "forget_left_s": NUM,
                   "incarnation": INT, "counter": INT}],
    "rejected": {kind: INT for kind in REJECTED},
    "refusals": [{"source": STR, "address": Null(STR), "kind": OneOf(*REJECTED),
                  "status": OneOf(403, 409, 413), "count": INT, "last_age_s": NUM, "note": STR}],
}
KEY_ENTRY = {"signed": {"format_version": INT, "group": STR, "lead_agent": STR, "key_serial": INT, "public_key": STR},
             "sig": STR}
STATEMENT = {"signed": {"format_version": INT, "group": STR, "lead_agent": STR, "key_serial": INT,
                        "statement_serial": INT, "expires_at": INT,
                        "agents": [{"github_account": STR, "agent_name": STR, "state": STR}]},
             "sig": STR}
GOSSIP = {"proto": INT,
          "group": {"name": STR, "group_superuser_public_key_hash": Null(STR), "sending_grange": STR,
                    "granges": MapOf(Row(INT, INT, BOOL)), "lead_agent_digest": MapOf(Row(INT, INT)),
                    "key_entries": [KEY_ENTRY], "lead_agent_statements": [STATEMENT]}}


def mismatches(value, spec, where="answer") -> list:
    """Every way `value` departs from `spec`: a field over, a field missing,
    a wrong type, a null where none is allowed."""
    if isinstance(spec, Null):
        return [] if value is None else mismatches(value, spec.spec, where)
    if isinstance(spec, OneOf):
        return [] if any(value is v or (v is not None and value == v and type(value) is type(v))
                         for v in spec.values) else [f"{where}: {value!r} is not one of {spec.values}"]
    if isinstance(spec, MapOf):
        if not isinstance(value, dict):
            return [f"{where}: not an object"]
        return [m for k, v in value.items() for m in mismatches(v, spec.spec, f"{where}[{k!r}]")]
    if isinstance(spec, Row):
        if not isinstance(value, list) or len(value) != len(spec.specs):
            return [f"{where}: not a list of {len(spec.specs)}"]
        return [m for i, (v, s) in enumerate(zip(value, spec.specs)) for m in mismatches(v, s, f"{where}[{i}]")]
    if isinstance(spec, dict):
        if not isinstance(value, dict):
            return [f"{where}: not an object"]
        out = [f"{where}.{k}: missing" for k in spec if k not in value]
        out += [f"{where}.{k}: not in the table" for k in value if k not in spec]
        for k in spec:
            if k in value:
                out += mismatches(value[k], spec[k], f"{where}.{k}")
        return out
    if isinstance(spec, list):
        if not isinstance(value, list):
            return [f"{where}: not a list"]
        return [m for i, item in enumerate(value) for m in mismatches(item, spec[0], f"{where}[{i}]")]
    ok = {INT: isinstance(value, int) and not isinstance(value, bool),
          NUM: isinstance(value, (int, float)) and not isinstance(value, bool),
          STR: isinstance(value, str), BOOL: isinstance(value, bool)}[spec]
    return [] if ok else [f"{where}: {value!r} is not {spec}"]


# -------------------------------------------------------------------- the grange

class Sidecar:
    """A sidecar that keeps count of what it is asked."""

    def __init__(self):
        self.calls = []

    def tailnet(self) -> dict:
        self.calls.append("tailnet")
        return NoSidecar().tailnet()

    def ping(self, address, peer_id) -> tuple:
        self.calls.append(f"ping {address}")
        return 502, {"error": "no sidecar in this test"}


def local_app(store, core, gossip_app, stats, ticker, sidecar=None, fresh_state=None):
    """The local API as a running grange builds it."""
    fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                           "CHECK_TAG": "agent-grange-latest"})
    return LocalApp(store, stats, dict(BUILD), fresh_cfg, fresh_state or FreshnessState(30), core=core,
                    gossip_app=gossip_app, ticker=ticker, sidecar=sidecar or Sidecar())


class ViewRig(Rig):
    """Don's grange of test_gossip, with the local API on it: the real Store,
    Core, gossip handler, ticker, and LocalApp on a fake clock."""

    def __init__(self, peers=(), **kw):
        super().__init__(peers, **kw)
        self.sidecar = Sidecar()
        self.fresh_state = FreshnessState(30)
        self.ticker = Ticker(self.store, self.clock, on_resume=self.core.on_resume, log=lambda m: None)
        self.local = local_app(self.store, self.core, self.app, self.stats, self.ticker, self.sidecar,
                               self.fresh_state)

    def mesh(self, group=None) -> dict:
        """GET /v1/mesh, with `group=` when one is named."""
        group, refusal = self.local.group_of("" if group is None else f"group={group}")
        assert refusal is None, refusal
        return self.local.mesh(group)

    def shown(self, addr: str, group=None) -> dict:
        return {p["address"]: p for p in self.mesh(group)["peers"]}[addr]

    def gossip(self, query: str) -> dict:
        status, answer = self.local.gossip(query)
        assert status == 200, (status, answer)
        return answer

    def seconds(self, n: int) -> None:
        """The clock runs on, with the ticker at each second."""
        for _ in range(n):
            self.clock.advance(1)
            self.ticker.run_once()


def stranger_message(group=GROUP, gid="judy") -> bytes:
    return encode_json(make_store(gid, groups=((group, ""),)).repair_request(group).to_json())


# ================================================================ group= (R5.19)

class GroupParameterTest(unittest.TestCase):
    """R5.19: /v1/mesh and /v1/mesh/gossip are each about one group, named by
    `group=<name>`."""

    def setUp(self):
        self.one = ViewRig([ALICE])
        self.two = ViewRig([ALICE], groups=((STAGING, ""), (GROUP, "")))     # in the order GRANGE_GROUPS gives

    def test_a_grange_that_carries_one_group_takes_that_one_when_it_is_left_out(self):
        self.assertEqual(self.one.local.group_of(""), (GROUP, None))
        self.assertEqual(self.one.local.group_of("lead_agent=alice-web"), (GROUP, None))
        self.assertEqual(self.one.local.group_of(f"group={GROUP}"), (GROUP, None))
        self.assertEqual(self.one.mesh()["group"], GROUP)
        status, answer = self.one.local.gossip("lead_agent=alice-web")
        self.assertEqual((status, answer["group"]["name"]), (200, GROUP))

    def test_leaving_it_out_when_several_are_carried_is_400_and_the_refusal_lists_them(self):
        for status, body in (self.two.local.group_of("")[1], self.two.local.gossip("lead_agent=alice-web")):
            self.assertEqual(status, 400)
            self.assertEqual(body["groups"], [STAGING, GROUP])
            self.assertIsInstance(body["error"], str)

    def test_each_group_named_is_answered_about_itself(self):
        for group in (STAGING, GROUP):
            mesh = self.two.mesh(group)
            self.assertEqual((mesh["group"], mesh["groups"]), (group, [STAGING, GROUP]))
            status, answer = self.two.local.gossip(f"group={group}&lead_agent=alice-web")
            self.assertEqual((status, answer["group"]["name"]), (200, group))

    def test_a_name_that_breaks_the_rule_for_one_is_400(self):
        for rig, carried in ((self.one, [GROUP]), (self.two, [STAGING, GROUP])):
            for name in ID_BREAKERS:
                for status, body in (rig.local.group_of(f"group={name}")[1],
                                     rig.local.gossip(f"group={name}&lead_agent=alice-web")):
                    self.assertEqual(status, 400, name)
                    self.assertEqual(body["groups"], carried)

    def test_a_group_this_grange_does_not_carry_is_404(self):
        for rig in (self.one, self.two):
            self.assertEqual(rig.local.group_of("group=lab")[1][0], 404)
            self.assertEqual(rig.local.gossip("group=lab&lead_agent=alice-web")[0], 404)
        self.assertEqual(self.one.local.group_of(f"group={STAGING}")[1][0], 404)

    def test_what_is_answered_is_of_that_group_alone(self):
        """R5.39: a group is a mesh of its own; the grange's own incarnation
        and counter are the same in every group."""
        rig = self.two
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, STAGING)
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        staging, default = rig.mesh(STAGING), rig.mesh(GROUP)
        self.assertEqual((staging["peers"][0]["entry"] is None, default["peers"][0]["entry"] is None), (False, True))
        self.assertEqual((staging["peers"][0]["recv"]["push"], default["peers"][0]["recv"]["push"]), (1, 0))
        self.assertEqual((staging["peers"][0]["failed"], default["peers"][0]["failed"]), (False, True))
        self.assertEqual((staging["gossip"]["sent"]["repair"], default["gossip"]["sent"]["repair"]), (0, 1))
        self.assertEqual((staging["gossip"]["live"], default["gossip"]["live"]), (1, 0))
        for name in ("grange", "address", "proto", "groups", "incarnation", "counter", "cursor", "rejected"):
            self.assertEqual(staging[name], default[name], name)
        self.assertEqual(list(rig.gossip(f"group={STAGING}&lead_agent=x")["group"]["granges"]), ["djp3", "alice"])
        self.assertEqual(list(rig.gossip(f"group={GROUP}&lead_agent=x")["group"]["granges"]), ["djp3"])


# ================================================================ /v1/mesh fields

class MeshTableTest(unittest.TestCase):
    """R5.20 and the field table of 5.5."""

    def test_a_grange_that_has_just_started_fits_the_table_with_nulls_where_it_allows_them(self):
        rig = ViewRig(refresh=False)
        mesh = rig.mesh()
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual((mesh["grange"], mesh["address"], mesh["proto"], mesh["group"], mesh["groups"]),
                         ("djp3", OWN, 4, GROUP, [GROUP]))
        self.assertIsNone(mesh["group_superuser_public_key_hash"])           # it has no super user key (R5.34)
        self.assertEqual((mesh["incarnation"], mesh["counter"], mesh["cursor"], mesh["uptime_s"]),
                         (rig.store.incarnation, 1, 1, 0.0))
        self.assertEqual(mesh["image"], {"commit": "a" * 40, "tag": "agent-grange-latest", "tag_commit": None,
                                         "verdict": "unknown"})
        self.assertEqual(mesh["local_api"], {"long_polls": 0, "statements_put": 0, "last_put_age_s": None})
        self.assertEqual(mesh["gossip"], {"sent": {"push": 0, "repair": 0, "probe": 0}, "outstanding": 0,
                                          "neighbours": [], "discovered": 0, "live": 0, "last_ok_age_s": None,
                                          "discovery_age_s": None, "resumes": 0, "corrections": 0})
        self.assertEqual((mesh["duplicate_id"], mesh["duplicate_source"]), (False, None))
        self.assertEqual((mesh["lead_agents"], mesh["peers"], mesh["forgotten"], mesh["refusals"]), ([], [], [], []))
        self.assertEqual(mesh["rejected"], {kind: 0 for kind in REJECTED})

    def test_a_discovered_address_nothing_is_known_of_fits_the_table(self):
        rig = ViewRig({ALICE: True, FRANK: False})
        mesh = rig.mesh()
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual(mesh["peers"][0], {
            "address": ALICE, "id": None, "hostname": "", "hint": True, "failed": False, "carries": None,
            "role": "successor", "last_ok_age_s": None, "last_status": None, "fails": 0, "last_fail_age_s": None,
            "last_fail_status": None, "last_error": "", "sent": {"push": 0, "repair": 0, "probe": 0},
            "recv": {"push": 0, "repair": 0}, "bytes_out": 0, "bytes_in": 0, "lag": None, "entry": None})
        self.assertEqual((mesh["peers"][1]["address"], mesh["peers"][1]["hint"], mesh["peers"][1]["role"]),
                         (FRANK, False, "outside"))

    def test_the_hash_is_what_this_grange_sends_for_the_group(self):
        """R5.34: `sha256:` and the SHA-256 of the key's 1312 bytes, or null."""
        key = EXAMPLE["group_superuser_public_key"]
        rig = ViewRig(groups=((GROUP, key), (STAGING, "")))
        self.assertEqual(rig.mesh(GROUP)["group_superuser_public_key_hash"], EXAMPLE["group_superuser_public_key_hash"])
        self.assertEqual(rig.mesh(GROUP)["group_superuser_public_key_hash"],
                         rig.store.repair_request(GROUP).to_json()["group"]["group_superuser_public_key_hash"])
        self.assertIsNone(rig.mesh(STAGING)["group_superuser_public_key_hash"])

    def test_incarnation_and_counter_are_of_this_granges_own_entry(self):
        rig = ViewRig([ALICE])
        rig.run(35)
        entry = rig.store.own_entry()
        mesh = rig.mesh()
        self.assertEqual((mesh["incarnation"], mesh["counter"]), (entry.incarnation, entry.counter))
        self.assertEqual(mesh["counter"], 4)                                 # 1, and a heartbeat every 10 seconds

    def test_uptime_counts_from_the_start_of_this_grange(self):
        rig = ViewRig([ALICE])
        rig.clock.advance(4063.5)
        self.assertEqual(rig.mesh()["uptime_s"], 4063.5)

    def test_the_freshness_block_is_the_one_health_has(self):
        rig = ViewRig([ALICE])
        rig.fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "same", [], "a" * 40), True)
        mesh = rig.mesh()
        self.assertEqual(mesh["freshness"], rig.local.health()["freshness"])
        self.assertEqual((mesh["freshness"]["polls"], mesh["freshness"]["last_summary"]), (1, "same"))
        self.assertIsInstance(mesh["freshness"]["last_polled"], str)
        self.assertEqual(mismatches(mesh, MESH), [])

    def test_the_image_block_follows_the_polls(self):
        """`tag_commit` is null before the first poll, and the last commit the
        tag resolved to after it; `unverifiable` leaves the earlier state."""
        rig = ViewRig([ALICE])
        self.assertEqual(rig.mesh()["image"], {"commit": "a" * 40, "tag": "agent-grange-latest",
                                               "tag_commit": None, "verdict": "unknown"})
        rig.fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "same", [], "a" * 40), True)
        self.assertEqual((rig.mesh()["image"]["verdict"], rig.mesh()["image"]["tag_commit"]), ("fresh", "a" * 40))
        rig.fresh_state.update(freshness.Result(freshness.Verdict.UNVERIFIABLE, "cannot reach"), True)
        self.assertEqual((rig.mesh()["image"]["verdict"], rig.mesh()["image"]["tag_commit"]),
                         ("unverifiable", "a" * 40))
        rig.fresh_state.update(freshness.Result(freshness.Verdict.AHEAD, "ahead", [], "b" * 40), True)
        self.assertEqual((rig.mesh()["image"]["verdict"], rig.mesh()["image"]["tag_commit"]), ("ahead", "b" * 40))
        self.assertEqual(mismatches(rig.mesh(), MESH), [])

    def test_rejected_is_the_same_counters_as_health_over_every_group(self):
        rig = ViewRig([ALICE], groups=((GROUP, ""), (STAGING, "")))
        rig.app.handle(STRANGER, stranger_message("lab"))
        msg = rig.peer("alice").repair_request(STAGING)
        msg.proto = PROTO + 1
        rig.hear(msg, ALICE)
        for group in (GROUP, STAGING):
            mesh = rig.mesh(group)
            self.assertEqual(mesh["rejected"], dict({kind: 0 for kind in REJECTED}, group=1, proto=1))
            self.assertEqual(mesh["rejected"], rig.local.health()["rejected"])

    def test_the_gossip_block(self):
        rig = ViewRig(TWELVE, refresh=False)
        rig.clock.advance(1.5)
        rig.core.start()
        started = rig.take()
        rig.answer(started[0], rig.peer("alice"))
        rig.take()
        rig.run(42)
        mesh = rig.mesh()
        gossip = mesh["gossip"]
        self.assertEqual(gossip["sent"], {"push": 4, "repair": 5 + 14, "probe": 0})      # Alice's entry, pushed on
        self.assertEqual(gossip["outstanding"], 4 + 4 + 14)                  # nobody but Alice has answered
        self.assertEqual((gossip["neighbours"], gossip["neighbours"][0]), (rig.core.neighbours(GROUP), ALICE))
        self.assertEqual((gossip["discovered"], gossip["live"]), (11, 11))
        self.assertEqual((gossip["last_ok_age_s"], gossip["discovery_age_s"]), (42.0, 12.0))
        self.assertEqual((gossip["resumes"], gossip["corrections"]), (0, 0))
        self.assertEqual(mismatches(mesh, MESH), [])

    def test_discovery_age_counts_from_the_last_refresh_that_was_answered(self):
        rig = ViewRig([ALICE], refresh=False)
        self.assertIsNone(rig.mesh()["gossip"]["discovery_age_s"])           # null until the first
        rig.discovery.answer = OSError("the daemon did not answer")
        rig.core.refresh_discovery()
        self.assertIsNone(rig.mesh()["gossip"]["discovery_age_s"])
        rig.discovery.answer = {ALICE: True}
        rig.core.refresh_discovery()
        rig.clock.advance(12)
        self.assertEqual(rig.mesh()["gossip"]["discovery_age_s"], 12.0)
        rig.discovery.answer = OSError("the daemon did not answer")
        rig.core.refresh_discovery()
        rig.clock.advance(3)
        self.assertEqual(rig.mesh()["gossip"]["discovery_age_s"], 15.0)

    def test_last_ok_age_is_since_the_last_successful_exchange_about_the_group_whoever_it_was_with(self):
        """The table of 5.5: of the group, not of the addresses that happen
        to be discovered now. A ledger goes with its address (R5.22); the
        group's last exchange has still happened."""
        rig = ViewRig([ALICE, IVAN])
        self.assertIsNone(rig.mesh()["gossip"]["last_ok_age_s"])
        rig.push_from(rig.peer("ivan"), IVAN)
        rig.clock.advance(10)
        rig.push_from(rig.peer("alice"), ALICE)
        rig.clock.advance(2)
        self.assertEqual(rig.mesh()["gossip"]["last_ok_age_s"], 2.0)
        rig.discovery.answer = {IVAN: True}                  # Alice's device is no longer listed
        rig.core.refresh_discovery()
        rig.clock.advance(1)
        self.assertEqual(rig.mesh()["gossip"]["last_ok_age_s"], 3.0)
        self.assertEqual(rig.local.health()["last_gossip_age_s"], 3.0)       # as /health has it, for any group

    def test_resumes_counts_the_resumes_noticed(self):
        """R6.22."""
        rig = ViewRig([ALICE])
        rig.seconds(3)
        self.assertEqual(rig.mesh()["gossip"]["resumes"], 0)
        rig.clock.advance(75)
        rig.ticker.run_once()
        self.assertEqual(rig.mesh()["gossip"]["resumes"], 1)

    def test_corrections_and_the_duplicate_id_flag(self):
        """R4.8: `duplicate_source` is the address the second greater version
        came from while the flag is set, and null otherwise."""
        rig = ViewRig([ALICE, IVAN])
        relay = rig.peer("ken")
        rig.push_from(relay, ALICE, granges={"djp3": GrangeEntry(rig.store.incarnation + 5000, 3)})
        mesh = rig.mesh()
        self.assertEqual((mesh["gossip"]["corrections"], mesh["duplicate_id"], mesh["duplicate_source"]),
                         (1, False, None))
        self.assertEqual(mesh["incarnation"], rig.store.incarnation)
        rig.clock.advance(20)
        rig.push_from(relay, IVAN, granges={"djp3": GrangeEntry(rig.store.incarnation + 5000, 1)})
        mesh = rig.mesh()
        self.assertEqual((mesh["gossip"]["corrections"], mesh["duplicate_id"], mesh["duplicate_source"]),
                         (1, True, IVAN))
        self.assertEqual(mismatches(mesh, MESH), [])
        rig.clock.advance(rig.cfg.forget_s + 1)
        rig.ticker.run_once()
        mesh = rig.mesh()
        self.assertEqual((mesh["duplicate_id"], mesh["duplicate_source"]), (False, None))


@needs_openssl
class LeadAgentsAndPutsTest(unittest.TestCase):
    """`lead_agents` and `local_api` in /v1/mesh (R5.20, R5.33)."""

    def setUp(self):
        self.boss = Signer()
        self.rig = ViewRig([ALICE], superuser_key=self.boss.public)
        self.alice = Lead(self.boss, "alice-web")
        self.bob = Lead(self.boss, "bob-docs", key_serial=2)
        self.carol = Lead(self.boss, "carol-api")
        self.agents = [agent("acme-web-pr-98 fix tests", "busy-compiling", account="octo-alice"),
                       agent("acme-web-pr-102 review", "waiting-on-review", account="octo-alice")]

    def lead_agents(self) -> list:
        return lead_rows(self.rig.mesh()["lead_agents"])

    def put(self, lead, agents, seconds=300, serial=None):
        stmt = lead.statement(self.rig.store.now_ms() + seconds * 1000, agents, serial)
        self.assertEqual(self.rig.local.put_statement(stmt.to_json()), (204, None))
        return stmt

    def test_one_for_each_lead_agent_whose_key_entry_is_remembered_in_order_of_id(self):
        for lead in (self.carol, self.bob, self.alice):
            self.assertEqual(self.rig.local.put_key(lead.entry.to_json()), (204, None))
        self.assertEqual(self.lead_agents(), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 0, "expires_at": None, "agents": None},
            {"lead_agent": "carol-api", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None}])
        twelve = self.put(self.alice, self.agents, serial=12)
        forty = self.put(self.bob, self.agents[:1], seconds=30, serial=40)
        self.assertEqual(self.lead_agents(), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": twelve.expires_at,
             "agents": 2},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": forty.expires_at,
             "agents": 1},
            {"lead_agent": "carol-api", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None}])
        self.assertEqual(mismatches(self.rig.mesh(), MESH), [])

    def test_a_statement_that_has_expired_leaves_its_serial_and_no_more(self):
        """R4.19: the serial is that of the newest statement taken under the key."""
        self.rig.local.put_key(self.bob.entry.to_json())
        self.put(self.bob, self.agents, seconds=30, serial=40)
        self.rig.seconds(31)
        self.assertEqual(self.lead_agents(), [{"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40,
                                               "expires_at": None, "agents": None}])
        self.assertEqual(mismatches(self.rig.mesh(), MESH), [])

    def test_a_statement_with_no_agents_counts_none_and_is_not_null(self):
        self.rig.local.put_key(self.alice.entry.to_json())
        last = self.put(self.alice, [])
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 1,
                                               "expires_at": last.expires_at, "agents": 0}])

    def test_a_newer_key_entry_starts_the_statement_serial_again_at_0(self):
        """R4.14: the statement the older key signed is dropped."""
        self.rig.local.put_key(self.alice.entry.to_json())
        self.put(self.alice, self.agents, serial=12)
        self.rig.local.put_key(self.alice.new_key().to_json())
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 2, "statement_serial": 0,
                                               "expires_at": None, "agents": None}])

    def test_agents_appear_as_a_count_and_nothing_of_them_else(self):
        """R5.20: `github_account`, `agent_name`, and `state` are served by
        /v1/agents and by /v1/mesh/gossip, and by no other route."""
        self.rig.local.put_key(self.alice.entry.to_json())
        self.put(self.alice, self.agents)
        text = json.dumps(self.rig.mesh())
        for word in ("acme-web", "fix tests", "review", "octo-alice", "busy-compiling", "waiting-on-review",
                     "github_account", "agent_name"):
            self.assertNotIn(word, text)
        self.assertIn("octo-alice", json.dumps(self.rig.store.picture()))    # the board has them
        self.assertIn("octo-alice", json.dumps(self.rig.gossip("lead_agent=alice-web")))

    def test_statements_put_counts_what_was_taken_through_the_route_for_any_group(self):
        staging_boss = Signer()
        rig = ViewRig([ALICE], groups=((GROUP, self.boss.public), (STAGING, staging_boss.public)))
        other = Lead(staging_boss, "alice-web", STAGING)
        rig.local.put_key(self.alice.entry.to_json())
        rig.local.put_key(other.entry.to_json())
        self.assertEqual(rig.mesh(GROUP)["local_api"], {"long_polls": 0, "statements_put": 0, "last_put_age_s": None})
        first = self.alice.statement(rig.store.now_ms() + 300_000, self.agents)
        self.assertEqual(rig.local.put_statement(first.to_json()), (204, None))
        rig.clock.advance(20)
        refresh = self.alice.statement(rig.store.now_ms() + 300_000, self.agents)
        self.assertEqual(rig.local.put_statement(refresh.to_json()), (204, None))             # a refresh is taken too
        self.assertEqual(rig.local.put_statement(first.to_json())[0], 409)                    # refused: not taken
        rig.clock.advance(10)
        self.assertEqual(rig.local.put_statement(other.statement(rig.store.now_ms() + 300_000, []).to_json()),
                         (204, None))
        rig.clock.advance(7.2)
        for group in (GROUP, STAGING):
            self.assertEqual(rig.mesh(group)["local_api"],
                             {"long_polls": 0, "statements_put": 3, "last_put_age_s": 7.2})

    def test_a_statement_that_came_by_gossip_is_not_one_put(self):
        peer = self.rig.peer("alice")
        peer.put_key(self.alice.entry)
        stmt = self.alice.statement(peer.now_ms() + 300_000, self.agents)
        peer.put_statement(stmt)
        self.rig.push_from(peer, ALICE, entries=[self.alice.entry], statements=[stmt])
        mesh = self.rig.mesh()
        self.assertEqual(mesh["lead_agents"][0]["agents"], 2)
        self.assertEqual(mesh["local_api"], {"long_polls": 0, "statements_put": 0, "last_put_age_s": None})

    def test_long_polls_counts_the_requests_held_open_now(self):
        store = self.rig.store
        self.rig.local.put_key(self.alice.entry.to_json())
        threads = [threading.Thread(target=store.wait_for, args=(store.cursor, 5.0)) for _ in range(2)]
        for t in threads:
            t.start()
        deadline = time.monotonic() + 2
        while self.rig.mesh()["local_api"]["long_polls"] < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.rig.mesh()["local_api"]["long_polls"], 2)
        self.put(self.alice, self.agents)                                    # a change moves the cursor: both return
        for t in threads:
            t.join(2)
        self.assertEqual(self.rig.mesh()["local_api"]["long_polls"], 0)


# ========================================================== peers (R5.21 to R5.23)

class PeersTest(unittest.TestCase):
    def test_one_for_every_discovered_address_but_its_own_in_byte_order(self):
        """R5.21: the order R6.10 walks, so .10 comes before .1."""
        rig = ViewRig(TWELVE + [OWN])
        addresses = [p["address"] for p in rig.mesh()["peers"]]
        self.assertEqual(addresses, sorted(TWELVE))
        self.assertEqual(addresses[:4], [ip(10), ip(11), ip(12), ip(1)])
        self.assertNotIn(OWN, addresses)

    def test_roles_in_a_team_of_twelve_with_one_laptop_closed(self):
        hints = {a: True for a in TWELVE}
        hints[FRANK] = False
        rig = ViewRig(hints)
        mesh = rig.mesh()
        roles = {p["address"]: p["role"] for p in mesh["peers"]}
        nbrs = mesh["gossip"]["neighbours"]
        self.assertEqual(roles[ALICE], "successor")
        self.assertEqual(nbrs[0], ALICE)                                     # the successor first
        self.assertEqual([a for a in sorted(TWELVE) if roles[a] == "neighbour"], sorted(nbrs[1:]))
        self.assertEqual(sorted(roles.values()),
                         ["neighbour"] * 4 + ["outside"] + ["pool"] * 5 + ["successor"])
        self.assertEqual(roles[FRANK], "outside")
        self.assertEqual((mesh["gossip"]["discovered"], mesh["gossip"]["live"]), (11, 10))
        picks = {rig.core.repair_peer(GROUP) for _ in range(500)}            # the periodic repair's choices:
        self.assertEqual(picks, {a for a, role in roles.items() if role != "outside"})    # any live peer (R6.10)

    def test_id_hostname_hint_and_failed(self):
        rig = ViewRig({ALICE: True, FRANK: False})
        rig.discovery.hostnames = {ALICE: "grange-alice"}
        self.assertEqual((rig.shown(ALICE)["id"], rig.shown(ALICE)["hostname"], rig.shown(FRANK)["hostname"]),
                         (None, "grange-alice", ""))                         # no id until an exchange has bound one
        rig.push_from(rig.peer("alice"), ALICE)
        rig.core.repair(FRANK, GROUP)
        rig.fail(rig.take()[-1])
        alice, frank = rig.shown(ALICE), rig.shown(FRANK)
        self.assertEqual((alice["id"], alice["hint"], alice["failed"]), ("alice", True, False))
        self.assertEqual((frank["id"], frank["hint"], frank["failed"]), (None, False, True))

    def test_carries_is_null_then_true_or_false(self):
        """R5.21, R5.39."""
        rig = ViewRig([ALICE, IVAN, FRANK], groups=((GROUP, ""), (STAGING, "")))
        self.assertEqual([rig.shown(a, STAGING)["carries"] for a in (ALICE, IVAN, FRANK)], [None, None, None])
        rig.push_from(rig.peer("alice"), ALICE, STAGING)                     # an exchange about the group succeeded
        rig.core.repair(IVAN, STAGING)
        rig.fail(rig.take()[-1], 409, "this grange does not carry the group 'staging'", groups=(GROUP,))
        self.assertEqual([rig.shown(a, STAGING)["carries"] for a in (ALICE, IVAN, FRANK)], [True, False, None])
        self.assertEqual([rig.shown(a, GROUP)["carries"] for a in (ALICE, IVAN, FRANK)], [None, None, None])
        self.assertEqual((rig.shown(IVAN, STAGING)["role"], rig.shown(IVAN, STAGING)["failed"]), ("outside", False))
        self.assertEqual(mismatches(rig.mesh(STAGING), MESH), [])

    def test_entry_is_null_when_no_id_is_bound_or_no_unexpired_entry_is_held_for_it(self):
        rig = ViewRig([ALICE, IVAN])
        alice, ivan = rig.peer("alice"), rig.peer("ivan")
        rig.push_from(alice, ALICE, granges={"ivan": ivan.own_entry()})      # Ivan is known, his address unbound
        self.assertEqual((rig.shown(IVAN)["id"], rig.shown(IVAN)["entry"]), (None, None))
        msg = alice.repair_request(GROUP)
        msg.granges = {}                                                     # bound, and no entry of hers held
        rig.hear(msg, ALICE)
        self.assertEqual((rig.shown(ALICE)["id"], rig.shown(ALICE)["entry"]), ("alice", None))
        rig.push_from(alice, ALICE)
        self.assertIsNotNone(rig.shown(ALICE)["entry"])
        rig.seconds(61)                                                      # and it expires
        self.assertEqual((rig.shown(ALICE)["id"], rig.shown(ALICE)["entry"]), ("alice", None))

    def test_the_ledger_of_an_address_shows_in_its_entry(self):
        """R5.22, through /v1/mesh."""
        rig = ViewRig({ALICE: True, FRANK: False})
        alice = rig.peer("alice")
        request = alice.repair_request(GROUP)
        _, body = rig.hear(request, ALICE)
        rig.clock.advance(4)
        rig.push_from(alice, ALICE)
        rig.core.repair(FRANK, GROUP, kind="probe")
        rig.clock.advance(1)
        rig.fail(rig.take()[-1], None, "timeout")
        rig.clock.advance(11)
        a, f = rig.shown(ALICE), rig.shown(FRANK)
        self.assertEqual((a["last_ok_age_s"], a["last_status"], a["fails"], a["last_fail_age_s"],
                          a["last_fail_status"], a["last_error"]), (12.0, 204, 0, None, None, ""))
        self.assertEqual((a["sent"], a["recv"], a["lag"]), ({"push": 0, "repair": 0, "probe": 0},
                                                            {"push": 1, "repair": 1}, 0))
        self.assertEqual(a["bytes_out"], len(encode_json(body)))
        self.assertGreater(a["bytes_in"], len(encode_json(request.to_json())))
        self.assertEqual((f["last_ok_age_s"], f["last_status"], f["fails"], f["last_fail_age_s"],
                          f["last_fail_status"], f["last_error"]), (None, None, 1, 11.0, None, "timeout"))
        self.assertEqual((f["sent"], f["recv"], f["lag"]), ({"push": 0, "repair": 0, "probe": 1},
                                                            {"push": 0, "repair": 0}, None))
        self.assertEqual(mismatches(rig.mesh(), MESH), [])


class EntryTest(unittest.TestCase):
    """R5.23: `entry` in `peers`: what is held, and how it came to be held."""

    def setUp(self):
        self.rig = ViewRig([ALICE, IVAN])
        self.relay = self.rig.peer("ken")
        self.rig.push_from(self.rig.peer("alice"), ALICE, granges={})        # binds the address; no entry yet

    def bind(self) -> None:
        msg = self.rig.peer("alice").repair_request(GROUP)
        msg.granges = {}
        self.rig.hear(msg, ALICE)

    def tell(self, incarnation, counter, leaving=False, source=IVAN) -> None:
        self.rig.push_from(self.relay, source, granges={"alice": GrangeEntry(incarnation, counter, leaving)})
        self.bind()

    def entry(self):
        return self.rig.shown(ALICE)["entry"]

    def test_a_first_entry_and_what_counts_from_when(self):
        self.tell(100, 5)
        self.rig.clock.advance(12.5)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 5, "seen_age_s": 12.5, "held_for_s": 12.5,
                                        "admitted": "first"})
        self.tell(100, 6)                                                    # a heartbeat: seen again, held as before
        self.rig.clock.advance(2)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 6, "seen_age_s": 2.0, "held_for_s": 14.5,
                                        "admitted": "first"})
        self.tell(100, 6)                                                    # not newer: not seen again
        self.tell(100, 4)
        self.rig.clock.advance(1)
        self.assertEqual((self.entry()["counter"], self.entry()["seen_age_s"]), (6, 3.0))

    def test_a_greater_incarnation_replacing_a_held_entry_is_a_restart(self):
        """R6.7."""
        self.tell(100, 9)
        self.rig.clock.advance(30)
        self.tell(200, 1)
        self.rig.clock.advance(4)
        self.assertEqual(self.entry(), {"incarnation": 200, "counter": 1, "seen_age_s": 4.0, "held_for_s": 4.0,
                                        "admitted": "restart"})

    def test_the_remembered_incarnation_back_with_a_greater_counter_is_a_readmit(self):
        """R6.6."""
        self.tell(100, 5)
        self.rig.seconds(61)
        self.assertIsNone(self.entry())
        self.tell(100, 5)                                                    # a lagging copy does not bring it back
        self.assertIsNone(self.entry())
        self.tell(100, 6)
        self.rig.clock.advance(3)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 6, "seen_age_s": 3.0, "held_for_s": 3.0,
                                        "admitted": "readmit"})

    def test_an_incarnation_greater_than_the_one_remembered_is_a_restart(self):
        self.tell(100, 5)
        self.rig.seconds(61)
        self.tell(300, 1)
        self.assertEqual((self.entry()["incarnation"], self.entry()["admitted"]), (300, "restart"))

    def test_back_after_leaving_with_a_new_incarnation_is_a_restart(self):
        self.tell(100, 5)
        self.tell(100, 6, leaving=True)
        self.assertIsNone(self.entry())
        self.tell(100, 7)                                                    # greater than what is remembered
        self.assertEqual(self.entry()["admitted"], "readmit")
        self.tell(100, 8, leaving=True)
        self.tell(400, 1)
        self.assertEqual(self.entry()["admitted"], "restart")

    def test_an_id_that_returns_after_its_forget_map_entry_has_lapsed_is_first_again(self):
        self.tell(100, 5)
        self.rig.seconds(61)
        self.rig.seconds(int(self.rig.cfg.forget_s) + 1)
        self.assertEqual(self.rig.mesh()["forgotten"], [])
        self.tell(100, 5)                                                    # whatever its counter
        self.assertEqual((self.entry()["counter"], self.entry()["admitted"]), (5, "first"))
        self.assertEqual(mismatches(self.rig.mesh(), MESH), [])


# ============================================================== forgotten (R5.24)

class ForgottenTest(unittest.TestCase):
    def setUp(self):
        self.rig = ViewRig([ALICE, FRANK])
        self.relay = self.rig.peer("ken")

    def tell(self, gid, incarnation, counter, leaving=False) -> None:
        self.rig.push_from(self.relay, ALICE, granges={gid: GrangeEntry(incarnation, counter, leaving)})

    def test_an_expired_grange_with_what_is_left_of_the_forget_time(self):
        """R6.4: `forget_left_s` is FORGET_SECONDS minus `removed_age_s`."""
        self.tell("frank", 1763322960091, 423)
        self.rig.clock.advance(60.5)
        self.rig.ticker.run_once()
        self.rig.clock.advance(30.2)
        mesh = self.rig.mesh()
        self.assertEqual(mesh["forgotten"], [{"id": "frank", "why": "expired", "removed_age_s": 30.2,
                                              "forget_left_s": 569.8, "incarnation": 1763322960091, "counter": 423}])
        self.assertEqual(mismatches(mesh, MESH), [])

    def test_a_grange_that_left_whether_or_not_an_entry_was_held(self):
        """R6.5."""
        self.tell("alice", 100, 5)
        self.tell("alice", 100, 6, leaving=True)
        self.tell("bob", 200, 3, leaving=True)
        self.rig.clock.advance(10)
        forgotten = {f["id"]: f for f in self.rig.mesh()["forgotten"]}
        self.assertEqual({gid: f["why"] for gid, f in forgotten.items()}, {"alice": "left", "bob": "left"})
        self.assertEqual((forgotten["alice"]["incarnation"], forgotten["alice"]["counter"]), (100, 6))
        self.assertEqual((forgotten["alice"]["removed_age_s"], forgotten["alice"]["forget_left_s"]), (10.0, 590.0))
        self.assertEqual(listed(self.rig.store), set())

    def test_an_entry_is_taken_again_only_with_a_version_greater_than_the_pair_remembered(self):
        """R6.6: a greater incarnation whatever its counter, or the same
        incarnation with a greater counter."""
        self.tell("frank", 100, 40)
        self.rig.seconds(61)
        for incarnation, counter in ((100, 40), (100, 39), (99, 500)):
            self.tell("frank", incarnation, counter)
            self.assertEqual(listed(self.rig.store), set(), (incarnation, counter))
        self.assertEqual([f["id"] for f in self.rig.mesh()["forgotten"]], ["frank"])
        self.tell("frank", 100, 41)
        self.assertEqual(listed(self.rig.store), {"frank"})
        self.assertEqual(self.rig.mesh()["forgotten"], [])                   # held again: no longer forgotten
        self.rig.seconds(61)
        self.tell("frank", 101, 1)
        self.assertEqual(listed(self.rig.store), {"frank"})

    def test_it_is_gone_from_the_list_when_forget_seconds_have_passed(self):
        self.tell("frank", 100, 40)
        self.rig.seconds(61)
        self.rig.seconds(599)
        (entry,) = self.rig.mesh()["forgotten"]
        self.assertEqual((entry["removed_age_s"], entry["forget_left_s"]), (599.0, 1.0))
        self.rig.seconds(2)
        self.assertEqual(self.rig.mesh()["forgotten"], [])

    def test_the_forget_map_is_of_one_group(self):
        rig = ViewRig([ALICE], groups=((GROUP, ""), (STAGING, "")))
        rig.push_from(rig.peer("ken"), ALICE, STAGING, granges={"frank": GrangeEntry(100, 3, True)})
        self.assertEqual(([f["id"] for f in rig.mesh(STAGING)["forgotten"]], rig.mesh(GROUP)["forgotten"]),
                         (["frank"], []))


# =============================================================== refusals (R5.25)

class RefusalsTest(unittest.TestCase):
    """R5.25: the incoming gossip requests refused and counted under
    `rejected`, by reason and source, the newest first."""

    def setUp(self):
        self.rig = ViewRig([ALICE, FRANK])
        self.rig.app.identity = lambda source: source != STRANGER

    def refuse_group(self, source: str):
        return self.rig.app.handle(source, stranger_message("lab"))

    def test_by_reason_and_source_newest_first(self):
        for _ in range(3):
            self.assertEqual(self.refuse_group(host(FRANK))[0], 409)
        self.rig.clock.advance(10)
        self.assertEqual(self.rig.app.handle(STRANGER, stranger_message())[0], 403)
        self.rig.clock.advance(5)
        mesh = self.rig.mesh()
        first, second = mesh["refusals"]
        self.assertEqual(first, {"source": STRANGER, "address": None, "kind": "identity", "status": 403,
                                 "count": 1, "last_age_s": 5.0, "note": "source device does not carry the grange tag"})
        self.assertEqual((second["source"], second["address"], second["kind"], second["status"], second["count"],
                          second["last_age_s"]), (host(FRANK), FRANK, "group", 409, 3, 15.0))
        self.assertIn("lab", second["note"])                                 # the error text of the last one
        self.assertEqual((mesh["rejected"]["group"], mesh["rejected"]["identity"]), (3, 1))
        self.assertEqual(mismatches(mesh, MESH), [])

    def test_a_source_refused_again_moves_to_the_front(self):
        self.refuse_group(host(FRANK))
        self.rig.clock.advance(1)
        self.refuse_group(host(ALICE))
        self.rig.clock.advance(1)
        self.refuse_group(host(FRANK))
        rows = self.rig.mesh()["refusals"]
        self.assertEqual([(r["source"], r["count"], r["last_age_s"]) for r in rows],
                         [(host(FRANK), 2, 0.0), (host(ALICE), 1, 1.0)])

    def test_one_source_refused_for_two_reasons_is_listed_twice(self):
        self.refuse_group(host(ALICE))
        msg = self.rig.peer("alice").repair_request(GROUP)
        msg.proto = PROTO + 1
        self.rig.clock.advance(1)
        self.rig.hear(msg, ALICE)
        rows = self.rig.mesh()["refusals"]
        self.assertEqual([(r["source"], r["address"], r["kind"], r["status"]) for r in rows],
                         [(host(ALICE), ALICE, "proto", 409), (host(ALICE), ALICE, "group", 409)])

    def test_what_is_not_counted_under_rejected_is_not_listed(self):
        self.assertEqual(self.rig.app.handle(host(ALICE), b"{not json")[0], 400)
        self.assertEqual(self.rig.app.handle(host(ALICE), encode_json({"proto": PROTO}))[0], 400)
        mesh = self.rig.mesh()
        self.assertEqual((mesh["refusals"], mesh["rejected"]), ([], {kind: 0 for kind in REJECTED}))

    def test_at_most_256_pairs_and_the_one_refused_longest_ago_is_dropped(self):
        self.assertEqual(MAX_REFUSALS, 256)
        for n in range(256):
            self.refuse_group(f"100.64.1.{n}")
            self.rig.clock.advance(1)
        self.refuse_group("100.64.1.0")                       # the oldest is refused again: now the newest
        self.rig.clock.advance(1)
        self.refuse_group("100.64.2.1")                       # one more pair than the cap
        mesh = self.rig.mesh()
        sources = [r["source"] for r in mesh["refusals"]]
        self.assertEqual(len(sources), 256)
        self.assertEqual(sources[:2], ["100.64.2.1", "100.64.1.0"])
        self.assertNotIn("100.64.1.1", sources)               # refused longest ago
        self.assertEqual(mesh["rejected"]["group"], 258)      # the counter loses nothing
        self.assertEqual(mismatches(mesh, MESH), [])

    @needs_openssl
    def test_every_counter_of_rejected_has_its_kind_and_its_status(self):
        boss, crook = Signer(), Signer()
        rig = ViewRig([ALICE], superuser_key=boss.public)
        rig.app.identity = lambda source: source != STRANGER
        alice = rig.peer("alice")
        lead = Lead(boss, "alice-web")
        rig.store.put_key(lead.entry)

        def message(**changes):
            msg = alice.repair_request(GROUP)
            for name, value in changes.items():
                setattr(msg, name, value)
            return encode_json(msg.to_json())

        def push(**parts):
            return encode_json(GossipMessage(proto=PROTO, group=GROUP, sender="alice", granges={},
                                             superuser_hash=rig.cfg.superuser_hash(GROUP), **parts).to_json())

        bad_entry = crook.entry("bob-docs")
        forged = crook.statement("alice-web", 5, rig.store.now_ms() + 300_000, [agent("x")])
        sent = [("proto", 409, message(proto=PROTO + 1)),
                ("group", 409, stranger_message("lab")),
                ("superuser", 409, message(superuser_hash="sha256:" + "0" * 64)),
                ("key", 403, push(key_entries=(bad_entry,))),
                ("statement", 403, push(statements=(forged,))),
                ("overflow", 413, b" " * ((1 << 20) + 1))]
        for n, (kind, status, raw) in enumerate(sent):
            self.assertEqual(rig.app.handle(f"100.64.3.{n}", raw)[0], status, kind)
            rig.clock.advance(1)
        self.assertEqual(rig.app.handle(STRANGER, message())[0], 403)
        mesh = rig.mesh()
        self.assertEqual(mesh["rejected"], {kind: 1 for kind in REJECTED})
        self.assertEqual([(r["kind"], r["status"], r["count"]) for r in reversed(mesh["refusals"])],
                         [(kind, status, 1) for kind, status, _ in sent] + [("identity", 403, 1)])
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual((listed(rig.store), board(rig.store)), (set(), {}))  # and nothing of them was merged

    def test_ids_ignored_beyond_the_caps_are_counted_and_not_listed(self):
        """R5.17: a grange holds entries for at most 1000 granges, its own included."""
        relay = self.rig.peer("ken")
        for part in range(2):
            granges = {f"g{part}-{n}": GrangeEntry(100, 1) for n in range(600)}
            self.assertEqual(self.rig.push_from(relay, ALICE, granges=granges), [204])
        mesh = self.rig.mesh()
        self.assertEqual(len(listed(self.rig.store)), 999)
        self.assertEqual(mesh["rejected"]["overflow"], 201)
        self.assertEqual(mesh["refusals"], [])


# ====================================================== built from memory (R5.20)

def contacts(rig, ask) -> list:
    """What `ask()` reached for outside this grange's memory: its sidecar,
    its discovery, a peer through its transport, or any socket at all."""
    before = (rig.discovery.calls, len(rig.transport.sent), len(rig.sidecar.calls))
    opened = []

    def note(*args, **kw):
        opened.append(args)
        raise OSError("a socket was opened")
    with mock.patch.object(socket.socket, "connect", note), mock.patch.object(socket, "create_connection", note), \
            mock.patch.object(urllib.request, "urlopen", note):
        try:
            ask()
        except OSError:
            pass
    out = []
    if rig.sidecar.calls[before[2]:]:
        out.append("the sidecar")
    if rig.discovery.calls != before[0]:
        out.append("discovery")
    if len(rig.transport.sent) != before[1]:
        out.append("a peer")
    if opened:
        out.append("a socket")
    return out


class FromMemoryTest(unittest.TestCase):
    """R5.20, R5.36: both answers are built from memory. Answering never
    contacts the sidecar, a peer, or anything else beyond this process."""

    def setUp(self):
        hints = {a: True for a in TWELVE}
        hints[FRANK] = False
        self.rig = ViewRig(hints)
        self.rig.app.identity = lambda source: source != STRANGER
        self.rig.push_from(self.rig.peer("alice"), ALICE)
        self.rig.app.handle(STRANGER, stranger_message())
        self.rig.run(95)
        self.rig.take()

    def test_answering_the_mesh_contacts_nothing(self):
        def ask():
            for _ in range(5):
                self.rig.mesh()
                self.rig.clock.advance(3)                    # however long it is asked for, and however often
        self.assertEqual(contacts(self.rig, ask), [])

    def test_answering_the_gossip_view_contacts_nothing(self):
        def ask():
            for query in ("lead_agent=alice-web", "lead_agent=carol-api", "", "lead_agent=Not%20An%20Id",
                          "group=default&lead_agent=alice-web", "group=lab&lead_agent=alice-web"):
                self.rig.local.gossip(query)
        self.assertEqual(contacts(self.rig, ask), [])

    def test_the_check_notices_each_kind_of_contact(self):
        self.assertEqual(contacts(self.rig, self.rig.sidecar.tailnet), ["the sidecar"])
        self.assertEqual(contacts(self.rig, lambda: self.rig.sidecar.ping(ALICE, "alice")), ["the sidecar"])
        self.assertEqual(contacts(self.rig, self.rig.core.refresh_discovery), ["discovery"])
        self.assertEqual(contacts(self.rig, lambda: self.rig.core.repair(ALICE, GROUP)), ["a peer"])
        self.assertEqual(contacts(self.rig, lambda: self.rig.core.probe(GROUP)), ["a peer"])
        self.assertEqual(contacts(self.rig, lambda: socket.create_connection(("192.0.2.1", 9), 0.1)), ["a socket"])

        def connect():
            with socket.socket() as sock:
                sock.connect(("192.0.2.1", 9))
        self.assertEqual(contacts(self.rig, connect), ["a socket"])
        self.assertEqual(contacts(self.rig, lambda: urllib.request.urlopen("http://192.0.2.1/")), ["a socket"])


# ============================================================ /v1/mesh/gossip (R5.36)

@needs_openssl
class GossipViewTest(unittest.TestCase):
    """R5.36: one gossip message in the schema of 5.3, about one lead agent."""

    def setUp(self):
        self.boss = Signer()
        self.rig = ViewRig([ALICE, IVAN, FRANK], superuser_key=self.boss.public)
        self.peer_alice, self.peer_ivan = self.rig.peer("alice"), self.rig.peer("ivan")
        self.rig.push_from(self.peer_alice, ALICE)
        self.rig.push_from(self.peer_ivan, IVAN)
        self.alice = Lead(self.boss, "alice-web")
        self.bob = Lead(self.boss, "bob-docs", key_serial=2)
        self.agents = [agent("acme-web-pr-98 fix tests", account="alice"),
                       agent("acme-web-pr-102 review", "waiting", account="alice")]
        self.rig.store.put_key(self.alice.entry)
        self.rig.store.put_key(self.bob.entry)
        self.twelve = self.alice.statement(self.rig.store.now_ms() + 300_000, self.agents, serial=12)
        self.rig.store.put_statement(self.twelve)
        self.rig.store.put_statement(self.bob.statement(self.rig.store.now_ms() + 30_000, [agent("x")], serial=40))
        self.rig.take()
        self.rig.seconds(31)                                 # the statement of bob-docs has expired

    def view(self, lead: str) -> dict:
        answer = self.rig.gossip(f"lead_agent={lead}")
        self.assertEqual(mismatches(answer, GOSSIP), [])     # the fields a message has, and no others
        return answer

    def test_a_lead_agent_with_a_statement_held(self):
        group = self.view("alice-web")["group"]
        self.assertEqual(group["key_entries"], [self.alice.entry.to_json()])             # each written whole
        self.assertEqual(group["lead_agent_statements"], [self.twelve.to_json()])
        self.assertEqual(group["lead_agent_statements"][0]["signed"]["agents"], [
            {"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
            {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}])

    def test_a_lead_agent_with_a_key_entry_and_no_statement(self):
        """Because the last has expired, or because none has come."""
        group = self.view("bob-docs")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([self.bob.entry.to_json()], []))
        carol = Lead(self.boss, "carol-api")
        self.rig.store.put_key(carol.entry)
        group = self.view("carol-api")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([carol.entry.to_json()], []))

    def test_a_lead_agent_this_grange_remembers_no_key_entry_for(self):
        group = self.view("carol-api")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))

    def test_no_view_shows_a_statement_from_the_moment_its_time_has_come(self):
        """R4.20: whether or not the tick that drops it has run yet. Reading
        drops nothing; the drop, and with it the cursor, comes with the tick."""
        expires_in = (self.twelve.expires_at - self.rig.store.now_ms()) / 1000
        self.rig.clock.advance(expires_in - 0.001)           # a millisecond before: it stands
        self.assertEqual(self.view("alice-web")["group"]["lead_agent_statements"], [self.twelve.to_json()])
        self.assertEqual(self.rig.mesh()["lead_agents"][0]["agents"], 2)
        cursor = self.rig.store.cursor
        self.rig.clock.advance(0.001)                        # the clock reaches the time, and no tick has run
        group = self.view("alice-web")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([self.alice.entry.to_json()], []))
        self.assertEqual(group["lead_agent_digest"]["alice-web"], [1, 12])   # the serials are kept (R4.19)
        self.assertEqual(lead_rows(self.rig.mesh()["lead_agents"])[0],
                         {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": None,
                          "agents": None})
        self.assertEqual(board(self.rig.store), {})
        self.assertEqual(self.rig.store.cursor, cursor)
        self.rig.clock.advance(0.5)
        self.rig.ticker.run_once()
        self.assertGreater(self.rig.store.cursor, cursor)

    def test_the_list_of_granges_and_the_digest_are_whole_whoever_is_asked_about(self):
        """As this grange would send them in a repair (R5.10)."""
        request = self.rig.store.repair_request(GROUP).to_json()["group"]
        self.assertEqual(request["lead_agent_digest"], {"alice-web": [1, 12], "bob-docs": [2, 40]})
        self.assertEqual(sorted(request["granges"]), ["alice", "djp3", "ivan"])
        for lead in ("alice-web", "bob-docs", "carol-api"):
            answer = self.view(lead)
            group = answer["group"]
            self.assertEqual(answer["proto"], 4)
            self.assertEqual((group["name"], group["sending_grange"]), (GROUP, "djp3"))
            self.assertEqual(group["group_superuser_public_key_hash"], keys.key_hash(self.boss.public))
            self.assertEqual(group["granges"], request["granges"])
            self.assertEqual(group["granges"]["djp3"], [self.rig.store.incarnation, self.rig.store.counter, False])
            self.assertEqual(group["lead_agent_digest"], request["lead_agent_digest"])
            for name in ("name", "group_superuser_public_key_hash", "sending_grange"):
                self.assertEqual(group[name], request[name])

    def test_each_answer_is_a_message_another_grange_would_take(self):
        """R9.10: it passes the checks an incoming repair answer gets, and the
        signatures in it check."""
        for lead, entries, statements in (("alice-web", 1, 1), ("bob-docs", 1, 0), ("carol-api", 0, 0)):
            answer = self.view(lead)
            raw = encode_json(answer)
            parsed = parse_gossip(decode_json(raw))
            self.assertEqual((len(parsed.key_entries), len(parsed.statements)), (entries, statements))
            taker = self.rig.peer("carol")
            reply = parse_reply(raw, taker.cfg, GROUP)
            self.assertIsNotNone(reply, lead)
            taker.take_repair_response(reply, source=OWN)
            self.assertEqual(listed(taker), {"djp3", "alice", "ivan"})
            self.assertEqual(taker.key_entry(GROUP, lead), {"alice-web": self.alice.entry,
                                                            "bob-docs": self.bob.entry}.get(lead))
            self.assertEqual(taker.statement(GROUP, lead), self.twelve if lead == "alice-web" else None)

    def test_the_example_of_the_requirements_is_served_as_it_is_written(self):
        """The key entry of 4.4 and the statement of 4.5, whole, on a grange
        whose super user key for `default` is the example's."""
        rig = ViewRig([ALICE], superuser_key=EXAMPLE["group_superuser_public_key"])
        rig.clock.set_wall(EXAMPLE["statement"]["signed"]["expires_at"] / 1000 - 300)      # 14:00:00 UTC
        self.assertEqual(rig.local.put_key(EXAMPLE["key_entry"]), (204, None))
        self.assertEqual(rig.local.put_statement(EXAMPLE["statement"]), (204, None))
        answer = rig.gossip("lead_agent=alice-web")
        self.assertEqual(mismatches(answer, GOSSIP), [])
        group = answer["group"]
        self.assertEqual(group["key_entries"], [EXAMPLE["key_entry"]])
        self.assertEqual(group["lead_agent_statements"], [EXAMPLE["statement"]])
        self.assertEqual(group["lead_agent_digest"], {"alice-web": [1, 12]})
        self.assertEqual(group["group_superuser_public_key_hash"], EXAMPLE["group_superuser_public_key_hash"])
        self.assertEqual(lead_rows(rig.mesh()["lead_agents"]),
                         [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12,
                           "expires_at": 1798034700000, "agents": 2}])
        # the hash of that key is the one the `/v1/mesh` example of 5.5 prints for `alice-web` (R5.20)
        self.assertEqual(rig.mesh()["lead_agents"][0]["public_key_hash"],
                         "sha256:ae13063781f37313185ce6770215bd0d293e925d6a6cfe0e9de626b8ce8e9e3d")
        self.assertIsNotNone(parse_key_entry(group["key_entries"][0]))
        self.assertIsNotNone(parse_statement(group["lead_agent_statements"][0]))

    def test_lead_agent_is_required_and_held_to_the_rule_for_an_id(self):
        """400, and the refusal does not repeat it. R5.42: it says why in
        words and as a code, and nothing else."""
        for query in ("", "lead_agent=", "other=alice-web", "group=default") + tuple(
                f"lead_agent={name}" for name in ID_BREAKERS):
            status, answer = self.rig.local.gossip(query)
            self.assertEqual(status, 400, query)
            self.assertEqual(sorted(answer), ["error", "refusal_reason"])
            self.assertEqual(answer["refusal_reason"], "malformed")
            for word in ("Not", "lice", "\x1b", "aaaa"):
                self.assertNotIn(word, answer["error"], query)
        self.assertEqual(self.rig.local.gossip("lead_agent=" + "a" * 56)[0], 200)        # the longest id there is

    def test_asking_changes_nothing(self):
        """Nothing is merged, no counter and no cursor moves, no ledger counts
        it, and nothing is kept or sent."""
        events = []
        self.rig.store.subscribe(events.append)

        def state():
            return json.dumps([self.rig.mesh(), self.rig.local.health(), self.rig.store.picture(),
                               self.rig.store.cursor, self.rig.store.counter, self.rig.core.sent,
                               len(self.rig.transport.sent), self.rig.discovery.calls, self.rig.sidecar.calls,
                               self.rig.stats.snapshot()], sort_keys=True)
        before = state()
        for _ in range(3):
            for query in ("lead_agent=alice-web", "lead_agent=bob-docs", "lead_agent=carol-api", "",
                          "lead_agent=Not%20An%20Id", "group=default&lead_agent=alice-web", "group=lab&lead_agent=x"):
                self.rig.local.gossip(query)
        self.assertEqual(state(), before)
        self.assertEqual(events, [])

    def test_that_check_would_notice_a_cursor_a_counter_or_a_ledger_that_moved(self):
        def state():
            return json.dumps([self.rig.mesh(), self.rig.store.cursor, self.rig.store.counter], sort_keys=True)
        before = state()
        self.rig.store.bump()                                                # a counter
        self.assertNotEqual(state(), before)
        before = state()
        self.rig.push_from(self.peer_alice, ALICE)                           # a ledger: one more push received
        self.assertNotEqual(state(), before)
        before = state()
        self.rig.store.put_statement(self.alice.statement(self.rig.store.now_ms() + 300_000, []))   # the cursor
        self.assertNotEqual(state(), before)

    def test_it_is_served_whole_and_text_from_elsewhere_is_in_it_as_it_came(self):
        """R5.36: not trimmed. R9.16: control characters and all."""
        odd = [agent(f"\x1b[2J pr-{n} \u202e line\nfeed", "st\x00ate", account="acc\tount") for n in range(200)]
        stmt = self.alice.statement(self.rig.store.now_ms() + 300_000, odd)
        self.rig.store.put_statement(stmt)
        answer = json.loads(encode_json(self.view("alice-web")))
        (held,) = answer["group"]["lead_agent_statements"]
        self.assertEqual(len(held["signed"]["agents"]), 200)
        self.assertEqual(held, stmt.to_json())
        self.assertEqual(held["signed"]["agents"][7], {"github_account": "acc\tount", "state": "st\x00ate",
                                                       "agent_name": "\x1b[2J pr-7 \u202e line\nfeed"})


# ====================================================================== over HTTP

class OverHttpTest(unittest.TestCase):
    """R5.19 on the two routes as the local API serves them: the methods, the
    refusals, and the stale image."""

    def setUp(self):
        self.rig = ViewRig([ALICE, FRANK], groups=((GROUP, ""), (STAGING, "")))
        self.rig.push_from(self.rig.peer("alice"), ALICE, GROUP)
        self.server = Server(("127.0.0.1", 0), make_handler(self.rig.local))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Length": "0"} if method in ("PUT", "POST") else {}
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None), dict(resp.getheaders())

    def test_the_mesh_is_served_as_the_table_has_it(self):
        status, answer, headers = self.request("GET", "/v1/mesh?group=default")
        self.assertEqual((status, headers["Content-Type"]), (200, "application/json"))
        self.assertEqual(mismatches(answer, MESH), [])
        self.assertEqual(answer, json.loads(encode_json(self.rig.mesh(GROUP))))
        self.assertEqual([p["id"] for p in answer["peers"]], ["alice", None])

    def test_the_gossip_view_is_served_as_a_message(self):
        status, answer, _ = self.request("GET", "/v1/mesh/gossip?group=default&lead_agent=alice-web")
        self.assertEqual(status, 200)
        self.assertEqual(mismatches(answer, GOSSIP), [])
        self.assertEqual(sorted(answer["group"]["granges"]), ["alice", "djp3"])

    def test_the_group_parameter(self):
        for path in ("/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web"):
            join = "&" if "?" in path else "?"
            status, answer, _ = self.request("GET", path)
            self.assertEqual((status, answer["groups"]), (400, [GROUP, STAGING]), path)
            status, answer, _ = self.request("GET", f"{path}{join}group=Not%20A%20Group")
            self.assertEqual((status, answer["groups"]), (400, [GROUP, STAGING]), path)
            self.assertEqual(self.request("GET", f"{path}{join}group=lab")[0], 404, path)
            self.assertEqual(self.request("GET", f"{path}{join}group=staging")[0], 200, path)
        self.assertEqual(self.request("GET", "/v1/mesh/gossip?group=default")[0], 400)   # no lead agent

    def test_a_method_a_route_does_not_accept_is_405(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            for path in ("/v1/mesh", "/v1/mesh?group=default", "/v1/mesh/gossip?group=default&lead_agent=alice-web"):
                self.assertEqual(self.request(method, path)[0], 405, (method, path))
        self.assertEqual(self.request("GET", "/v1/mesh/gossip/alice-web")[0], 404)
        self.assertEqual(self.request("GET", "/v1/mesh/events")[0], 404)

    def test_both_answer_503_while_the_image_is_stale(self):
        """R5.16, R5.19: neither is an exception, whatever is asked."""
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.rig.fresh_state.update(stale, True)
        for path in ("/v1/mesh?group=default", "/v1/mesh", "/v1/mesh?group=lab",
                     "/v1/mesh/gossip?group=default&lead_agent=alice-web", "/v1/mesh/gossip"):
            status, answer, headers = self.request("GET", path)
            self.assertEqual((status, answer["error"]), (503, "image out of date"), path)
        self.assertEqual(self.request("POST", "/v1/mesh?group=default")[0], 503)
        self.rig.fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "same", [], "a" * 40), True)
        status, answer, _ = self.request("GET", "/v1/mesh?group=default")
        self.assertEqual((status, answer["image"]["verdict"]), (200, "fresh"))


class WithoutACoreTest(unittest.TestCase):
    """The local API of a grange that has no gossip core yet: the same table."""

    def test_the_mesh_and_the_gossip_view_fit_their_tables(self):
        store = make_store("djp3")
        app = LocalApp(store, Stats(store.clock), dict(BUILD), None, FreshnessState(30))
        mesh = app.mesh(GROUP)
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual((mesh["peers"], mesh["refusals"], mesh["image"]["commit"]), ([], [], "a" * 40))
        self.assertEqual((mesh["address"], mesh["gossip"]["neighbours"]), ("", []))
        status, answer = app.gossip("lead_agent=alice-web")
        self.assertEqual((status, mismatches(answer, GOSSIP)), (200, []))
        self.assertEqual(list(answer["group"]["granges"]), ["djp3"])


class TheCheckItselfTest(unittest.TestCase):
    def test_it_sees_a_field_over_a_field_missing_a_wrong_type_and_a_null_out_of_place(self):
        good = ViewRig({ALICE: True}).mesh()
        self.assertEqual(mismatches(good, MESH), [])
        self.assertTrue(mismatches(dict(good, extra=1), MESH))
        self.assertTrue(mismatches({k: v for k, v in good.items() if k != "cursor"}, MESH))
        self.assertTrue(mismatches(dict(good, cursor=None), MESH))
        self.assertTrue(mismatches(dict(good, cursor=True), MESH))
        self.assertTrue(mismatches(dict(good, uptime_s="4063.5"), MESH))
        self.assertTrue(mismatches(dict(good, peers=[dict(good["peers"][0], role="friend")]), MESH))
        self.assertTrue(mismatches(dict(good, peers=[dict(good["peers"][0], hint=None)]), MESH))
        self.assertEqual(mismatches(dict(good, peers=[dict(good["peers"][0], carries=None)]), MESH), [])
        self.assertTrue(mismatches(dict(good, rejected=dict(good["rejected"], statement=1.5)), MESH))
        message = ViewRig({ALICE: True}).gossip("lead_agent=alice-web")
        self.assertEqual(mismatches(message, GOSSIP), [])
        self.assertTrue(mismatches(dict(message, cursor=1), GOSSIP))
        self.assertTrue(mismatches(dict(message, group=dict(message["group"], granges={"djp3": [1, 2]})), GOSSIP))


# ================================================================ the examples of 5.5

@needs_openssl
class ExamplesTest(unittest.TestCase):
    """The examples at the end of 5.5, replayed: the team of twelve from 6.4,
    Don at 100.64.0.5, Alice at 100.64.0.6, Frank at 100.64.0.9. Don's grange
    has been up for 4063.5 seconds, and its two answers are read at that
    moment. What the replay cannot give is said where it is left out: the
    counts of a real afternoon (96 pushes, 147 statements put), and the
    numbers of example 3 that hang on which second a heartbeat last arrived."""

    UPTIME = 4063.5
    NAMES = {1: "bob", 2: "erin", 3: "gus", 4: "hana", 5: "djp3", 6: "alice", 7: "ivan", 8: "judy", 9: "frank",
             10: "lena", 11: "mia", 12: "noor"}
    EXPIRES_AT = 1798034700000                               # 14:05:00 UTC on 2026-12-23, as in 4.5

    @classmethod
    def setUpClass(cls):
        put_at = cls.UPTIME - 7.2                            # the last statement put to Don's grange: 14:00:00
        offset = cls.EXPIRES_AT / 1000 - 300 - WALL0 - put_at
        sim = cls.sim = Sim(0, agents=None, hint_lag=40.0)
        for i in range(1, 13):
            sim.add(cls.NAMES[i], ip(i), start=False, wall_offset=offset)
            sim.hostnames[ip(i)] = f"grange-{cls.NAMES[i]}"
        g = cls.g = {n.gid: n for n in sim.nodes.values()}
        don, alice, bob, frank = g["djp3"], g["alice"], g["bob"], g["frank"]
        cls.don, cls.alice, cls.frank = don, alice, frank

        # Don's grange as a running one has it: counts, the identity check, and the local API.
        cls.stats = Stats(don.clock)
        don.core.stats = cls.stats
        don.app = GossipApp(don.store, don.core, cls.stats, don.cfg, allow_source=lambda source: True,
                            identity=lambda source: source != STRANGER, log=don.logline)
        cls.sidecar = Sidecar()
        cls.local = local_app(don.store, don.core, don.app, cls.stats, don.ticker, cls.sidecar)

        don.state = DOWN                                     # its process is up, and it is not yet serving
        for n in g.values():
            if n is not don:
                sim.start(n)
        sim.run_until(1.5)
        sim.start(don)                                       # discovery, then five startup repairs
        sim.run_until(100)
        cls.alice_web = Lead(sim.superuser, "alice-web")
        cls.bob_docs = Lead(sim.superuser, "bob-docs", key_serial=2)
        for lead in (cls.alice_web, cls.bob_docs):           # the super user puts both entries to his own grange
            assert cls.local.put_key(lead.entry.to_json()) == (204, None)
        sim.run_until(200)
        forty = cls.bob_docs.statement(bob.store.now_ms() + 60_000, [agent("acme-docs-pr-7 typos", account="bob")],
                                       serial=40)
        bob.store.put_statement(forty)                       # it stands for a minute, and he signs no more
        sim.run_until(cls.UPTIME - 815)
        knock = make_store("judy", groups=don.cfg.groups).repair_request(GROUP)          # well formed, as a grange's is
        cls.stranger_status = don.app.handle(STRANGER, encode_json(knock.to_json()))[0]
        sim.run_until(cls.UPTIME - 95)
        sim.kill(frank)                                      # Frank shuts his lid
        sim.run_until(4000)                                  # still hinted online: he is a neighbour again
        assert cls.local.put_key(cls.bob_docs.entry.to_json()) == (204, None)    # put again: pushed again (R5.30)
        sim.run_until(put_at)
        cls.clock_at_put = don.store.now_ms()
        cls.twelve = cls.alice_web.statement(cls.EXPIRES_AT, [
            agent("acme-web-pr-98 fix tests", "busy", account="alice"),
            agent("acme-web-pr-102 review", "waiting", account="alice")], serial=12)
        assert cls.local.put_statement(cls.twelve.to_json()) == (204, None)
        sim.run_until(cls.UPTIME - 0.9)
        assert cls.local.put_key(cls.alice_web.entry.to_json()) == (204, None)   # and this one again, just now
        sim.run_until(cls.UPTIME)
        cls.mesh = cls.local.mesh(GROUP)
        cls.peers = {p["address"]: p for p in cls.mesh["peers"]}
        cls.attempts = list(sim.attempts)

    def sent_by_don(self, to=None, kind=None) -> list:
        return [(t, dst, k, ok) for t, src, dst, k, ok in self.attempts
                if src == self.don.addr and (to is None or dst == to) and (kind is None or k == kind)]

    # ------------------------------------------------------------------ the answer
    def test_the_answer_fits_the_table(self):
        self.assertEqual(mismatches(self.mesh, MESH), [])
        self.assertEqual((self.mesh["grange"], self.mesh["address"], self.mesh["proto"], self.mesh["group"],
                          self.mesh["groups"]), ("djp3", "100.64.0.5:7789", 4, "default", ["default"]))
        self.assertEqual(self.mesh["uptime_s"], 4063.5)
        self.assertEqual(len(self.mesh["peers"]), 11)                        # eleven peers
        self.assertEqual([p["address"] for p in self.mesh["peers"]], sorted(ip(i) for i in range(1, 13) if i != 5))
        self.assertEqual((self.mesh["duplicate_id"], self.mesh["duplicate_source"]), (False, None))
        self.assertEqual((self.mesh["gossip"]["resumes"], self.mesh["gossip"]["corrections"]), (0, 0))
        self.assertEqual(self.sidecar.calls, [])

    def test_the_lead_agents_are_those_of_the_answer_shown(self):
        self.assertLessEqual(abs(self.clock_at_put - (self.EXPIRES_AT - 300_000)), 1)    # it was 14:00:00
        self.assertEqual(lead_rows(self.mesh["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": 1798034700000,
             "agents": 2},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": None, "agents": None}])
        # each with the hash of its key, written as the hash of the super user's key is (R5.20)
        self.assertEqual([row["public_key_hash"] for row in self.mesh["lead_agents"]],
                         [keys.key_hash(self.alice_web.entry.public_key), keys.key_hash(self.bob_docs.entry.public_key)])
        for row in self.mesh["lead_agents"]:
            self.assertTrue(keys.is_key_hash(row["public_key_hash"]))
        self.assertEqual(self.mesh["local_api"], {"long_polls": 0, "statements_put": 1, "last_put_age_s": 7.2})

    def test_the_repairs_sent_are_five_at_startup_and_one_every_three_seconds(self):
        """`sent.repair` 1359 in the answer shown: 5, and 1354 ticks in 4062 seconds."""
        gossip = self.mesh["gossip"]
        self.assertEqual(gossip["sent"]["repair"], 1359)
        self.assertEqual((gossip["discovered"], gossip["live"]), (11, 10))
        self.assertEqual(gossip["discovery_age_s"], 12.0)
        self.assertEqual((gossip["neighbours"][0], len(gossip["neighbours"])), (ALICE, 5))
        self.assertLessEqual(gossip["outstanding"], 1)                       # the repair of this very moment
        self.assertGreater(gossip["sent"]["push"], 0)

    # ------------------------------------------------------------------- example 2
    def test_example_2_a_healthy_neighbour(self):
        alice = self.peers[ALICE]
        self.assertEqual((alice["id"], alice["hostname"], alice["hint"], alice["failed"], alice["carries"],
                          alice["role"]), ("alice", "grange-alice", True, False, True, "successor"))
        self.assertEqual((alice["last_ok_age_s"], alice["last_status"]), (0.8, 204))     # a push, 0.8 seconds ago
        self.assertEqual((alice["fails"], alice["last_fail_age_s"], alice["last_fail_status"], alice["last_error"]),
                         (0, None, None, ""))
        self.assertEqual(alice["sent"]["probe"], 0)
        self.assertGreater(alice["bytes_out"], 0)
        self.assertGreater(alice["bytes_in"], 0)

    def test_example_2_every_change_don_learns_is_pushed_to_her(self):
        """She is his successor. The four pushes of this replay: two key
        entries, a statement of bob-docs come by gossip, and a statement and a
        key entry put to his own grange; less what came from her."""
        alice = self.peers[ALICE]
        pushes = self.sent_by_don(ALICE, "push")
        self.assertEqual(alice["sent"]["push"], len(pushes))
        self.assertTrue(all(ok for *_, ok in pushes))
        self.assertGreaterEqual(len(pushes), 5)              # the two entries, entry again, statement 12, entry again
        for other in self.mesh["gossip"]["neighbours"][1:]:
            self.assertLessEqual(self.peers[other]["sent"]["push"], len(pushes) + 1)

    def test_example_2_his_first_repair_to_her_was_at_startup_and_repairs_go_to_any_live_peer(self):
        """R6.10 as decision 83 has it: a neighbour as much as anyone else.
        The example's text still has the first rule, under which his one
        repair to her was at startup."""
        alice = self.peers[ALICE]
        startup = self.sent_by_don(kind="repair")[:5]
        self.assertEqual({round(t, 3) for t, *_ in startup}, {1.5})          # five in parallel
        self.assertEqual(len({dst for _, dst, _, _ in startup}), 5)
        self.assertIn(ALICE, {dst for _, dst, _, _ in startup})
        in_flight = alice["sent"]["repair"] - len(self.sent_by_don(ALICE, "repair"))     # sent, not yet answered
        self.assertIn(in_flight, (0, self.mesh["gossip"]["outstanding"]))
        later = Counter(dst for t, dst, _, _ in self.sent_by_don(kind="repair") if t > 2)
        probes = self.mesh["gossip"]["sent"]["probe"]                        # a probe is a repair attempt too
        self.assertEqual(sum(later.values()) + self.mesh["gossip"]["outstanding"], 1354 + probes)
        self.assertEqual(set(later), {p["address"] for p in self.mesh["peers"]})         # every one of the eleven
        self.assertTrue(80 < later[ALICE] < 170, later[ALICE])               # about one in eleven

    def test_example_2_alice_repairs_with_dons_grange_and_was_missing_nothing(self):
        """`lag` 0: at the last repair between them nothing was lacking on her side."""
        alice = self.peers[ALICE]
        hers = [t for t, src, dst, kind, ok in self.attempts
                if src == ALICE and dst == self.don.addr and kind == "repair" and ok]
        self.assertEqual(alice["recv"]["repair"], len(hers))
        self.assertTrue(80 < len(hers) < 170, len(hers))
        self.assertEqual(alice["lag"], 0)

    def test_example_2_her_entry_was_first_and_has_been_held_since_his_startup_repairs(self):
        entry = self.peers[ALICE]["entry"]
        self.assertEqual((entry["admitted"], entry["held_for_s"]), ("first", 4061.9))
        self.assertEqual(entry["incarnation"], self.alice.store.incarnation)
        self.assertLessEqual(self.alice.store.counter - entry["counter"], 2)
        self.assertLess(entry["seen_age_s"], 15)
        for p in self.mesh["peers"]:
            if p["entry"] is not None:
                self.assertEqual(p["entry"]["admitted"], "first", p["id"])   # his grange remembered nobody

    # ------------------------------------------------------------------- example 3
    def test_example_3_a_closed_laptop(self):
        frank = self.peers[FRANK]
        self.assertEqual((frank["id"], frank["hostname"], frank["hint"], frank["failed"], frank["role"]),
                         ("frank", "grange-frank", False, True, "outside"))
        self.assertEqual((frank["last_fail_age_s"], frank["last_fail_status"], frank["last_error"]),
                         (11.0, None, "timeout"))            # the probe of 12 seconds ago gave up after one second
        self.assertIsNone(frank["last_status"])              # the most recent request between the two got no answer
        self.assertIsNone(frank["entry"])
        self.assertEqual(self.mesh["gossip"]["discovery_age_s"], 12.0)

    def test_example_3_two_probes_have_gone_out_in_all_both_to_frank(self):
        """At this refresh and the one before it. Once the control server
        reports him offline, 40 seconds after the lid closed, only the probe
        tries him."""
        self.assertEqual(self.mesh["gossip"]["sent"]["probe"], 2)
        self.assertEqual(self.peers[FRANK]["sent"]["probe"], 2)
        self.assertEqual(sum(p["sent"]["probe"] for p in self.mesh["peers"]), 2)
        closed = self.UPTIME - 95
        to_frank = [(round(t - closed, 1), kind, ok) for t, _, kind, ok in self.sent_by_don(FRANK) if t > closed]
        self.assertTrue(all(not ok for *_, ok in to_frank))
        self.assertEqual([a for a in to_frank if a[0] > 40], [(53.0, "repair", False), (83.0, "repair", False)])
        self.assertIn((31.5, "push", False), to_frank)                       # what marked him before that refresh
        self.assertEqual(self.peers[FRANK]["fails"], len(to_frank))

    def test_example_3_forgotten_lists_him_as_expired(self):
        (gone,) = self.mesh["forgotten"]
        self.assertEqual((gone["id"], gone["why"]), ("frank", "expired"))
        self.assertEqual(gone["forget_left_s"], round(600 - gone["removed_age_s"], 1))
        self.assertTrue(25 <= gone["removed_age_s"] <= 45, gone)             # sixty seconds from his last heartbeat
        self.assertEqual(gone["incarnation"], self.frank.store.incarnation)
        self.assertLessEqual(self.frank.store.counter - gone["counter"], 1)

    def test_example_3_that_leaves_ten_of_the_eleven_addresses_live(self):
        self.assertEqual((self.mesh["gossip"]["discovered"], self.mesh["gossip"]["live"]), (11, 10))
        roles = [p["role"] for p in self.mesh["peers"]]
        self.assertEqual(sorted(roles), ["neighbour"] * 4 + ["outside"] + ["pool"] * 5 + ["successor"])
        for p in self.mesh["peers"]:
            if p["address"] != FRANK:
                self.assertEqual((p["hint"], p["failed"], p["entry"] is not None), (True, False, True), p["id"])

    # ------------------------------------------------------------------- example 4
    def test_example_4_a_stranger(self):
        self.assertEqual(self.stranger_status, 403)
        self.assertEqual(self.mesh["rejected"], {"proto": 0, "group": 0, "superuser": 0, "identity": 1, "key": 0,
                                                 "statement": 0, "overflow": 0})
        self.assertEqual(self.mesh["refusals"], [
            {"source": "100.64.0.40", "address": None, "kind": "identity", "status": 403, "count": 1,
             "last_age_s": 815.0, "note": "source device does not carry the grange tag"}])
        self.assertNotIn("100.64.0.40", json.dumps(self.mesh["peers"]))      # it appears nowhere in `peers`
        self.assertTrue(all("judy" != p["id"] for p in self.mesh["peers"] if p["address"] != ip(8)))

    # ------------------------------------------------------------------- example 8
    def test_example_8_what_gossip_carries_about_one_lead_agent(self):
        status, answer = self.local.gossip("lead_agent=alice-web")
        self.assertEqual((status, mismatches(answer, GOSSIP)), (200, []))
        group = answer["group"]
        self.assertEqual((answer["proto"], group["name"], group["sending_grange"]), (4, "default", "djp3"))
        self.assertEqual(group["key_entries"], [self.alice_web.entry.to_json()])
        self.assertEqual(group["lead_agent_statements"], [self.twelve.to_json()])
        self.assertEqual(group["lead_agent_statements"][0]["signed"]["agents"], [
            {"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
            {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}])
        self.assertEqual(len(group["granges"]), 11)                          # the list of eleven granges
        self.assertEqual(sorted(group["granges"]), sorted(n for n in self.NAMES.values() if n != "frank"))
        self.assertEqual(group["granges"]["djp3"], [self.don.store.incarnation, self.don.store.counter, False])
        self.assertEqual(group["lead_agent_digest"], {"alice-web": [1, 12], "bob-docs": [2, 40]})

    def test_example_8_one_whose_last_statement_has_expired_and_one_with_no_key_entry(self):
        whole = self.local.gossip("lead_agent=alice-web")[1]["group"]
        status, answer = self.local.gossip("lead_agent=bob-docs")
        self.assertEqual(status, 200)
        self.assertEqual((answer["group"]["key_entries"], answer["group"]["lead_agent_statements"]),
                         ([self.bob_docs.entry.to_json()], []))
        status, none = self.local.gossip("lead_agent=carol-api")
        self.assertEqual(status, 200)
        self.assertEqual((none["group"]["key_entries"], none["group"]["lead_agent_statements"]), ([], []))
        for other in (answer["group"], none["group"]):                       # the same list and digest
            self.assertEqual((other["granges"], other["lead_agent_digest"]),
                             (whole["granges"], whole["lead_agent_digest"]))

    def test_example_8_no_lead_agent_or_one_that_is_no_id_is_400(self):
        self.assertEqual(self.local.gossip("")[0], 400)
        self.assertEqual(self.local.gossip("lead_agent=Not%20An%20Id")[0], 400)
        self.assertEqual(self.local.mesh(GROUP)["cursor"], self.mesh["cursor"])          # and asking changed nothing


if __name__ == "__main__":
    unittest.main()
