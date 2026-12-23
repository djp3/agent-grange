"""The four routes of section 5.5 over HTTP (R10.6): every answer checked
against the field tables, the status codes, the stale image, and the examples
of 5.5 that the unit tests of the ledger and the relay do not already replay."""
from __future__ import annotations

import http.client
import json
import threading
import time
import unittest
from dataclasses import replace

import freshness
from grange.api_gossip import GossipApp, parse_reply
from grange.api_local import LocalApp, make_handler
from grange.config import Config
from grange.freshness_watch import FreshnessState
from grange.gossip import Result
from grange.httpbase import Server
from grange.model import Record, encode_json, parse_key_entry
from grange.state import Store
from grange.stats import Stats
from grange.tailnet import NoSidecar, Relay
from grange.ticker import Ticker

from helpers import agent
from keysupport import EXAMPLE
from test_mesh import ALICE, FRANK, make_core
from test_tailnet import FakeAPI

IVAN = "100.64.0.10:7789"


class Null:
    """A field that may be null."""

    def __init__(self, spec):
        self.spec = spec


class OneOf:
    def __init__(self, *values):
        self.values = values


INT, NUM, STR, BOOL = "integer", "number", "string", "boolean"
SENT = {"push": INT, "repair": INT, "probe": INT}
RECORD = {"incarnation": INT, "rev": INT, "counter": INT, "seen_age_s": NUM, "farm_age_s": Null(NUM),
          "farm_stale": BOOL, "agents": INT, "held_for_s": NUM, "admitted": OneOf("first", "restart", "readmit"),
          "key": BOOL}
MESH = {
    "grange": STR, "address": STR, "group": STR, "proto": INT,
    "incarnation": INT, "rev": INT, "counter": INT, "cursor": INT, "uptime_s": NUM,
    "key": BOOL, "superuser_public_key_hash": Null(STR),
    "key_entries": [{"grange": STR, "key_serial": INT, "in_record": BOOL}],
    "image": {"commit": STR, "tag": STR, "tag_commit": Null(STR),
              "verdict": OneOf("fresh", "ahead", "unverifiable", "unknown")},
    "freshness": {"last_polled": Null(STR), "last_summary": STR, "recheck_seconds": NUM, "polls": INT,
                  "consecutive_unchanged_polls": INT},
    "farm": {"last_push_age_s": Null(NUM), "pushes": INT, "stale": BOOL, "agents": INT},
    "local_api": {"long_polls": INT},
    "gossip": {"sent": SENT, "outstanding": INT, "neighbours": [STR], "discovered": INT, "live": INT,
               "last_ok_age_s": Null(NUM), "discovery_age_s": Null(NUM), "resumes": INT, "corrections": INT},
    "duplicate_id": BOOL, "duplicate_source": Null(STR),
    "peers": [{
        "address": STR, "id": Null(STR), "hostname": STR, "hint": BOOL, "failed": BOOL,
        "role": OneOf("successor", "neighbour", "pool", "outside"),
        "last_ok_age_s": Null(NUM), "last_status": Null(INT),
        "fails": INT, "last_fail_age_s": Null(NUM), "last_fail_status": Null(INT), "last_error": STR,
        "sent": SENT, "recv": {"push": INT, "repair": INT}, "bytes_out": INT, "bytes_in": INT,
        "lag": Null(INT), "record": Null(RECORD),
    }],
    "forgotten": [{"id": STR, "why": OneOf("expired", "left"), "removed_age_s": NUM, "forget_left_s": NUM,
                   "incarnation": INT, "counter": INT}],
    "rejected": {"proto": INT, "group": INT, "superuser": INT, "identity": INT, "key": INT, "overflow": INT},
    "refusals": [{"source": STR, "address": Null(STR),
                  "kind": OneOf("proto", "group", "superuser", "identity", "key", "overflow"),
                  "status": OneOf(403, 409, 413), "count": INT, "last_age_s": NUM, "note": STR}],
}
PING_RESULT = {"ok": BOOL, "latency_ms": Null(NUM), "path": OneOf("direct", "derp", "peer_relay", None),
               "endpoint": STR, "derp_region_id": Null(INT), "derp_region_code": STR, "error": STR}
TAILNET = {
    "state": OneOf("ok", "no-control", "no-socket", "logged-out", "unknown"), "state_age_s": Null(NUM),
    "reachable": BOOL, "unreachable_for_s": Null(NUM), "status_age_s": Null(NUM),
    "backend": STR, "version": STR, "health": [STR], "online": Null(BOOL), "tagged": Null(BOOL),
    "ip": STR, "home_derp": STR, "home_derp_id": Null(INT),
    "bytes": {"direct": INT, "derp": INT, "peer_relay": INT},
    "devices": [{"ip": STR, "address": STR, "hostname": STR, "online": BOOL, "active": BOOL, "cur_addr": STR,
                 "relay": STR, "peer_relay": STR, "rx": INT, "tx": INT, "last_handshake_age_s": Null(NUM),
                 "ping": Null(dict(PING_RESULT, age_s=NUM))}],
}
PING = dict(PING_RESULT, peer=Null(STR), address=STR)
GOSSIP_TOP = ["proto", "group", "superuser_public_key_hash", "from", "digest", "records",
              "key_entries"]                                                                  # 5.3, in its order
BODY = ["proto", "group", "grange", "incarnation", "counter", "rev", "farm_age_s", "farm_stale", "leaving", "key",
        "agents"]                                                                             # 4.2, in its order


def mismatches(value, spec, where="answer") -> list:
    """Every way `value` departs from `spec`: a field over, a field missing,
    a wrong type, a null where none is allowed."""
    if isinstance(spec, Null):
        return [] if value is None else mismatches(value, spec.spec, where)
    if isinstance(spec, OneOf):
        return [] if any(value is v or (v is not None and value == v and type(value) is type(v))
                         for v in spec.values) else [f"{where}: {value!r} is not one of {spec.values}"]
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


def body(gid, inc=100, counter=1, rev=1, agents=(), leaving=False):
    return Record(grange=gid, incarnation=inc, counter=counter, rev=rev, farm_age_s=None,
                  farm_stale=False, leaving=leaving, agents=tuple(agents))


class ViewsTest(unittest.TestCase):
    """Don's grange with three discovered addresses: Alice, his successor;
    Frank, whose laptop is closed; and Ivan."""

    def setUp(self):
        self.core, self.clock, self.discovery = make_core({ALICE: True, FRANK: False, IVAN: True})
        self.discovery.hostnames = {ALICE: "grange-alice", FRANK: "grange-frank", IVAN: "grange-ivan"}
        self.store = self.core.store
        self.stats = self.core.stats
        self.api = FakeAPI()
        self.relay = Relay(self.api, "tag:grange", 7789, self.clock)
        self.gossip = GossipApp(self.store, self.core, self.stats, self.store.cfg,
                                allow_source=lambda ip: ip.startswith("100."),
                                identity=lambda ip: ip != "100.64.0.40", log=lambda m: None)
        self.fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                                    "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        build = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
        self.app = LocalApp(self.store, self.stats, build, self.fresh_cfg, self.fresh_state, core=self.core,
                            gossip_app=self.gossip, ticker=Ticker(self.store, self.clock, log=lambda m: None),
                            sidecar=self.relay)
        self.server = Server(("127.0.0.1", 0), make_handler(self.app))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, raw=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=raw, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None), dict(resp.getheaders())

    def get(self, path):
        status, answer, _ = self.request("GET", path)
        self.assertEqual(status, 200, answer)
        return answer

    def peer(self, addr):
        return {p["address"]: p for p in self.get("/v1/mesh")["peers"]}[addr]

    def from_peer(self, store, message, ip):
        return self.gossip.handle(ip, encode_json(message.to_json()))

    def a_working_afternoon(self):
        """Alice gossips, Frank's laptop closes and his record expires, and a
        device without the tag knocks once."""
        alice = Store(Config(grange_id="alice"), self.clock, log=lambda m: None)
        frank = Store(Config(grange_id="frank"), self.clock, log=lambda m: None)
        stranger = Store(Config(grange_id="judy"), self.clock, log=lambda m: None)
        self.store.set_agents([agent("acme-web-pr-98 fix tests"), agent("acme-web-pr-102 review", "waiting")])
        alice.set_agents([agent("acme-web-pr-7 docs", "idle", owner="alice")])
        self.from_peer(frank, frank.push_message([frank.own_body()]), "100.64.0.9")
        self.from_peer(stranger, stranger.repair_request(), "100.64.0.40")
        self.clock.advance(self.store.cfg.expire_s + 0.5)
        self.assertEqual(self.store.expire(), ["frank"])
        self.clock.advance(18.2)
        self.core.repair(FRANK, kind="probe")                       # the probe at the last discovery refresh
        self.clock.advance(1.0)
        self.core.transport.sent[-1][3](Result(False, None, None, "timeout"))
        self.clock.advance(10.2)
        self.from_peer(alice, alice.repair_request(), "100.64.0.6")
        self.clock.advance(0.8)
        self.from_peer(alice, alice.push_message([alice.own_body()]), "100.64.0.6")
        return alice

    # ------------------------------------------------------------ GET /v1/mesh
    def test_every_field_of_the_table_and_no_other(self):
        self.a_working_afternoon()
        mesh = self.get("/v1/mesh")
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual((mesh["grange"], mesh["address"], mesh["group"], mesh["proto"]),
                         ("djp3", "100.64.0.5:7789", "default", 2))
        self.assertEqual([p["address"] for p in mesh["peers"]], [IVAN, ALICE, FRANK])     # byte order
        self.assertEqual(mesh["image"], {"commit": "a" * 40, "tag": "agent-grange-latest",
                                         "tag_commit": None, "verdict": "unknown"})
        self.assertEqual(mesh["farm"]["agents"], 2)
        self.assertEqual((mesh["gossip"]["discovered"], mesh["gossip"]["live"]), (3, 2))
        health = self.get("/health")
        self.assertEqual((health["peers_discovered"], health["peers_live"], health["rejected"]),
                         (mesh["gossip"]["discovered"], mesh["gossip"]["live"], mesh["rejected"]))

    def test_an_empty_grange_fits_the_table_too(self):
        self.assertEqual(mismatches(self.get("/v1/mesh"), MESH), [])

    def test_agents_are_a_count_and_never_a_name(self):
        self.a_working_afternoon()
        status, answer, _ = self.request("GET", "/v1/mesh")
        text = json.dumps(answer)
        for word in ("acme-web", "fix tests", "review", "docs", "owner", "waiting"):
            self.assertNotIn(word, text)
        self.assertIn("acme-web-pr-98 fix tests", json.dumps(self.get("/v1/agents")))   # the board still has them

    def test_answering_the_mesh_never_calls_the_daemon(self):
        self.a_working_afternoon()
        for _ in range(5):
            self.get("/v1/mesh")
            self.clock.advance(3)
        self.assertEqual(self.api.calls, [])

    def test_example_2_a_healthy_neighbour(self):
        self.a_working_afternoon()
        alice = self.peer(ALICE)
        self.assertEqual((alice["id"], alice["hostname"], alice["hint"], alice["failed"], alice["role"]),
                         ("alice", "grange-alice", True, False, "successor"))
        self.assertEqual((alice["last_ok_age_s"], alice["last_status"]), (0.0, 204))       # a push, just now
        self.assertEqual((alice["fails"], alice["last_fail_age_s"], alice["last_error"]), (0, None, ""))
        self.assertEqual(alice["recv"], {"push": 1, "repair": 1})
        self.assertEqual(alice["lag"], 1)              # her repair found her one record short: this grange's own
        self.assertEqual(alice["record"]["admitted"], "first")
        self.assertEqual(alice["record"]["agents"], 1)

    def test_example_3_a_closed_laptop(self):
        self.a_working_afternoon()
        mesh = self.get("/v1/mesh")
        frank = {p["address"]: p for p in mesh["peers"]}[FRANK]
        self.assertEqual((frank["id"], frank["hint"], frank["failed"], frank["role"]), ("frank", False, True, "outside"))
        self.assertEqual((frank["last_fail_age_s"], frank["last_fail_status"], frank["last_error"]),
                         (11.0, None, "timeout"))
        self.assertIsNone(frank["last_status"])        # the most recent request between the two got no answer
        self.assertEqual(frank["sent"], {"push": 0, "repair": 0, "probe": 1})
        self.assertIsNone(frank["record"])
        (gone,) = mesh["forgotten"]
        self.assertEqual((gone["id"], gone["why"], gone["removed_age_s"], gone["forget_left_s"]),
                         ("frank", "expired", 30.2, 569.8))
        self.assertEqual(mesh["gossip"]["sent"]["probe"], 1)

    def test_example_4_a_stranger(self):
        self.a_working_afternoon()
        mesh = self.get("/v1/mesh")
        self.assertEqual(mesh["rejected"]["identity"], 1)
        (refusal,) = mesh["refusals"]
        self.assertEqual((refusal["source"], refusal["address"], refusal["kind"], refusal["status"], refusal["count"]),
                         ("100.64.0.40", None, "identity", 403, 1))
        self.assertEqual(refusal["note"], "source device does not carry the grange tag")
        self.assertNotIn("100.64.0.40", json.dumps(mesh["peers"]))

    # ------------------------------------------------------ GET /v1/mesh/gossip
    def gossip_of(self, gid):
        """The answer for one id, which is also a message this grange's own
        checks of an incoming repair response take (R9.10)."""
        answer = self.get(f"/v1/mesh/gossip?grange={gid}")
        self.assertEqual(list(answer), GOSSIP_TOP)
        self.assertIsNotNone(parse_reply(encode_json(answer), self.store.cfg))
        return answer

    def test_example_8_what_gossip_carries_about_one_grange(self):
        """R5.36: the top section, the full digest, and one record whole."""
        self.a_working_afternoon()
        answer = self.gossip_of("alice")
        self.assertEqual((answer["proto"], answer["group"], answer["superuser_public_key_hash"], answer["from"]),
                         (2, "default", None, "djp3"))
        self.assertEqual(sorted(answer["digest"]), ["alice", "djp3"])              # Frank's record has expired
        (record,) = answer["records"]
        self.assertEqual(list(record), BODY)
        self.assertEqual((record["grange"], record["key"], record["leaving"]), ("alice", None, False))
        self.assertEqual(record["agents"], [{"owner": "alice", "name": "acme-web-pr-7 docs", "state": "idle"}])
        mine = self.gossip_of("djp3")                                                 # its own id: as it pushes it
        (own,) = mine["records"]
        self.assertEqual((own["grange"], own["incarnation"], own["rev"], own["counter"]),
                         ("djp3", self.store.incarnation, self.store.rev, self.store.counter))
        self.assertEqual([a["name"] for a in own["agents"]], ["acme-web-pr-98 fix tests", "acme-web-pr-102 review"])
        self.assertEqual(mine["digest"], answer["digest"])
        for gid in ("frank", "zed"):                                               # expired, and never heard of
            none = self.gossip_of(gid)
            self.assertEqual((none["records"], none["digest"]), ([], answer["digest"]))

    def test_the_digest_and_the_body_are_of_one_moment(self):
        """R5.36: the digest's entry for the id has the body's versions, however old."""
        self.a_working_afternoon()
        first = self.gossip_of("alice")
        self.clock.advance(41.5)
        for gid in ("alice", "djp3"):
            answer = self.gossip_of(gid)
            (record,) = answer["records"]
            self.assertEqual(answer["digest"][gid], [record["incarnation"], record["counter"], record["rev"],
                                                     record["farm_age_s"]])
        aged = self.gossip_of("alice")
        self.assertEqual(aged["records"][0]["farm_age_s"], first["records"][0]["farm_age_s"] + 41.5)
        self.assertEqual(aged["records"][0]["counter"], first["records"][0]["counter"])   # the stored liveness

    def test_a_key_entry_is_in_it_whole(self):
        self.store.set_key(parse_key_entry(EXAMPLE["entry"]))
        answer = self.get("/v1/mesh/gossip?grange=djp3")
        self.assertEqual(answer["records"][0]["key"], EXAMPLE["entry"])
        self.assertEqual(answer["key_entries"], [])                             # nothing is carried for itself

    def test_it_shows_the_entry_a_message_to_that_grange_would_carry(self):
        """R5.36, R5.38: the one remembered for the id, while its record does not show it."""
        self.a_working_afternoon()
        hers = replace(parse_key_entry(EXAMPLE["entry"]), grange="alice")       # not signed; the Store does not ask
        self.assertEqual(self.get("/v1/mesh/gossip?grange=alice")["key_entries"], [])
        self.store.set_key(hers)
        answer = self.get("/v1/mesh/gossip?grange=alice")
        self.assertEqual((answer["key_entries"], answer["records"][0]["key"]), ([hers.to_json()], None))
        self.assertEqual(self.get("/v1/mesh/gossip?grange=frank")["key_entries"], [])
        self.assertEqual(self.get("/v1/mesh")["key_entries"], [{"grange": "alice", "key_serial": 1, "in_record": False}])

    def test_asking_changes_nothing(self):
        """R5.36: nothing is merged, moved, counted, kept, or sent, and the daemon is not read."""
        self.a_working_afternoon()
        events = []
        self.store.subscribe(events.append)

        def state():
            mesh = self.get("/v1/mesh")
            return (mesh, self.get("/health"), self.get("/v1/agents"), len(self.core.transport.sent),
                    list(self.api.calls))
        before = state()
        for query in ("alice", "djp3", "frank", "zed", "", "Not%20An%20Id"):
            self.request("GET", f"/v1/mesh/gossip?grange={query}")
        self.assertEqual(state(), before)
        self.assertEqual(events, [])

    def test_gossip_refusals(self):
        """R5.36: the parameter is required and follows the rule for GRANGE_ID. A refusal does not repeat it."""
        for query in ("", "?grange=", "?other=alice", "?grange=Alice", "?grange=Not%20An%20Id", "?grange=alice%0A",
                      "?grange=%20alice", "?grange=-alice", "?grange=" + "a" * 57, "?grange=%1B%5B2J",
                      "?grange=alice&grange="):
            status, answer, _ = self.request("GET", "/v1/mesh/gossip" + query)
            self.assertEqual(status, 400, query)
            self.assertEqual(list(answer), ["error"])
            self.assertTrue(answer["error"].startswith("grange must be a grange id"))
            self.assertNotIn("lice", answer["error"])
        self.assertEqual(self.request("GET", "/v1/mesh/gossip?grange=" + "a" * 56)[0], 200)
        status, answer, _ = self.request("GET", "/v1/mesh/gossip?grange=zed&grange=djp3")     # the last one counts
        self.assertEqual((status, [r["grange"] for r in answer["records"]]), (200, ["djp3"]))

    # --------------------------------------------------------- GET /v1/tailnet
    def test_tailnet_fits_its_table_and_joins_the_mesh_on_address(self):
        self.relay.ping(ALICE, "alice")
        tailnet = self.get("/v1/tailnet")
        self.assertEqual(mismatches(tailnet, TAILNET), [])
        self.assertEqual((tailnet["state"], tailnet["reachable"], tailnet["ip"]), ("ok", True, "100.64.0.5"))
        self.assertEqual({d["address"] for d in tailnet["devices"]}, {p["address"] for p in self.get("/v1/mesh")["peers"]})

    def test_the_daemon_silent_is_still_200(self):
        self.get("/v1/tailnet")
        self.api.down = True
        self.clock.advance(3)
        tailnet = self.get("/v1/tailnet")
        self.assertEqual(mismatches(tailnet, TAILNET), [])
        self.assertEqual((tailnet["reachable"], tailnet["state"], len(tailnet["devices"])), (False, "no-socket", 3))

    # ---------------------------------------------------- POST /v1/tailnet/ping
    def test_a_ping_by_id_by_address_and_by_address_without_its_port(self):
        self.a_working_afternoon()
        for peer in ("alice", "100.64.0.6:7789", "100.64.0.6"):
            status, answer, _ = self.request("POST", f"/v1/tailnet/ping?peer={peer}")
            self.assertEqual(status, 200, answer)
            self.assertEqual(mismatches(answer, PING), [])
            self.assertEqual((answer["peer"], answer["address"], answer["ok"], answer["path"]),
                             ("alice", ALICE, True, "direct"))
        status, answer, _ = self.request("POST", "/v1/tailnet/ping?peer=100.64.0.10")
        self.assertEqual((status, answer["peer"], answer["path"], answer["derp_region_code"]),
                         (200, None, "derp", "headscale"))                       # no id is bound to ivan yet

    def test_example_6_no_pong_and_a_second_ping_meanwhile(self):
        del self.api.pongs["100.64.0.10"]
        status, answer, _ = self.request("POST", "/v1/tailnet/ping?peer=100.64.0.10")
        self.assertEqual((status, answer["ok"], answer["latency_ms"], answer["path"]), (200, False, None, None))
        self.assertEqual(mismatches(answer, PING), [])
        self.api.hold = threading.Event()
        first = []
        t = threading.Thread(target=lambda: first.append(self.request("POST", "/v1/tailnet/ping?peer=100.64.0.6")))
        t.start()
        deadline = time.monotonic() + 2
        while not [c for c in self.api.calls if c == "ping 100.64.0.6"] and time.monotonic() < deadline:
            time.sleep(0.01)
        status, answer, _ = self.request("POST", "/v1/tailnet/ping?peer=100.64.0.10")
        self.assertEqual((status, answer), (429, {"error": "one ping at a time"}))
        self.api.hold.set()
        t.join(5)
        self.assertEqual(first[0][0], 200)

    def test_ping_refusals(self):
        for query in ("", "?peer=", "?peer=%20", "?other=alice", "?peer=" + "x" * 257):
            status, answer, _ = self.request("POST", "/v1/tailnet/ping" + query)
            self.assertEqual(status, 400, query)
            self.assertIn("peer must be", answer["error"])
        status, answer, _ = self.request("POST", "/v1/tailnet/ping?peer=zed")
        self.assertEqual((status, answer), (404, {"error": "no discovered address matches 'zed'"}))
        self.assertEqual(self.request("POST", "/v1/tailnet/ping?peer=100.64.0.40")[0], 404)   # not discovered
        self.api.down = True
        self.assertEqual(self.request("POST", "/v1/tailnet/ping?peer=100.64.0.6")[0], 502)
        self.assertEqual(self.api.calls, ["ping 100.64.0.6"])        # nothing but a discovered address is pinged

    def test_a_ping_takes_no_body_and_ignores_a_small_one(self):
        status, _, _ = self.request("POST", "/v1/tailnet/ping?peer=100.64.0.6", raw=b'{"peer": "zed"}',
                                    headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/v1/tailnet/ping?peer=100.64.0.6")
        conn.putheader("Content-Length", str(1 << 20))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

    # ------------------------------------------------------------- all four
    def test_methods(self):
        for method, path in (("POST", "/v1/mesh"), ("PUT", "/v1/mesh"), ("DELETE", "/v1/mesh"),
                             ("POST", "/v1/mesh/gossip?grange=alice"), ("PUT", "/v1/mesh/gossip"),
                             ("DELETE", "/v1/mesh/gossip?grange=alice"),
                             ("POST", "/v1/tailnet"), ("PUT", "/v1/tailnet"), ("PATCH", "/v1/tailnet"),
                             ("GET", "/v1/tailnet/ping"), ("PUT", "/v1/tailnet/ping"), ("DELETE", "/v1/tailnet/ping")):
            headers = {"Content-Length": "0"} if method in ("PUT", "POST") else {}
            status, answer, _ = self.request(method, path, headers=headers)
            self.assertEqual(status, 405, (method, path, answer))
        self.assertEqual(self.request("GET", "/v1/mesh/events")[0], 404)
        self.assertEqual(self.request("GET", "/v1/mesh/gossip/alice")[0], 404)
        self.assertEqual(self.request("DELETE", "/nowhere")[0], 404)

    def test_example_9_all_four_are_503_while_the_image_is_stale(self):
        self.get("/v1/tailnet")
        calls = list(self.api.calls)
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, True)
        self.clock.advance(5)
        for method, path in (("GET", "/v1/mesh"), ("GET", "/v1/tailnet"), ("POST", "/v1/tailnet/ping?peer=100.64.0.6"),
                             ("GET", "/v1/mesh/gossip?grange=alice"), ("GET", "/v1/mesh/gossip"), ("GET", "/health")):
            status, answer, headers = self.request(method, path)
            self.assertEqual((status, answer["error"], headers.get("Retry-After")), (503, "image out of date", "60"))
            self.assertEqual(answer["tag_commit"], "b" * 40)
        self.assertEqual(self.api.calls, calls)                      # and the daemon is not read or pinged for them
        self.fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "same", [], "a" * 40), True)
        self.assertEqual(self.get("/v1/mesh")["image"]["verdict"], "fresh")


class WithoutACoreOrASidecarTest(unittest.TestCase):
    """The local API as plain mode and the older tests build it."""

    def setUp(self):
        self.core, self.clock, _ = make_core({ALICE: True})
        build = {"repo": "o/r", "branch": "main", "commit": "c" * 40, "dirty": False}
        self.plain = LocalApp(self.core.store, self.core.stats, build, None, FreshnessState(30),
                              core=self.core, sidecar=NoSidecar())
        self.bare = LocalApp(self.core.store, self.core.stats, build, None, FreshnessState(30))

    def test_plain_mode(self):
        tailnet = self.plain.sidecar.tailnet()
        self.assertEqual(mismatches(tailnet, TAILNET), [])
        self.assertEqual((tailnet["state"], tailnet["reachable"], tailnet["devices"]), ("unknown", False, []))
        self.assertEqual(self.plain.ping("peer=100.64.0.6")[0], 502)
        self.assertEqual(mismatches(self.plain.mesh(), MESH), [])
        self.assertEqual(self.plain.mesh()["peers"][0]["hostname"], "")

    def test_no_core_at_all(self):
        mesh = self.bare.mesh()
        self.assertEqual(mismatches(mesh, MESH), [])
        self.assertEqual((mesh["peers"], mesh["refusals"], mesh["image"]["commit"]), ([], [], "c" * 40))
        status, answer = self.bare.gossip("grange=djp3")
        self.assertEqual((status, list(answer["digest"]), answer["records"][0]["grange"]), (200, ["djp3"], "djp3"))
        self.assertEqual(self.bare.ping("peer=alice")[0], 404)


class TheCheckItselfTest(unittest.TestCase):
    def test_it_sees_a_field_over_a_field_missing_and_a_wrong_type(self):
        good = NoSidecar().tailnet()
        self.assertEqual(mismatches(good, TAILNET), [])
        self.assertTrue(mismatches(dict(good, extra=1), TAILNET))
        self.assertTrue(mismatches({k: v for k, v in good.items() if k != "ip"}, TAILNET))
        self.assertTrue(mismatches(dict(good, reachable=None), TAILNET))
        self.assertTrue(mismatches(dict(good, state="fine"), TAILNET))
        self.assertTrue(mismatches(dict(good, status_age_s=True), TAILNET))
        self.assertTrue(mismatches(dict(good, bytes={"direct": 1.5, "derp": 0, "peer_relay": 0}), TAILNET))


if __name__ == "__main__":
    unittest.main()
