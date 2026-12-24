"""The local API (5.1, 5.2, 5.4, 5.5, 5.6), by calling `LocalApp` where that
is all of a route, and on an in-process server on loopback for what only HTTP
shows: the limit on a body before it is read, the methods a route accepts,
and the 503 of a stale image.

  PUT /v1/statement   each refusal of R5.1 in its order, and 204 (R5.3)
  PUT /v1/key         each refusal of R5.29 in its order, and 204 (R5.30)
  GET /v1/agents      the long-poll parameters (R5.7, R5.8)
  GET /health         R5.14
  GET /v1/mesh        every field of the table in 5.5 (R5.19, R5.20)
  GET /v1/mesh/gossip what gossip carries about one lead agent (R5.36)
"""
import http.client
import json
import threading
import time
import unittest

import freshness
from grange import keys
from grange.api_gossip import GossipApp
from grange.api_local import LocalApp, make_handler, parse_long_poll
from grange.clock import FakeClock, SystemClock
from grange.freshness_watch import FreshnessState
from grange.gossip import Core
from grange.httpbase import Server
from grange.model import ValidationError, encode_json, parse_gossip
from grange.state import Store
from grange.stats import Stats
from grange.ticker import Ticker

from helpers import agent, board, listed, make_store
from keysupport import EXAMPLE, Lead, Signer, needs_openssl

KEY = EXAMPLE["group_superuser_public_key"]
KEY_HASH = EXAMPLE["group_superuser_public_key_hash"]
ENTRY = EXAMPLE["key_entry"]
STATEMENT = EXAMPLE["statement"]
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
COUNTERS = ["group", "identity", "key", "overflow", "proto", "statement", "superuser"]
NO_REJECTIONS = dict.fromkeys(COUNTERS, 0)
OWN, ALICE, BOB = "100.64.0.5:7789", "100.64.0.6:7789", "100.64.0.9:7789"
ALICE_IP, STRANGER_IP = "100.64.0.6", "100.64.0.40"
HOURS_72_MS = 72 * 3600 * 1000


class Local(unittest.TestCase):
    """The local API of the grange `djp3`, on a clock the test moves."""
    groups = (("default", KEY),)

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.stats = Stats(self.clock)
        self.app = LocalApp(self.store, self.stats, BUILD)

    def put_statement(self, value) -> tuple:
        """(status, why) as the route answers it: a body that is not a
        well-formed statement is the 400 the handler makes of it."""
        try:
            return self.app.put_statement(value.to_json() if hasattr(value, "to_json") else value)
        except ValidationError as e:
            return e.status, e.message

    def put_key(self, value) -> tuple:
        try:
            return self.app.put_key(value.to_json() if hasattr(value, "to_json") else value)
        except ValidationError as e:
            return e.status, e.message

    def later(self, seconds: float = 300) -> int:
        """A time `seconds` ahead of this grange's clock, as `expires_at` writes one."""
        return self.store.now_ms() + int(seconds * 1000)

    def state(self) -> tuple:
        """All that a refusal must leave as it was."""
        return (self.store.picture(), [self.store.mesh_view(name) for name in self.store.cfg.group_names],
                list(self.store.events), self.app.health())

    def kinds(self) -> list:
        """What the Store has handed on to be pushed, in order (R6.23)."""
        return [event.kind for event in self.store.events]


# --------------------------------------------------------------------------- GET /v1/agents: parameters

class LongPollParametersTest(unittest.TestCase):
    """R5.7, R5.8: (after, how long to wait)."""

    def test_wait_defaults_to_30_which_is_also_its_maximum(self):
        """R5.7: a larger value is treated as 30."""
        self.assertEqual(parse_long_poll("after=5"), (5, 30.0))
        self.assertEqual(parse_long_poll("after=5&wait=30"), (5, 30.0))
        self.assertEqual(parse_long_poll("after=5&wait=90"), (5, 30.0))            # a larger value is treated as 30
        self.assertEqual(parse_long_poll("after=5&wait=30.001"), (5, 30.0))
        self.assertEqual(parse_long_poll("after=5&wait=1e400"), (5, 30.0))
        self.assertEqual(parse_long_poll("after=5&wait=12.5"), (5, 12.5))
        self.assertEqual(parse_long_poll("wait=7&after=9124"), (9124, 7.0))

    def test_wait_0_answers_immediately(self):
        """R5.7."""
        self.assertEqual(parse_long_poll("after=5&wait=0"), (5, 0.0))
        self.assertEqual(parse_long_poll("after=5&wait=0.0"), (5, 0.0))

    def test_without_after_or_with_after_0_it_answers_immediately(self):
        """R5.7."""
        self.assertEqual(parse_long_poll(""), (None, 0.0))
        self.assertEqual(parse_long_poll("wait=10"), (None, 0.0))
        self.assertEqual(parse_long_poll("after=0&wait=10"), (0, 0.0))
        self.assertEqual(parse_long_poll("after=0"), (0, 0.0))
        self.assertEqual(parse_long_poll("after=000&wait=30"), (0, 0.0))

    def test_an_after_that_is_not_a_non_negative_integer_is_400(self):
        """R5.7."""
        for query in ("after=-1", "after=x", "after=1.5", "after=", "after=1e3", "after=0x10", "after=%2B3",
                      "after=one", "after=1,000", "after=-5&wait=1"):
            with self.assertRaises(ValidationError, msg=query) as cm:
                parse_long_poll(query)
            self.assertEqual(cm.exception.status, 400, query)

    def test_a_wait_that_is_not_a_non_negative_number_is_400(self):
        """R5.7."""
        for query in ("wait=-1", "wait=soon", "wait=nan", "wait=", "after=1&wait=-0.5", "after=1&wait=-inf",
                      "wait=1s"):
            with self.assertRaises(ValidationError, msg=query) as cm:
                parse_long_poll(query)
            self.assertEqual(cm.exception.status, 400, query)

    def test_any_cursor_a_grange_can_have_is_an_after(self):
        """R5.8: less than the cursor, equal to it, or greater after a restart."""
        for after in (1, 2, 381, 9124, 10 ** 12):
            self.assertEqual(parse_long_poll(f"after={after}&wait=1"), (after, 1.0))

    def test_parameters_this_route_does_not_know_are_not_its_business(self):
        """R5.7: `after` and `wait` are all it reads."""
        self.assertEqual(parse_long_poll("after=5&wait=2&group=default&x=1"), (5, 2.0))


class LongPollTest(Local):
    """R5.7, R5.8, with what `parse_long_poll` gives handed to the Store as the route does."""

    def ask(self, query: str) -> tuple:
        started = time.monotonic()
        picture = self.store.wait_for(*parse_long_poll(query))
        return picture, time.monotonic() - started

    def test_a_restarted_grange_starts_its_cursor_from_1(self):
        """R5.8."""
        self.assertEqual(self.store.picture()["cursor"], 1)
        self.assertEqual(Store(self.store.cfg, self.clock, log=lambda m: None).picture()["cursor"], 1)

    def test_only_after_equal_to_the_cursor_waits(self):
        """After less than the cursor means something changed, and greater
        that the grange restarted: both are answered immediately."""
        cursor = self.store.picture()["cursor"]
        for query in ("", "wait=30", "after=0&wait=30", f"after={cursor + 1}&wait=30", f"after={cursor + 500}",
                      f"after={cursor}&wait=0"):
            picture, took = self.ask(query)
            self.assertLess(took, 5.0, query)
            self.assertEqual(picture["cursor"], cursor)
        picture, took = self.ask(f"after={cursor}&wait=0.3")
        self.assertGreaterEqual(took, 0.25)
        self.assertLess(took, 5.0)
        self.assertEqual(picture["cursor"], cursor)             # the current picture either way


# --------------------------------------------------------------------------- the group a mesh route is about

class GroupOfOneTest(Local):
    """R5.19, for a grange that carries one group."""

    def test_that_one_is_taken_when_the_parameter_is_left_out(self):
        """R5.19."""
        self.assertEqual(self.app.group_of(""), ("default", None))
        self.assertEqual(self.app.group_of("lead_agent=alice-web"), ("default", None))

    def test_it_may_be_named(self):
        """R5.19."""
        self.assertEqual(self.app.group_of("group=default"), ("default", None))
        self.assertEqual(self.app.group_of("lead_agent=alice-web&group=default"), ("default", None))

    def test_a_group_it_does_not_carry_is_404(self):
        """R5.19."""
        name, refusal = self.app.group_of("group=staging")
        self.assertIsNone(name)
        self.assertEqual(refusal[0], 404)
        self.assertIsInstance(refusal[1]["error"], str)

    def test_a_name_that_breaks_the_rule_is_400(self):
        """R5.19, with the rule of section 7."""
        for query in ("group=Default", "group=", "group=-default", "group=default-", "group=de%20fault",
                      "group=default%0A", "group=" + "x" * 57, "group=%1B%5B2J"):
            name, refusal = self.app.group_of(query)
            self.assertIsNone(name, query)
            self.assertEqual(refusal[0], 400, query)


class GroupOfSeveralTest(Local):
    """R5.19, for a grange that carries several."""
    groups = (("staging", ""), ("default", KEY), ("scratch", ""))

    def test_leaving_it_out_is_400_and_the_refusal_lists_the_groups_carried(self):
        """R5.19."""
        for query in ("", "lead_agent=alice-web", "groups=default", "Group=default"):
            name, refusal = self.app.group_of(query)
            self.assertIsNone(name)
            status, body = refusal
            self.assertEqual(status, 400, query)
            self.assertIsInstance(body["error"], str)
            self.assertEqual(sorted(body["groups"]), ["default", "scratch", "staging"])

    def test_each_group_carried_can_be_named(self):
        """R5.19."""
        for group in ("staging", "default", "scratch"):
            self.assertEqual(self.app.group_of(f"group={group}"), (group, None))
            self.assertEqual(self.app.group_of(f"lead_agent=alice-web&group={group}"), (group, None))

    def test_a_name_that_breaks_the_rule_is_400_and_lists_them_too(self):
        """R5.19: so is a name that breaks the rule for one."""
        for query in ("group=Default", "group=", "group=default%0A", "group=de%20fault"):
            name, (status, body) = self.app.group_of(query)
            self.assertEqual((name, status), (None, 400), query)
            self.assertEqual(sorted(body["groups"]), ["default", "scratch", "staging"])

    def test_a_group_not_carried_is_404(self):
        """R5.19."""
        for query in ("group=other", "group=default-2", "group=stagin"):
            name, (status, body) = self.app.group_of(query)
            self.assertEqual((name, status), (None, 404), query)
            self.assertIsInstance(body["error"], str)


# --------------------------------------------------------------------------- PUT /v1/statement

@needs_openssl
class Signed(Local):
    """With keys made for the test: `default` has one super user, `staging`
    another, and `scratch` none."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def statement(self, lead=None, serial=None, agents=None, seconds: float = 300):
        lead = lead or self.lead
        agents = agents if agents is not None else [agent("acme-web-pr-98 fix tests", account="alice")]
        return lead.statement(self.later(seconds), agents, serial=serial)

    def known(self, lead=None) -> None:
        """This grange remembers the lead agent's key entry."""
        self.assertEqual(self.put_key((lead or self.lead).entry), (204, None))

    def lead_agents(self, group="default") -> list:
        return self.app.mesh(group)["lead_agents"]


class PutStatementTest(Signed):
    def test_a_statement_is_taken_with_204_and_shows_on_the_board(self):
        """R5.1, R5.3, and the fields of R5.9."""
        self.known()
        stmt = self.statement(serial=12, agents=[agent("acme-web-pr-98 fix tests", "busy", "alice"),
                                                 agent("acme-web-pr-102 review", "waiting", "alice")])
        before = self.store.picture()["cursor"]
        self.assertEqual(self.put_statement(stmt), (204, None))
        picture = self.store.picture()
        self.assertNotEqual(picture["cursor"], before)
        self.assertEqual(picture["groups"][0], {"name": "default", "lead_agents": [{
            "lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": stmt.expires_at,
            "key": self.lead.entry.to_json(),
            "agents": [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
                       {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}]}]})

    def test_a_body_that_is_not_a_well_formed_statement_is_400(self):
        """R4.16."""
        self.known()
        good = self.statement().to_json()
        before = self.state()
        cases = [{}, [], None, "x", {"sig": good["sig"]}, {"signed": good["signed"]},
                 {**good, "sig": good["sig"][:-4]}, {**good, "sig": ""},
                 {"agents": [{"github_account": "alice", "agent_name": "n", "state": "busy"}]}]      # the farm's push
        for name, value in (("format_version", 2), ("group", "Default"), ("lead_agent", "alice web"),
                            ("key_serial", 0), ("statement_serial", 0), ("statement_serial", "2"),
                            ("expires_at", 0), ("expires_at", 1.5), ("expires_at", 9007199254740992),
                            ("agents", None), ("agents", {}), ("agents", [{"github_account": "alice"}]),
                            ("agents", [{"github_account": "alice", "agent_name": "x" * 257, "state": "busy"}]),
                            ("agents", [{"github_account": "alice", "agent_name": "n", "state": "busy"}] * 201)):
            cases.append({**good, "signed": {**good["signed"], name: value}})
        for name in good["signed"]:
            cases.append({**good, "signed": {k: v for k, v in good["signed"].items() if k != name}})
        for case in cases:
            status, why = self.put_statement(case)
            self.assertEqual(status, 400, repr(case)[:80])
            self.assertTrue(why)
            self.assertLess(len(why), 200)
        self.assertEqual(self.state(), before)

    def test_a_group_this_grange_does_not_carry_or_has_no_key_for_is_409(self):
        """R5.1: it carries the statement's group, with a super user key for it."""
        self.known()
        before = self.state()
        for group in ("other", "scratch"):
            stmt = self.lead.signer.statement("alice-web", 1, self.later(), [], group=group)
            status, why = self.put_statement(stmt)
            self.assertEqual(status, 409, group)
            self.assertIn(group, why)                           # a refusal says which of these failed
        self.assertEqual(self.state(), before)

    def test_no_entry_remembered_for_the_lead_agent_is_409_and_says_so(self):
        """R5.1: so that the lead agent knows the entry has to be put first."""
        before = self.state()
        status, why = self.put_statement(self.statement())
        self.assertEqual(status, 409)
        self.assertRegex(why, r"\b(no|none)\b")
        self.assertEqual(self.state(), before)

    def test_an_entry_with_another_key_serial_is_409_and_says_which_it_remembers(self):
        """R5.1: so that the lead agent knows it has to sign with the newer key."""
        lead = Lead(self.boss, "alice-web", key_serial=41)
        self.known(lead)
        before = self.state()
        for named in (40, 42, 1):
            stmt = lead.signer.statement("alice-web", 1, self.later(), [], key_serial=named)
            status, why = self.put_statement(stmt)
            self.assertEqual(status, 409, named)
            self.assertIn("41", why)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(lead.statement(self.later(), [])), (204, None))

    def test_an_entry_in_another_group_is_no_entry_in_this_one(self):
        """R5.1: it remembers, in that group, an entry for the lead agent."""
        in_staging = self.second.entry("alice-web", group="staging", public_key=self.lead.signer.public)
        self.assertEqual(self.put_key(in_staging), (204, None))
        self.assertEqual(self.put_statement(self.statement())[0], 409)              # made for `default`
        made_for_staging = self.lead.signer.statement("alice-web", 1, self.later(), [], group="staging")
        self.assertEqual(self.put_statement(made_for_staging), (204, None))
        self.assertEqual((sorted(board(self.store, "staging")), board(self.store, "default")), (["alice-web"], {}))

    def test_a_statement_that_is_not_verified_is_403(self):
        """R5.1, R4.17, and step 7 of 4.6: signed with a key no super user
        signed, signed with the key of another lead agent, or changed after it
        was signed."""
        bob = Lead(self.boss, "bob-docs")
        self.known()
        self.known(bob)
        before = self.state()
        changed = self.statement().to_json()
        changed["signed"]["agents"][0]["state"] = "idle"
        renamed = self.statement(bob).to_json()
        renamed["signed"]["lead_agent"] = "alice-web"
        later = self.statement().to_json()
        later["signed"]["expires_at"] += 60_000
        for forged in (self.outsider.statement("alice-web", 1, self.later(), []),
                       bob.signer.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98")]),
                       changed, renamed, later):
            status, why = self.put_statement(forged)
            self.assertEqual(status, 403)
            self.assertTrue(why)
        self.assertEqual(self.state(), before)

    def test_a_statement_that_has_expired_is_409_and_gives_both_times(self):
        """R5.1, R4.20: already expired by this grange's clock."""
        self.known()
        before = self.state()
        now = self.store.now_ms()
        for expires_at in (now, now - 1, now - 600_000, 1):
            status, why = self.put_statement(self.lead.statement(expires_at, []))
            self.assertEqual(status, 409, expires_at)
            self.assertIn(str(expires_at), why)                 # the statement's time
            self.assertIn(str(now), why)                        # and this grange's clock
        self.assertEqual(self.state(), before)

    def test_a_statement_that_expires_more_than_72_hours_ahead_is_409_and_gives_both_times(self):
        """R5.1, R4.20: 259,200 seconds."""
        self.known()
        before = self.state()
        now = self.store.now_ms()
        self.assertEqual(HOURS_72_MS, 259_200 * 1000)
        for expires_at in (now + HOURS_72_MS + 1, now + HOURS_72_MS + 60_000, now + 365 * 24 * 3600 * 1000):
            status, why = self.put_statement(self.lead.statement(expires_at, []))
            self.assertEqual(status, 409, expires_at)
            self.assertIn(str(expires_at), why)
            self.assertIn(str(now), why)
        self.assertEqual(self.state(), before)

    def test_the_first_and_the_last_moment_a_statement_may_expire_at(self):
        """R4.20: held while the clock reads earlier than `expires_at`, and not more than 72 hours ahead."""
        self.known()
        now = self.store.now_ms()
        self.assertEqual(self.put_statement(self.lead.statement(now + 1, [])), (204, None))
        self.assertEqual(self.put_statement(self.lead.statement(now + HOURS_72_MS, [])), (204, None))

    def test_a_statement_that_is_not_newer_is_409_and_gives_the_serials_on_both_sides(self):
        """R5.1, R4.19, and step 5 of 4.6: statement 14 put again answers 409, because the grange holds 15."""
        self.known()
        self.assertEqual(self.put_statement(self.statement(serial=907)), (204, None))
        before = self.state()
        for serial in (907, 903, 1):
            status, why = self.put_statement(self.statement(serial=serial, agents=[agent("acme-web-pr-102 review")]))
            self.assertEqual(status, 409, serial)
            self.assertIn(str(serial), why)
            self.assertIn("907", why)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(self.statement(serial=908)), (204, None))

    def test_the_serials_are_still_remembered_after_the_statement_has_expired(self):
        """R4.19: a grange keeps the two serials of the newest it has taken."""
        self.known()
        self.put_statement(self.statement(serial=15, seconds=5))
        self.clock.advance(6)
        self.store.expire()                                     # the ticker's run
        self.assertEqual(board(self.store), {})
        self.assertEqual(self.put_statement(self.statement(serial=14))[0], 409)
        self.assertEqual(self.put_statement(self.statement(serial=15))[0], 409)
        self.assertEqual(self.put_statement(self.statement(serial=16)), (204, None))

    def test_the_checks_come_in_their_order(self):
        """R5.1: well formed, the group, the entry, the signature, the time, newer."""
        lead = Lead(self.boss, "alice-web", key_serial=41)
        self.known(lead)
        self.assertEqual(self.put_statement(lead.statement(self.later(), [], serial=907)), (204, None))
        before = self.state()
        now = self.store.now_ms()
        forged, expired = self.outsider, now - 1

        # not well formed, and for a group not carried: 400
        malformed = forged.statement("carol", 1, expired, [], group="other").to_json()
        malformed["signed"]["statement_serial"] = 0
        self.assertEqual(self.put_statement(malformed)[0], 400)
        # a group not carried, no entry, a forged signature, expired: the group
        status, why = self.put_statement(forged.statement("carol", 1, expired, [], group="other"))
        self.assertEqual(status, 409)
        self.assertIn("other", why)
        # no entry, a forged signature, expired: the entry
        status, why = self.put_statement(forged.statement("carol", 1, expired, []))
        self.assertEqual(status, 409)
        self.assertNotIn(str(now), why)
        # another key serial than the one remembered, a forged signature, expired, not newer: the entry
        status, why = self.put_statement(forged.statement("alice-web", 1, expired, [], key_serial=40))
        self.assertEqual(status, 409)
        self.assertNotIn(str(now), why)
        # a forged signature, expired, not newer: the signature
        self.assertEqual(self.put_statement(forged.statement("alice-web", 1, expired, [], key_serial=41))[0], 403)
        # expired, and not newer: the time
        status, why = self.put_statement(lead.statement(expired, [], serial=1))
        self.assertEqual(status, 409)
        self.assertIn(str(now), why)
        # too far ahead, and not newer: the time
        status, why = self.put_statement(lead.statement(now + HOURS_72_MS + 1, [], serial=1))
        self.assertEqual(status, 409)
        self.assertIn(str(now), why)
        # not newer alone
        status, why = self.put_statement(lead.statement(self.later(), [], serial=1))
        self.assertEqual(status, 409)
        self.assertNotIn(str(now), why)
        self.assertIn("907", why)
        self.assertEqual(self.state(), before)

    def test_a_statement_of_any_lead_agent_is_taken(self):
        """5.1, R3.12: a lead agent has no grange of its own, and which grange it puts to does not matter."""
        for name in ("alice-web", "bob-docs", "djp3", "carol"):
            lead = Lead(self.boss, name)
            self.known(lead)
            self.assertEqual(self.put_statement(self.statement(lead)), (204, None), name)
        self.assertEqual(sorted(board(self.store)), ["alice-web", "bob-docs", "carol", "djp3"])

    def test_a_change_moves_the_cursor_and_is_pushed_and_a_refresh_does_neither(self):
        """R5.3, R5.6, R6.23, and steps 2 to 4 of 4.6."""
        one = agent("acme-web-pr-98 fix tests", "busy", "alice")
        two = agent("acme-web-pr-102 review", "waiting", "alice")
        self.known()
        pushed, cursor = self.kinds().count("statement"), self.store.cursor

        self.assertEqual(self.put_statement(self.statement(serial=12, agents=[one, two])), (204, None))   # the first
        self.assertEqual(self.kinds().count("statement"), pushed + 1)
        self.assertGreater(self.store.cursor, cursor)
        cursor = self.store.cursor

        refresh = self.statement(serial=13, agents=[one, two], seconds=400)                              # a refresh
        self.assertEqual(self.put_statement(refresh), (204, None))
        self.assertEqual((self.kinds().count("statement"), self.store.cursor), (pushed + 1, cursor))
        self.assertEqual(board(self.store)["alice-web"]["expires_at"], refresh.expires_at)     # held in its place
        self.assertEqual(board(self.store)["alice-web"]["statement_serial"], 13)

        self.assertEqual(self.put_statement(self.statement(serial=14, agents=[two, one])), (204, None))   # reordered
        self.assertEqual((self.kinds().count("statement"), self.store.cursor), (pushed + 1, cursor))

        self.assertEqual(self.put_statement(self.statement(serial=15, agents=[one])), (204, None))        # a change
        self.assertEqual(self.kinds().count("statement"), pushed + 2)
        self.assertGreater(self.store.cursor, cursor)
        cursor = self.store.cursor

        self.assertEqual(self.put_statement(self.statement(serial=16, agents=[one, one])), (204, None))   # one twice
        self.assertEqual(self.kinds().count("statement"), pushed + 3)
        self.assertGreater(self.store.cursor, cursor)
        cursor = self.store.cursor

        idle = [agent("acme-web-pr-98 fix tests", "idle", "alice"), one]
        self.assertEqual(self.put_statement(self.statement(serial=17, agents=idle)), (204, None))         # a state
        self.assertEqual(self.kinds().count("statement"), pushed + 4)
        self.assertGreater(self.store.cursor, cursor)

    def test_an_empty_list_is_a_statement_and_shows_with_no_agents(self):
        """R4.20: a lead agent that is stopping signs an empty list."""
        self.known()
        self.put_statement(self.statement(serial=1))
        cursor = self.store.cursor
        self.assertEqual(self.put_statement(self.statement(serial=2, agents=[])), (204, None))
        self.assertEqual(board(self.store)["alice-web"]["agents"], [])
        self.assertGreater(self.store.cursor, cursor)

    def test_a_statement_put_after_the_one_held_has_expired_is_a_change(self):
        """R4.20: when the clock reaches `expires_at` the statement is
        dropped and the cursor moves. R5.3: the next one is then the first
        this grange holds of the lead agent, which is a change, with the same
        agents too: the cursor moves and it is pushed. The clock alone moves
        here; nothing else runs in between."""
        self.known()
        self.put_statement(self.statement(serial=1, seconds=5))
        pushed, cursor = self.kinds().count("statement"), self.store.cursor
        self.clock.advance(6)
        self.assertEqual(self.put_statement(self.statement(serial=2)), (204, None))
        self.assertEqual(self.kinds().count("statement"), pushed + 1)
        self.assertGreater(self.store.cursor, cursor)

    def test_the_same_after_the_once_a_second_run_has_dropped_the_expired_one(self):
        """As above, with the run that drops what has expired between the two puts."""
        self.known()
        self.put_statement(self.statement(serial=1, seconds=5))
        pushed, cursor = self.kinds().count("statement"), self.store.cursor
        self.clock.advance(6)
        self.store.expire()
        self.assertGreater(self.store.cursor, cursor)           # a statement expires: the cursor moves (R5.6)
        cursor = self.store.cursor
        self.assertEqual(self.put_statement(self.statement(serial=2)), (204, None))
        self.assertEqual(self.kinds().count("statement"), pushed + 1)
        self.assertGreater(self.store.cursor, cursor)

    def test_how_many_were_put_and_how_long_ago(self):
        """5.5, `local_api`: statements taken through the route since start,
        for any group, and the time since the last of them."""
        local = self.app.mesh("default")["local_api"]
        self.assertEqual((local["statements_put"], local["last_put_age_s"]), (0, None))
        self.known()
        in_staging = self.second.entry("alice-web", group="staging", public_key=self.lead.signer.public)
        self.put_key(in_staging)
        self.put_statement(self.statement(serial=1))
        self.put_statement(self.statement(serial=1))                                   # refused: not counted
        self.clock.advance(4)
        self.put_statement(self.lead.signer.statement("alice-web", 1, self.later(), [], group="staging"))
        self.clock.advance(7.2)
        for group in ("default", "staging"):
            local = self.app.mesh(group)["local_api"]
            self.assertEqual((local["statements_put"], local["last_put_age_s"]), (2, 7.2))


# --------------------------------------------------------------------------- PUT /v1/key

class PutKeyTest(Signed):
    def test_a_signed_entry_is_204_and_remembered_and_no_board_changes(self):
        """R5.29, R5.30, R5.33, and step 1 of the example in 5.6."""
        before = self.store.picture()
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual(self.store.picture(), before)          # a key and no statement: on no board
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0,
                                               "expires_at": None, "agents": None}])
        self.assertEqual(self.kinds(), ["key"])                 # pushed at once (R6.23)
        self.assertEqual(self.store.events[0].key_entry, self.lead.entry)

    def test_a_body_that_is_not_a_well_formed_entry_is_400(self):
        """R4.11."""
        good = self.lead.entry.to_json()
        before = self.state()
        cases = [{}, [], None, "x", {"sig": good["sig"]}, {"signed": good["signed"]},
                 {**good, "sig": good["sig"][:-4]}, {**good, "sig": ""}]
        for name, value in (("format_version", 2), ("group", "Default"), ("lead_agent", "alice web"),
                            ("lead_agent", ""), ("key_serial", 0), ("key_serial", "1"),
                            ("key_serial", 9007199254740992), ("public_key", "ml-dsa-44:AAAA"),
                            ("public_key", good["signed"]["public_key"][:-1])):
            cases.append({**good, "signed": {**good["signed"], name: value}})
        for name in good["signed"]:
            cases.append({**good, "signed": {k: v for k, v in good["signed"].items() if k != name}})
        cases.append({**good, "signed": {**{k: v for k, v in good["signed"].items() if k != "lead_agent"},
                                         "grange": "alice-web"}})          # the name of release 1.1.0
        for case in cases:
            status, why = self.put_key(case)
            self.assertEqual(status, 400, repr(case)[:80])
            self.assertLess(len(why), 200)
        self.assertEqual(self.state(), before)

    def test_a_group_this_grange_does_not_carry_or_has_no_key_for_is_409(self):
        """R5.29."""
        before = self.state()
        for group in ("other", "scratch"):
            status, why = self.put_key(self.boss.entry("alice-web", group=group))
            self.assertEqual(status, 409, group)
            self.assertIn(group, why)
        self.assertEqual(self.state(), before)

    def test_an_entry_the_groups_super_user_did_not_sign_is_403(self):
        """R5.29, R4.12, and step 3 of the example in 5.6: nothing is remembered."""
        before = self.state()
        raised = self.lead.entry.to_json()
        raised["signed"]["key_serial"] = 2
        renamed = self.lead.entry.to_json()
        renamed["signed"]["lead_agent"] = "bob-docs"
        rekeyed = self.lead.entry.to_json()
        rekeyed["signed"]["public_key"] = self.outsider.public
        for entry in (self.outsider.entry("bob-docs"), self.outsider.entry("alice-web"),
                      self.second.entry("alice-web", group="default"),     # another group's super user
                      self.boss.entry("alice-web", group="staging"),
                      raised, renamed, rekeyed):
            status, why = self.put_key(entry)
            self.assertEqual(status, 403)
            self.assertTrue(why)
        self.assertEqual(self.state(), before)

    def test_a_serial_lower_than_the_one_remembered_is_409(self):
        """R5.29, R4.14, and step 6 of the example in 5.6: the first entry put again."""
        first = self.lead.entry
        self.put_key(first)
        second = self.lead.new_key()
        self.assertEqual(self.put_key(second), (204, None))
        before = self.state()
        status, why = self.put_key(first)
        self.assertEqual(status, 409)
        self.assertTrue(why)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.store.key_entry("default", "alice-web"), second)
        seventh = self.boss.entry("alice-web", key_serial=7)
        self.assertEqual(self.put_key(seventh), (204, None))
        for older in (first, second, self.boss.entry("alice-web", key_serial=6)):
            self.assertEqual(self.put_key(older)[0], 409)
        self.assertEqual(self.lead_agents()[0]["key_serial"], 7)

    def test_the_same_entry_put_again_changes_nothing_and_is_pushed_again(self):
        """R5.30: which is how the super user tries once more when a push may have been lost."""
        self.put_key(self.lead.entry)
        self.put_statement(self.statement())
        picture, mesh = self.store.picture(), self.store.mesh_view("default")
        self.assertEqual(self.kinds(), ["key", "statement"])
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual((self.store.picture(), self.store.mesh_view("default")), (picture, mesh))
        self.assertEqual(self.kinds(), ["key", "statement", "key"])
        self.assertEqual(self.store.events[-1].key_entry, self.lead.entry)

    def test_the_same_serial_and_key_under_other_signature_bytes_is_the_same_entry(self):
        """R4.14: whatever the bytes of its signature. ML-DSA signs with fresh randomness each time."""
        again = self.boss.entry("alice-web", public_key=self.lead.signer.public)
        self.assertNotEqual(again.sig, self.lead.entry.sig)
        self.put_key(self.lead.entry)
        self.put_statement(self.statement())
        picture = self.store.picture()
        self.assertEqual(self.put_key(again), (204, None))
        self.assertEqual(self.store.picture(), picture)

    def test_an_equal_serial_is_not_lower(self):
        """R5.29, R4.14: two entries with one serial and different keys are
        equally current, so the second is taken when it is put."""
        self.put_key(self.lead.entry)
        twin = self.boss.entry("alice-web", key_serial=1)
        self.assertEqual(self.put_key(twin), (204, None))
        self.assertEqual(self.lead_agents()[0]["key_serial"], 1)

    def test_a_higher_serial_drops_the_statement_the_older_key_signed(self):
        """R5.30, R4.14, and step 8 of 4.6: the cursor moves, and the lead
        agent is off the board until it signs with the new key."""
        self.put_key(self.lead.entry)
        self.put_statement(self.statement(serial=15))
        cursor = self.store.cursor
        newer = self.lead.new_key()
        self.assertEqual(self.put_key(newer), (204, None))
        self.assertEqual(board(self.store), {})
        self.assertGreater(self.store.cursor, cursor)
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 2, "statement_serial": 0,
                                               "expires_at": None, "agents": None}])
        self.assertEqual(self.kinds()[-1], "key")
        self.assertEqual(self.store.events[-1].key_entry, newer)
        # signed with the new private key, key serial 2 and statement serial 1: newer than anything the first signed
        self.assertEqual(self.put_statement(self.statement(serial=1)), (204, None))
        self.assertEqual(board(self.store)["alice-web"]["key_serial"], 2)
        self.assertEqual(board(self.store)["alice-web"]["key"], newer.to_json())

    def test_the_checks_come_in_their_order(self):
        """R5.29: well formed, the group, the signature, the serial."""
        self.put_key(self.boss.entry("alice-web", key_serial=5))
        before = self.state()
        malformed = self.outsider.entry("alice-web", group="other").to_json()
        malformed["signed"]["key_serial"] = 0
        self.assertEqual(self.put_key(malformed)[0], 400)                    # before the group
        status, why = self.put_key(self.outsider.entry("alice-web", group="other", key_serial=1))
        self.assertEqual(status, 409)                                        # the group, before the signature
        self.assertIn("other", why)
        self.assertEqual(self.put_key(self.outsider.entry("alice-web", key_serial=1))[0], 403)   # before the serial
        self.assertEqual(self.put_key(self.outsider.entry("alice-web", key_serial=9))[0], 403)
        self.assertEqual(self.put_key(self.boss.entry("alice-web", key_serial=4))[0], 409)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_key(self.boss.entry("alice-web", key_serial=6)), (204, None))   # 9 raised nothing

    def test_which_lead_agent_the_entry_is_for_does_not_matter(self):
        """R5.29: a super user puts every entry to one grange."""
        for name in ("carol", "alice-web", "djp3", "bob-docs"):
            self.assertEqual(self.put_key(self.boss.entry(name, key_serial=3)), (204, None))
        self.assertEqual([(row["lead_agent"], row["key_serial"]) for row in self.lead_agents()],
                         [("alice-web", 3), ("bob-docs", 3), ("carol", 3), ("djp3", 3)])

    def test_an_entry_is_remembered_in_the_group_it_names(self):
        """R5.39: each group has its own super user and its own key entries."""
        theirs = self.second.entry("alice-web", group="staging", key_serial=4)
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual(self.put_key(theirs), (204, None))
        self.assertEqual([row["key_serial"] for row in self.lead_agents("default")], [1])
        self.assertEqual([row["key_serial"] for row in self.lead_agents("staging")], [4])
        self.assertEqual(self.lead_agents("scratch"), [])

    def test_an_entry_does_not_outlive_the_process(self):
        """R5.31: a new Store, as after a restart, remembers none, and takes the older entry."""
        first = self.lead.entry
        self.put_key(first)
        self.put_key(self.lead.new_key())
        again = Store(self.store.cfg, self.clock, log=lambda m: None)
        self.assertEqual(again.mesh_view("default")["lead_agents"], [])
        self.assertEqual(LocalApp(again, Stats(self.clock), BUILD).put_key(first.to_json()), (204, None))

    def test_an_entry_as_large_as_one_is_fits_the_8_kib_of_the_route(self):
        """R5.29: about 5 KB as compact JSON, and still under 8 KiB written with spaces."""
        self.assertLess(len(encode_json(self.lead.entry.to_json())), 8192)
        self.assertLess(len(json.dumps(self.lead.entry.to_json(), indent=8)), 8192)


@needs_openssl
class TheExampleTest(unittest.TestCase):
    """The key entry of 4.4 and the statement of 4.5, put to a grange at
    14:00:00 UTC on 2026-12-23, when the statement has five minutes left
    (step 2 of 4.6)."""

    def setUp(self):
        self.clock = FakeClock(wall=1798034700.0 - 300)
        self.store = make_store("djp3", self.clock, groups=(("default", KEY),))
        self.app = LocalApp(self.store, Stats(self.clock), BUILD)

    def test_both_are_taken_and_the_board_shows_them_as_5_2_writes_it(self):
        """R5.1, R5.29, and the board of 5.2 (R5.5, R5.9)."""
        self.assertEqual(self.app.put_key(ENTRY), (204, None))
        self.assertEqual(self.app.put_statement(STATEMENT), (204, None))
        picture = self.store.picture()
        self.assertEqual(sorted(picture), ["cursor", "grange", "groups", "incarnation"])
        self.assertEqual((picture["grange"], picture["incarnation"]), ("djp3", self.store.incarnation))
        self.assertEqual(picture["groups"], [{"name": "default", "lead_agents": [{
            "lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": 1798034700000,
            "key": ENTRY, "agents": STATEMENT["signed"]["agents"]}]}])

    def test_the_statement_is_refused_before_its_entry_is_put_and_after_its_time(self):
        """R5.1: 409 each time."""
        self.assertEqual(self.app.put_statement(STATEMENT)[0], 409)
        self.app.put_key(ENTRY)
        self.clock.advance(300)                                 # 14:05:00, the time signed into it
        status, why = self.app.put_statement(STATEMENT)
        self.assertEqual(status, 409)
        self.assertIn("1798034700000", why)

    def test_the_example_statements_with_ten_agents_and_with_none(self):
        """4.5: the two other statements of the example file."""
        self.app.put_key(ENTRY)
        self.assertEqual(self.app.put_statement(EXAMPLE["statement_with_ten_agents"]), (204, None))
        self.assertEqual(len(board(self.store)["alice-web"]["agents"]), 10)
        self.assertEqual(self.app.put_statement(EXAMPLE["statement_with_no_agents"]), (204, None))    # serial 13
        self.assertEqual(board(self.store)["alice-web"]["agents"], [])

    def test_a_grange_with_no_super_user_key_takes_neither(self):
        """R4.12."""
        app = LocalApp(make_store("djp3", self.clock), Stats(self.clock), BUILD)
        self.assertEqual(app.put_key(ENTRY)[0], 409)
        self.assertEqual(app.put_statement(STATEMENT)[0], 409)


# --------------------------------------------------------------------------- GET /v1/mesh/gossip

class GossipParametersTest(Local):
    """R5.36, the parameters. No key is needed to be refused."""
    groups = (("default", KEY), ("staging", ""))

    def test_a_missing_empty_or_malformed_lead_agent_is_400(self):
        """And example 8 of 5.5: no `lead_agent`, or `lead_agent=Not%20An%20Id`."""
        for query in ("group=default", "group=default&lead_agent=", "group=default&lead_agent=Not%20An%20Id",
                      "group=default&lead_agent=Alice-web", "group=default&lead_agent=-alice",
                      "group=default&lead_agent=alice-", "group=default&lead_agent=alice%0A",
                      "group=default&lead_agent=" + "a" * 57, "group=default&lead_agent=%1B%5B2Jbob",
                      "group=default&lead=alice-web"):
            status, body = self.app.gossip(query)
            self.assertEqual(status, 400, query)
            self.assertIsInstance(body["error"], str)

    def test_the_refusal_does_not_repeat_the_id(self):
        """R5.36."""
        for given, query in (("Not An Id", "lead_agent=Not%20An%20Id"), ("\x1b[2Jbob", "lead_agent=%1B%5B2Jbob"),
                             ("ALICE-WEB", "lead_agent=ALICE-WEB")):
            status, body = self.app.gossip("group=default&" + query)
            self.assertEqual(status, 400)
            self.assertNotIn(given, json.dumps(body, ensure_ascii=False))
            self.assertTrue(body["error"].isprintable())

    def test_the_group_is_as_r5_19_says(self):
        """R5.36 with R5.19."""
        status, body = self.app.gossip("lead_agent=alice-web")                  # several carried, none named
        self.assertEqual((status, sorted(body["groups"])), (400, ["default", "staging"]))
        self.assertEqual(self.app.gossip("lead_agent=alice-web&group=Default")[0], 400)
        self.assertEqual(self.app.gossip("lead_agent=alice-web&group=other")[0], 404)
        for group in ("default", "staging"):
            status, body = self.app.gossip(f"lead_agent=alice-web&group={group}")
            self.assertEqual((status, body["group"]["name"]), (200, group))

    def test_a_lead_agent_no_entry_is_remembered_for_is_200_with_both_lists_empty(self):
        """And example 8 of 5.5."""
        status, body = self.app.gossip("group=default&lead_agent=carol")
        self.assertEqual(status, 200)
        self.assertEqual((body["group"]["key_entries"], body["group"]["lead_agent_statements"]), ([], []))
        self.assertEqual(body["group"]["lead_agent_digest"], {})
        self.assertEqual(body["group"]["granges"], {"djp3": self.store.own_entry().to_json()})
        parse_gossip(body)

    def test_with_one_group_carried_it_need_not_be_named(self):
        """R5.19."""
        app = LocalApp(make_store("djp3", self.clock, groups=(("staging", KEY),)), self.stats, BUILD)
        status, body = app.gossip("lead_agent=alice-web")
        self.assertEqual((status, body["group"]["name"]), (200, "staging"))
        self.assertEqual(body["group"]["group_superuser_public_key_hash"], KEY_HASH)


class GossipViewTest(Signed):
    """R5.36: one gossip message in the schema of 5.3, and nothing else."""

    def setUp(self):
        """This grange lists `alice` and `bob`, remembers three lead agents,
        and holds a statement of `alice-web` alone: none has come of `carol`,
        and the last of `bob-docs` has expired."""
        super().setUp()
        self.gossip_app = GossipApp(self.store, None, self.stats, self.store.cfg, allow_source=lambda ip: True)
        self.app = LocalApp(self.store, self.stats, BUILD, gossip_app=self.gossip_app)
        self.bob, self.carol = Lead(self.boss, "bob-docs", key_serial=2), Lead(self.boss, "carol")
        for lead in (self.lead, self.bob, self.carol):
            self.known(lead)
        self.held = self.statement(serial=12, agents=[agent("acme-web-pr-98 fix tests", "busy", "alice"),
                                                      agent("acme-web-pr-102 review", "waiting", "alice")])
        self.put_statement(self.held)
        self.put_statement(self.statement(self.bob, serial=40, seconds=5))
        push = {"proto": 3, "group": {"name": "default", "sending_grange": "alice",
                                      "group_superuser_public_key_hash": keys.key_hash(self.boss.public),
                                      "granges": {"alice": [1763322000047, 535, False],
                                                  "bob": [1763321990310, 541, False]},
                                      "key_entries": [], "lead_agent_statements": []}}
        self.assertEqual(self.gossip_app.handle(ALICE_IP, encode_json(push)), (204, None))
        self.clock.advance(6)
        self.store.expire()                                     # the ticker's run drops the statement of `bob-docs`

    def ask(self, lead_agent: str, group: str = "default") -> dict:
        status, body = self.app.gossip(f"lead_agent={lead_agent}&group={group}")
        self.assertEqual(status, 200)
        return body

    def test_the_fields_a_message_has_and_no_others(self):
        """R5.36, with the group object of R5.39."""
        for lead_agent in ("alice-web", "bob-docs", "carol", "djp3"):
            body = self.ask(lead_agent)
            self.assertEqual(sorted(body), ["group", "proto"])
            self.assertEqual(sorted(body["group"]), ["granges", "group_superuser_public_key_hash", "key_entries",
                                                     "lead_agent_digest", "lead_agent_statements", "name",
                                                     "sending_grange"])

    def test_each_answer_passes_the_checks_an_incoming_message_gets(self):
        """R10.6, R9.10: written out and read back as a message."""
        for lead_agent in ("alice-web", "bob-docs", "carol", "djp3"):
            body = self.ask(lead_agent)
            msg = parse_gossip(json.loads(encode_json(body)))
            self.assertEqual(msg.to_json(), body)
            self.assertTrue(msg.is_repair)

    def test_what_this_grange_puts_on_every_message_for_the_group(self):
        """R5.36: `proto`, `name`, the hash, and `sending_grange`."""
        group = self.ask("alice-web")["group"]
        self.assertEqual(self.ask("alice-web")["proto"], 3)
        self.assertEqual((group["name"], group["sending_grange"]), ("default", "djp3"))
        self.assertEqual(group["group_superuser_public_key_hash"], keys.key_hash(self.boss.public))

    def test_the_whole_list_of_granges_and_the_whole_digest_as_a_repair_would_send_them(self):
        """R5.10, R5.40: whichever lead agent is asked about."""
        request = self.store.repair_request("default").to_json()["group"]
        self.assertEqual(request["granges"], {"djp3": self.store.own_entry().to_json(),
                                              "alice": [1763322000047, 535, False],
                                              "bob": [1763321990310, 541, False]})
        self.assertEqual(request["lead_agent_digest"], {"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]})
        for lead_agent in ("alice-web", "bob-docs", "carol", "djp3"):
            group = self.ask(lead_agent)["group"]
            self.assertEqual((group["granges"], group["lead_agent_digest"]),
                             (request["granges"], request["lead_agent_digest"]))

    def test_a_lead_agent_with_a_statement_held(self):
        """Its key entry and its statement, each written whole, as it would be sent."""
        group = self.ask("alice-web")["group"]
        self.assertEqual(group["key_entries"], [self.lead.entry.to_json()])
        self.assertEqual(group["lead_agent_statements"], [self.held.to_json()])
        self.assertEqual(len(group["lead_agent_statements"][0]["signed"]["agents"]), 2)

    def test_a_lead_agent_with_a_key_entry_and_no_statement_because_none_has_come(self):
        """R5.36: `lead_agent_statements` is empty."""
        group = self.ask("carol")["group"]
        self.assertEqual(group["key_entries"], [self.carol.entry.to_json()])
        self.assertEqual(group["lead_agent_statements"], [])

    def test_a_lead_agent_with_a_key_entry_and_no_statement_because_the_last_has_expired(self):
        """And example 8 of 5.5: 200, the same list and digest, his key entry, and no statement."""
        group = self.ask("bob-docs")["group"]
        self.assertEqual(group["key_entries"], [self.bob.entry.to_json()])
        self.assertEqual(group["lead_agent_statements"], [])
        self.assertEqual(group["lead_agent_digest"]["bob-docs"], [2, 40])

    def test_a_lead_agent_this_grange_remembers_no_entry_for(self):
        """R5.36: both lists empty, the list of granges and the digest whole."""
        group = self.ask("djp3")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))
        self.assertEqual(len(group["granges"]), 3)
        self.assertEqual(len(group["lead_agent_digest"]), 3)

    def test_a_statement_is_not_served_from_the_moment_its_time_comes(self):
        """R4.20: a grange holds a statement while its clock reads earlier
        than `expires_at`. R5.36, R5.20: so from that moment
        `lead_agent_statements` is empty, and `/v1/mesh` gives null for
        `expires_at` and `agents`. The clock alone moves here."""
        self.assertEqual(len(self.ask("alice-web")["group"]["lead_agent_statements"]), 1)
        self.clock.advance(300)                                 # the statement of `alice-web` had 294 seconds left
        self.assertLessEqual(self.held.expires_at, self.store.now_ms())
        with self.subTest("/v1/mesh/gossip"):
            self.assertEqual(self.ask("alice-web")["group"]["lead_agent_statements"], [])
        with self.subTest("/v1/mesh"):
            row = {r["lead_agent"]: r for r in self.lead_agents()}["alice-web"]
            self.assertEqual((row["expires_at"], row["agents"]), (None, None))

    def test_the_same_after_the_once_a_second_run(self):
        """R4.20, R5.36, R5.20: once the run that drops what has expired has come."""
        self.clock.advance(300)
        self.store.expire()
        group = self.ask("alice-web")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([self.lead.entry.to_json()], []))
        self.assertEqual(group["lead_agent_digest"]["alice-web"], [1, 12])
        row = {r["lead_agent"]: r for r in self.lead_agents()}["alice-web"]
        self.assertEqual((row["statement_serial"], row["expires_at"], row["agents"]), (12, None, None))

    def test_asking_changes_nothing(self):
        """Nothing is merged, no counter and no cursor moves, and nothing is kept or sent."""
        before = (self.state(), self.app.mesh("default"), self.gossip_app.refusals())
        for query in ("lead_agent=alice-web&group=default", "lead_agent=bob-docs&group=default",
                      "lead_agent=carol&group=default", "lead_agent=djp3&group=default", "group=default",
                      "lead_agent=Not%20An%20Id&group=default", "lead_agent=alice-web",
                      "lead_agent=alice-web&group=other", "lead_agent=alice-web&group=staging"):
            self.app.gossip(query)
            self.app.gossip(query)
        self.assertEqual((self.state(), self.app.mesh("default"), self.gossip_app.refusals()), before)

    def test_the_answer_is_about_one_group(self):
        """R5.19, R5.39: in `staging` this grange remembers no entry and lists no other grange."""
        group = self.ask("alice-web", "staging")["group"]
        self.assertEqual((group["name"], group["group_superuser_public_key_hash"]),
                         ("staging", keys.key_hash(self.second.public)))
        self.assertEqual((group["granges"], group["lead_agent_digest"]),
                         ({"djp3": self.store.own_entry().to_json()}, {}))
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))
        self.assertIsNone(self.ask("alice-web", "scratch")["group"]["group_superuser_public_key_hash"])

    def test_the_answer_is_not_trimmed_and_text_from_elsewhere_is_in_it_as_it_came(self):
        """R5.36, R9.16: the caps of R5.17 are for the tailnet."""
        odd = "acme-web-pr-98 \x1b[2J\n" + "é" * 110
        full = [agent(f"{odd}{i:03d}", "s" * 256, "a" * 256) for i in range(200)]
        stmt = self.statement(serial=13, agents=full)
        self.assertEqual(self.put_statement(stmt), (204, None))
        body = self.ask("alice-web")
        self.assertEqual(body["group"]["lead_agent_statements"], [stmt.to_json()])
        self.assertEqual(body["group"]["lead_agent_statements"][0]["signed"]["agents"][7]["agent_name"], odd + "007")
        self.assertGreater(len(encode_json(body)), 150_000)


# --------------------------------------------------------------------------- GET /v1/mesh

def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class MeshFields:
    """The field table of 5.5 for `/v1/mesh`: each field present, of the
    stated type, and null only where the table allows (R10.6)."""

    def check_mesh(self, mesh: dict) -> None:
        self.assertEqual(sorted(mesh), sorted([
            "grange", "address", "proto", "group", "groups", "group_superuser_public_key_hash", "incarnation",
            "counter", "cursor", "uptime_s", "image", "freshness", "local_api", "lead_agents", "gossip",
            "duplicate_id", "duplicate_source", "peers", "forgotten", "rejected", "refusals"]))
        json.loads(encode_json(mesh))                           # it can be sent
        self.assertIsInstance(mesh["grange"], str)
        self.assertIsInstance(mesh["address"], str)
        self.assertEqual(mesh["proto"], 3)
        self.assertIsInstance(mesh["group"], str)
        self.assertIsInstance(mesh["groups"], list)
        self.assertTrue(all(isinstance(name, str) for name in mesh["groups"]))
        self.assertIn(mesh["group"], mesh["groups"])
        key_hash = mesh["group_superuser_public_key_hash"]
        self.assertTrue(key_hash is None or keys.is_key_hash(key_hash), key_hash)
        for name in ("incarnation", "counter", "cursor"):
            self.assertTrue(is_int(mesh[name]) and mesh[name] >= 1, name)
        self.assertTrue(is_number(mesh["uptime_s"]) and mesh["uptime_s"] >= 0)

        image = mesh["image"]
        self.assertEqual(sorted(image), ["commit", "tag", "tag_commit", "verdict"])
        self.assertIsInstance(image["commit"], str)
        self.assertIsInstance(image["tag"], str)
        self.assertTrue(image["tag_commit"] is None or isinstance(image["tag_commit"], str))
        self.assertIn(image["verdict"], ("fresh", "ahead", "unverifiable", "unknown"))
        self.assertIsInstance(mesh["freshness"], dict)

        local = mesh["local_api"]
        self.assertEqual(sorted(local), ["last_put_age_s", "long_polls", "statements_put"])
        self.assertTrue(is_int(local["long_polls"]) and is_int(local["statements_put"]))
        self.assertTrue(local["last_put_age_s"] is None or is_number(local["last_put_age_s"]))

        self.assertIsInstance(mesh["lead_agents"], list)
        for row in mesh["lead_agents"]:
            self.assertEqual(sorted(row), ["agents", "expires_at", "key_serial", "lead_agent", "statement_serial"])
            self.assertIsInstance(row["lead_agent"], str)
            self.assertTrue(is_int(row["key_serial"]) and row["key_serial"] >= 1)
            self.assertTrue(is_int(row["statement_serial"]) and row["statement_serial"] >= 0)
            self.assertEqual(row["expires_at"] is None, row["agents"] is None)        # both null, or neither
            self.assertTrue(row["expires_at"] is None or is_int(row["expires_at"]))
            self.assertTrue(row["agents"] is None or is_int(row["agents"]))            # a count only (R5.20)
        self.assertEqual([row["lead_agent"] for row in mesh["lead_agents"]],
                         sorted(row["lead_agent"] for row in mesh["lead_agents"]))

        gossip = mesh["gossip"]
        self.assertEqual(sorted(gossip), ["corrections", "discovered", "discovery_age_s", "last_ok_age_s", "live",
                                          "neighbours", "outstanding", "resumes", "sent"])
        self.check_counts(gossip["sent"], ["probe", "push", "repair"])
        for name in ("outstanding", "discovered", "live", "resumes", "corrections"):
            self.assertTrue(is_int(gossip[name]) and gossip[name] >= 0, name)
        self.assertIsInstance(gossip["neighbours"], list)
        self.assertTrue(all(isinstance(address, str) for address in gossip["neighbours"]))
        for name in ("last_ok_age_s", "discovery_age_s"):
            self.assertTrue(gossip[name] is None or is_number(gossip[name]), name)

        self.assertIsInstance(mesh["duplicate_id"], bool)
        self.assertTrue(mesh["duplicate_source"] is None or isinstance(mesh["duplicate_source"], str))
        if not mesh["duplicate_id"]:
            self.assertIsNone(mesh["duplicate_source"])         # the address while the flag is set, otherwise null

        self.assertIsInstance(mesh["peers"], list)
        for peer in mesh["peers"]:
            self.check_peer(peer)
        self.assertEqual([p["address"] for p in mesh["peers"]],
                         sorted((p["address"] for p in mesh["peers"]), key=lambda a: a.encode()))   # byte order

        self.assertIsInstance(mesh["forgotten"], list)
        for row in mesh["forgotten"]:
            self.assertEqual(sorted(row), ["counter", "forget_left_s", "id", "incarnation", "removed_age_s", "why"])
            self.assertIsInstance(row["id"], str)
            self.assertIn(row["why"], ("expired", "left"))
            self.assertTrue(is_number(row["removed_age_s"]) and is_number(row["forget_left_s"]))
            self.assertTrue(is_int(row["incarnation"]) and is_int(row["counter"]))

        self.check_counts(mesh["rejected"], COUNTERS)
        self.assertIsInstance(mesh["refusals"], list)
        for row in mesh["refusals"]:
            self.assertEqual(sorted(row), ["address", "count", "kind", "last_age_s", "note", "source", "status"])
            self.assertIsInstance(row["source"], str)
            self.assertTrue(row["address"] is None or isinstance(row["address"], str))
            self.assertIn(row["kind"], COUNTERS)
            self.assertTrue(is_int(row["status"]) and is_int(row["count"]) and row["count"] >= 1)
            self.assertTrue(is_number(row["last_age_s"]))
            self.assertIsInstance(row["note"], str)

    def check_counts(self, counts: dict, names: list) -> None:
        self.assertEqual(sorted(counts), names)
        self.assertTrue(all(is_int(n) and n >= 0 for n in counts.values()), counts)

    def check_peer(self, peer: dict) -> None:
        """R5.21 to R5.23."""
        self.assertEqual(sorted(peer), sorted([
            "address", "id", "hostname", "hint", "failed", "carries", "role", "last_ok_age_s", "last_status",
            "fails", "last_fail_age_s", "last_fail_status", "last_error", "sent", "recv", "bytes_out", "bytes_in",
            "lag", "entry"]))
        self.assertIsInstance(peer["address"], str)
        self.assertTrue(peer["id"] is None or isinstance(peer["id"], str))
        self.assertIsInstance(peer["hostname"], str)
        self.assertIsInstance(peer["hint"], bool)
        self.assertIsInstance(peer["failed"], bool)
        self.assertIn(peer["carries"], (True, False, None))
        self.assertIn(peer["role"], ("successor", "neighbour", "pool", "outside"))
        for name in ("last_ok_age_s", "last_fail_age_s"):
            self.assertTrue(peer[name] is None or is_number(peer[name]), name)
        for name in ("last_status", "last_fail_status", "lag"):
            self.assertTrue(peer[name] is None or is_int(peer[name]), name)
        for name in ("fails", "bytes_out", "bytes_in"):
            self.assertTrue(is_int(peer[name]) and peer[name] >= 0, name)
        self.assertIsInstance(peer["last_error"], str)
        self.check_counts(peer["sent"], ["probe", "push", "repair"])
        self.check_counts(peer["recv"], ["push", "repair"])
        entry = peer["entry"]
        if peer["id"] is None:
            self.assertIsNone(entry)
        if entry is not None:
            self.assertEqual(sorted(entry), ["admitted", "counter", "held_for_s", "incarnation", "seen_age_s"])
            self.assertTrue(is_int(entry["incarnation"]) and is_int(entry["counter"]))
            self.assertTrue(is_number(entry["seen_age_s"]) and is_number(entry["held_for_s"]))
            self.assertIn(entry["admitted"], ("first", "restart", "readmit"))


class MeshWithNoCoreTest(Local, MeshFields):
    """`/v1/mesh` from a LocalApp that has the Store alone."""
    groups = (("staging", ""), ("default", KEY))

    def test_every_field_of_the_table_for_a_grange_that_has_just_started(self):
        """R5.20, and the field table of 5.5."""
        for group in ("default", "staging"):
            mesh = self.app.mesh(group)
            self.check_mesh(mesh)
            self.assertEqual((mesh["grange"], mesh["group"], mesh["cursor"], mesh["counter"]), ("djp3", group, 1, 1))
            self.assertEqual((mesh["lead_agents"], mesh["peers"], mesh["forgotten"], mesh["refusals"]),
                             ([], [], [], []))
            self.assertEqual(mesh["rejected"], NO_REJECTIONS)
            self.assertEqual((mesh["duplicate_id"], mesh["duplicate_source"]), (False, None))
            self.assertEqual(mesh["local_api"], {"long_polls": 0, "statements_put": 0, "last_put_age_s": None})
            self.assertEqual((mesh["gossip"]["last_ok_age_s"], mesh["gossip"]["discovery_age_s"]), (None, None))

    def test_the_group_asked_about_and_every_group_carried_in_the_order_given(self):
        """5.5: `groups` in the order GRANGE_GROUPS gives them; the hash is the one sent for this group (R5.34)."""
        default, staging = self.app.mesh("default"), self.app.mesh("staging")
        self.assertEqual((default["group"], default["groups"]), ("default", ["staging", "default"]))
        self.assertEqual((staging["group"], staging["groups"]), ("staging", ["staging", "default"]))
        self.assertEqual((default["group_superuser_public_key_hash"], staging["group_superuser_public_key_hash"]),
                         (KEY_HASH, None))

    def test_the_granges_own_numbers_are_the_same_in_every_group(self):
        """5.5: `incarnation` and `counter` of its own entry (4.2), the board's
        cursor, and the time since it started."""
        self.store.bump()
        self.store.bump()
        self.clock.advance(4063.5)
        for group in ("default", "staging"):
            mesh = self.app.mesh(group)
            self.assertEqual((mesh["incarnation"], mesh["counter"]), (self.store.incarnation, 3))
            self.assertEqual((mesh["cursor"], mesh["uptime_s"]), (self.store.picture()["cursor"], 4063.5))

    def test_the_image_before_the_first_poll_and_after_it(self):
        """5.5, `image`: `tag_commit` null and `verdict` `unknown` before the first poll."""
        mesh = self.app.mesh("default")
        self.assertEqual((mesh["image"]["commit"], mesh["image"]["tag_commit"], mesh["image"]["verdict"]),
                         ("a" * 40, None, "unknown"))
        fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                               "CHECK_TAG": "agent-grange-latest"})
        fresh_state = FreshnessState(30)
        app = LocalApp(self.store, self.stats, BUILD, fresh_cfg, fresh_state)
        mesh = app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual(mesh["image"], {"commit": "a" * 40, "tag": "agent-grange-latest", "tag_commit": None,
                                         "verdict": "unknown"})
        self.assertEqual(mesh["freshness"], app.health()["freshness"])            # the same block as /health
        fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "same as this image", [], "a" * 40), changed=True)
        mesh = app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual((mesh["image"]["tag_commit"], mesh["image"]["verdict"]), ("a" * 40, "fresh"))
        self.assertEqual(sorted(mesh["freshness"]), ["consecutive_unchanged_polls", "last_polled", "last_summary",
                                                     "polls", "recheck_seconds"])
        self.assertEqual(mesh["freshness"], app.health()["freshness"])

    def test_resumes_are_the_ones_the_ticker_noticed(self):
        """5.5, `gossip.resumes` (R6.22): a gap longer than 5 seconds between two runs."""
        ticker = Ticker(self.store, self.clock, log=lambda m: None)
        app = LocalApp(self.store, self.stats, BUILD, ticker=ticker)
        self.clock.advance(1)
        ticker.run_once()
        self.assertEqual(app.mesh("default")["gossip"]["resumes"], 0)
        self.clock.advance(45 * 60)
        ticker.run_once()
        self.assertEqual(app.mesh("default")["gossip"]["resumes"], 1)
        self.check_mesh(app.mesh("default"))

    def test_a_request_held_open_on_the_board_is_counted_while_it_waits(self):
        """5.5, `local_api.long_polls`: requests held open on `/v1/agents` at this moment."""
        waiting = threading.Thread(target=self.store.wait_for, args=(self.store.cursor, 1.0))
        waiting.start()
        deadline = time.monotonic() + 5
        while self.app.mesh("default")["local_api"]["long_polls"] != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.app.mesh("default")["local_api"]["long_polls"], 1)
        waiting.join(5)
        self.assertEqual(self.app.mesh("default")["local_api"]["long_polls"], 0)


class Discovery:
    """Discovery whose answer the test sets, and which counts how often it is asked."""

    def __init__(self, peers: dict):
        self.answer, self.hostnames, self.asked = dict(peers), {}, 0

    def peers(self) -> dict:
        self.asked += 1
        return dict(self.answer)


class Transport:
    """Keeps what the core sends, and answers nothing."""

    def __init__(self):
        self.sent = []

    def send(self, addr, msg, expect_reply, done) -> None:
        self.sent.append((addr, msg, expect_reply))


class NeverCalled:
    """Stands where the sidecar relay does. Any use of it fails the test."""

    def __getattr__(self, name):
        raise AssertionError(f"answering from memory used the sidecar: {name}")


class MeshWithACoreTest(Local, MeshFields):
    """`/v1/mesh` with the gossip core behind it. Don is `100.64.0.5`, Alice
    `100.64.0.6` and online, and a third address is discovered and offline."""
    groups = (("default", KEY), ("staging", ""))

    def setUp(self):
        super().setUp()
        self.discovery, self.transport = Discovery({ALICE: True, BOB: False}), Transport()
        self.discovery.hostnames = {ALICE: "grange-alice"}
        self.core = Core(self.store, self.store.cfg, self.clock, self.transport, self.discovery, OWN, stats=self.stats)
        self.core.refresh_discovery()
        self.gossip_app = GossipApp(self.store, self.core, self.stats, self.store.cfg,
                                    allow_source=lambda ip: ip.startswith("100.64."),
                                    identity=lambda ip: ip != STRANGER_IP)
        self.app = LocalApp(self.store, self.stats, BUILD, core=self.core, gossip_app=self.gossip_app,
                            sidecar=NeverCalled())

    def post(self, granges: dict, source: str = ALICE_IP, sender: str = "alice", **fields) -> tuple:
        group = {"name": "default", "group_superuser_public_key_hash": KEY_HASH, "sending_grange": sender,
                 "granges": granges, "key_entries": [], "lead_agent_statements": [], **fields}
        return self.gossip_app.handle(source, encode_json({"proto": 3, "group": group}))

    def peer(self, address: str, group: str = "default") -> dict:
        return {p["address"]: p for p in self.app.mesh(group)["peers"]}[address]

    def test_every_field_of_the_table_before_any_exchange(self):
        """R5.20, R5.21, and the field table of 5.5."""
        for group in ("default", "staging"):
            mesh = self.app.mesh(group)
            self.check_mesh(mesh)
            self.assertEqual((mesh["address"], mesh["gossip"]["discovered"]), (OWN, 2))
            self.assertEqual([p["address"] for p in mesh["peers"]], [ALICE, BOB])
            self.assertEqual([(p["id"], p["entry"], p["carries"], p["lag"]) for p in mesh["peers"]],
                             [(None, None, None, None)] * 2)

    def test_every_field_of_the_table_after_some_gossip(self):
        """A push and a repair from Alice, a grange that says it is leaving, and a stranger refused."""
        self.clock.advance(12)
        self.assertEqual(self.post({"alice": [1763322000047, 535, False]}), (204, None))
        self.clock.advance(1)
        self.assertEqual(self.post({"alice": [1763322000047, 536, False], "carol": [1763322960091, 423, True]},
                                   lead_agent_digest={})[0], 200)
        self.assertEqual(self.post({"bob": [5, 1, False]}, source=STRANGER_IP, sender="bob")[0], 403)
        self.clock.advance(0.8)
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)

        self.assertEqual(mesh["gossip"]["neighbours"], [ALICE])
        self.assertEqual((mesh["gossip"]["discovered"], mesh["gossip"]["live"]), (2, 1))
        self.assertEqual((mesh["gossip"]["last_ok_age_s"], mesh["gossip"]["discovery_age_s"]), (0.8, 13.8))

        alice = self.peer(ALICE)
        self.assertEqual((alice["id"], alice["hostname"], alice["hint"], alice["failed"], alice["carries"]),
                         ("alice", "grange-alice", True, False, True))
        self.assertEqual((alice["role"], alice["last_ok_age_s"], alice["last_status"]), ("successor", 0.8, 200))
        self.assertEqual((alice["recv"], alice["lag"], alice["fails"]), ({"push": 1, "repair": 1}, 0, 0))
        self.assertEqual(alice["entry"], {"incarnation": 1763322000047, "counter": 536, "seen_age_s": 0.8,
                                          "held_for_s": 1.8, "admitted": "first"})
        offline = self.peer(BOB)
        self.assertEqual((offline["id"], offline["hint"], offline["role"], offline["entry"], offline["carries"]),
                         (None, False, "outside", None, None))

        self.assertEqual(mesh["forgotten"], [{"id": "carol", "why": "left", "removed_age_s": 0.8,
                                              "forget_left_s": 599.2, "incarnation": 1763322960091, "counter": 423}])
        self.assertEqual(mesh["rejected"], {**NO_REJECTIONS, "identity": 1})
        self.assertEqual([(r["source"], r["address"], r["kind"], r["status"], r["count"], r["last_age_s"])
                          for r in mesh["refusals"]], [(STRANGER_IP, None, "identity", 403, 1, 0.8)])
        self.assertEqual(mesh["rejected"], self.app.health()["rejected"])         # the same counters as /health

        staging = self.app.mesh("staging")                      # a mesh of its own (R5.39)
        self.check_mesh(staging)
        self.assertEqual((self.peer(ALICE, "staging")["entry"], self.peer(ALICE, "staging")["carries"]), (None, None))
        self.assertEqual((staging["forgotten"], staging["gossip"]["last_ok_age_s"]), ([], None))

    def test_a_request_refused_before_its_group_was_read_shows_in_the_peers_of_every_group(self):
        """R5.22: a body that is not JSON, another `proto`, and a device
        without the tag are entered for the address in the ledger of every
        group; a request about a group this grange does not carry is in none."""
        def shown() -> list:
            return [(self.peer(ALICE, group)["last_status"], self.peer(ALICE, group)["bytes_in"],
                     self.peer(ALICE, group)["bytes_out"]) for group in ("default", "staging")]

        self.assertEqual(shown(), [(None, 0, 0)] * 2)
        not_json = b"{"
        status, answer = self.gossip_app.handle(ALICE_IP, not_json)
        self.assertEqual(status, 400)
        size = len(encode_json(answer))
        self.assertEqual(shown(), [(400, 1, size)] * 2)

        other_proto = encode_json({"proto": 2, "group": "default", "from": "alice"})
        status, answer = self.gossip_app.handle(ALICE_IP, other_proto)
        self.assertEqual(status, 409)
        seen = (409, 1 + len(other_proto), size + len(encode_json(answer)))
        self.assertEqual(shown(), [seen] * 2)

        self.assertEqual(self.post({}, name="other")[0], 409)   # a group not carried: in neither
        self.assertEqual(shown(), [seen] * 2)

        self.assertEqual(self.post({"alice": [1763322000047, 535, False]}), (204, None))   # a push: in its own
        self.assertEqual([status for status, _, _ in shown()], [204, 409])
        self.check_mesh(self.app.mesh("default"))
        self.check_mesh(self.app.mesh("staging"))

    def test_the_duplicate_flag_and_the_address_the_second_greater_entry_came_from(self):
        """5.5, `duplicate_id`, `duplicate_source`, `gossip.corrections` (R4.8)."""
        ahead = self.store.incarnation + 3_600_000
        self.post({"djp3": [ahead, 1, False]})
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual((mesh["gossip"]["corrections"], mesh["duplicate_id"], mesh["duplicate_source"]),
                         (1, False, None))
        self.assertEqual((mesh["incarnation"], mesh["counter"]), (ahead + 1, 1))
        self.post({"djp3": [ahead + 60_000, 1, False]})
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual((mesh["gossip"]["corrections"], mesh["duplicate_id"], mesh["duplicate_source"]),
                         (1, True, ALICE))
        self.assertTrue(self.app.health()["duplicate_id"])

    def test_answering_is_from_memory(self):
        """R5.20: it never contacts the sidecar, a peer, or anything else."""
        self.post({"alice": [1763322000047, 535, False]})
        asked, sent = self.discovery.asked, len(self.transport.sent)
        for _ in range(5):
            for group in ("default", "staging"):
                self.app.mesh(group)
        self.assertEqual((self.discovery.asked, len(self.transport.sent)), (asked, sent))

    def test_what_health_says_of_the_peers(self):
        """R5.14: `peers_discovered`, and `peers_live`, the discovered addresses live in at least one group."""
        health = self.app.health()
        self.assertEqual((health["peers_discovered"], health["peers_live"]), (2, 1))
        self.discovery.answer = {ALICE: True, BOB: True, "100.64.0.11:7789": False}
        self.core.refresh_discovery()
        health = self.app.health()
        self.assertEqual((health["peers_discovered"], health["peers_live"]), (3, 2))


class MeshLeadAgentsTest(Signed, MeshFields):
    def test_one_for_each_lead_agent_a_key_entry_is_remembered_for_in_order_of_id(self):
        """5.5, `lead_agents`, with its example: `alice-web` with a statement
        of two agents, and `bob-docs` whose last has expired."""
        bob, carol = Lead(self.boss, "bob-docs", key_serial=2), Lead(self.boss, "carol")
        for lead in (carol, bob, self.lead):
            self.known(lead)
        held = self.statement(serial=12, agents=[agent("acme-web-pr-98 fix tests", "busy", "alice"),
                                                 agent("acme-web-pr-102 review", "waiting", "alice")])
        self.put_statement(held)
        self.put_statement(self.statement(bob, serial=40, seconds=5))
        self.clock.advance(6)
        self.store.expire()
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual(mesh["lead_agents"], [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": held.expires_at,
             "agents": 2},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": None, "agents": None},
            {"lead_agent": "carol", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None}])
        self.assertEqual(self.app.mesh("staging")["lead_agents"], [])

    def test_the_statement_serial_is_that_of_the_newest_taken_under_the_key_remembered(self):
        """And 0 when there is none (R4.19)."""
        self.known()
        self.put_statement(self.statement(serial=15))
        self.assertEqual(self.lead_agents()[0]["statement_serial"], 15)
        self.known(Lead(self.boss, "alice-web", key_serial=2))
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 2, "statement_serial": 0,
                                               "expires_at": None, "agents": None}])

    def test_a_statement_with_no_agents_counts_0_which_is_not_null(self):
        """5.5: `agents` is null only when no statement is held."""
        self.known()
        stmt = self.statement(agents=[])
        self.put_statement(stmt)
        row = self.lead_agents()[0]
        self.assertEqual((row["agents"], row["expires_at"]), (0, stmt.expires_at))
        self.check_mesh(self.app.mesh("default"))

    def test_agents_appear_as_a_count_only(self):
        """R5.20: `github_account`, `agent_name`, and `state` are served by
        `/v1/agents` and `/v1/mesh/gossip`, and by no other route."""
        self.known()
        self.put_statement(self.statement(agents=[agent("acme-web-pr-98 fix tests", "pondering", "alice"),
                                                  agent("acme-web-pr-102 review", "pondering", "alice")]))
        for answer in (self.app.mesh("default"), self.app.mesh("staging"), self.app.health()):
            text = encode_json(answer).decode("utf-8")
            for told in ("acme-web-pr-98", "acme-web-pr-102", "pondering", "github_account", "agent_name"):
                self.assertNotIn(told, text)
        self.assertEqual(self.lead_agents()[0]["agents"], 2)


# --------------------------------------------------------------------------- GET /health

HEALTH_FIELDS = ("freshness", "cursor", "incarnation", "peers_discovered", "peers_live", "last_gossip_age_s",
                 "rejected", "duplicate_id")


class HealthTest(Local):
    """R5.14."""
    groups = (("default", KEY), ("staging", ""))

    def setUp(self):
        super().setUp()
        self.gossip_app = GossipApp(self.store, None, self.stats, self.store.cfg,
                                    allow_source=lambda ip: ip.startswith("100.64."),
                                    identity=lambda ip: ip != STRANGER_IP)

    def post(self, name="default", source=ALICE_IP, proto=3, **fields) -> tuple:
        cfg = self.store.cfg
        key_hash = cfg.superuser_hash(name) if cfg.carries(name) else None
        group = {"name": name, "group_superuser_public_key_hash": key_hash, "sending_grange": "alice",
                 "granges": {}, "key_entries": [], "lead_agent_statements": [], **fields}
        return self.gossip_app.handle(source, encode_json({"proto": proto, "group": group}))

    def test_the_fields_of_a_grange_that_has_just_started(self):
        """R5.14: each field, and `last_gossip_age_s` null until the first."""
        health = self.app.health()
        for name in HEALTH_FIELDS:
            self.assertIn(name, health)
        self.assertEqual((health["cursor"], health["incarnation"]), (1, self.store.incarnation))
        self.assertEqual((health["peers_discovered"], health["peers_live"]), (0, 0))
        self.assertIsNone(health["last_gossip_age_s"])          # null until the first exchange
        self.assertEqual(health["rejected"], NO_REJECTIONS)
        self.assertIs(health["duplicate_id"], False)
        json.loads(encode_json(health))

    def test_the_freshness_block(self):
        """R5.14: the freshness block as today."""
        fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                               "CHECK_TAG": "agent-grange-latest"})
        health = LocalApp(self.store, self.stats, BUILD, fresh_cfg, FreshnessState(30)).health()
        self.assertEqual(sorted(health["freshness"]), ["consecutive_unchanged_polls", "last_polled", "last_summary",
                                                       "polls", "recheck_seconds"])
        self.assertEqual((health["freshness"]["polls"], health["freshness"]["recheck_seconds"]), (0, 30))

    def test_the_time_since_the_last_successful_exchange_for_any_group(self):
        """R5.14: `last_gossip_age_s`, in either direction."""
        self.post(name="other")                                 # refused: no exchange
        self.assertIsNone(self.app.health()["last_gossip_age_s"])
        self.assertEqual(self.post("staging", granges={"alice": [5, 1, False]}), (204, None))
        self.clock.advance(0.3)
        self.assertEqual(self.app.health()["last_gossip_age_s"], 0.3)
        self.clock.advance(60)
        self.assertEqual(self.post("default", granges={"alice": [5, 2, False]}, lead_agent_digest={})[0], 200)
        self.clock.advance(2)
        self.assertEqual(self.app.health()["last_gossip_age_s"], 2.0)

    def test_each_counter_counts_what_it_is_for_over_all_the_groups(self):
        """R5.11, R5.12, R5.13, R5.17, R5.34."""
        self.post(proto=2)
        self.post(name="other")
        self.post("default", group_superuser_public_key_hash=None)
        self.post("staging", group_superuser_public_key_hash=KEY_HASH)
        self.post(source="192.168.1.26")                        # R5.12
        self.post(source=STRANGER_IP)                           # R5.13
        self.post("staging", granges={f"g{i}": [1, 1, False] for i in range(1001)})
        self.assertEqual(self.app.health()["rejected"], {"proto": 1, "group": 1, "superuser": 2, "identity": 2,
                                                         "key": 0, "statement": 0, "overflow": 1})
        self.assertEqual(self.app.mesh("default")["rejected"], self.app.health()["rejected"])
        self.assertEqual(self.app.mesh("staging")["rejected"], self.app.health()["rejected"])

    def test_overflow_counts_ids_ignored_beyond_the_caps_as_well(self):
        """R5.14, R5.17: a grange holds entries for at most 1000 granges in a group, its own included."""
        self.assertEqual(self.post("staging", granges={f"g{i}": [1, 1, False] for i in range(1000)}), (204, None))
        self.assertEqual(len(listed(self.store, "staging")), 999)
        self.assertEqual(self.app.health()["rejected"]["overflow"], 1)
        self.gossip_app.handle(ALICE_IP, b" " * ((1 << 20) + 1))
        self.assertEqual(self.app.health()["rejected"]["overflow"], 2)
        self.assertEqual(self.app.mesh("default")["rejected"]["overflow"], 2)

    def test_the_cursor_and_the_incarnation_are_the_boards(self):
        """R5.14, R5.9."""
        self.assertEqual(self.app.health()["cursor"], self.store.picture()["cursor"])
        self.assertEqual(self.app.health()["incarnation"], self.store.picture()["incarnation"])


@needs_openssl
class HealthCountsSignaturesTest(Signed):
    def test_rejected_key_and_rejected_statement(self):
        """R5.14, R5.41: messages refused for a key entry that is not
        verified, and for a statement whose signature does not check."""
        gossip_app = GossipApp(self.store, None, self.stats, self.store.cfg, allow_source=lambda ip: True)

        def post(entries=(), statements=()):
            group = {"name": "default", "group_superuser_public_key_hash": keys.key_hash(self.boss.public),
                     "sending_grange": "alice", "granges": {}, "key_entries": [e.to_json() for e in entries],
                     "lead_agent_statements": [s.to_json() for s in statements]}
            return gossip_app.handle(ALICE_IP, encode_json({"proto": 3, "group": group}))[0]

        self.assertEqual(post([self.outsider.entry("bob-docs")]), 403)
        self.assertEqual(self.app.health()["rejected"], {**NO_REJECTIONS, "key": 1})
        self.assertEqual(post([self.lead.entry]), 204)
        forged = self.outsider.statement("alice-web", 16, self.later(), [agent("acme-web-pr-98")])
        self.assertEqual(post(statements=[forged]), 403)
        self.assertEqual(post(statements=[forged]), 403)
        self.assertEqual(self.app.health()["rejected"], {**NO_REJECTIONS, "key": 1, "statement": 2})
        self.assertEqual(post(statements=[self.statement(serial=1)]), 204)       # what is taken counts nothing
        self.assertEqual(self.app.health()["rejected"], {**NO_REJECTIONS, "key": 1, "statement": 2})
        # put to the local API, a forged statement is refused and not counted: the counts are of gossip (R5.14)
        self.assertEqual(self.put_statement(self.outsider.statement("alice-web", 17, self.later(), []))[0], 403)
        self.assertEqual(self.app.health()["rejected"], {**NO_REJECTIONS, "key": 1, "statement": 2})


# --------------------------------------------------------------------------- over HTTP

class Http(unittest.TestCase):
    """The local API on an in-process server, on loopback and a port the system picks."""
    groups = (("default", KEY),)

    def setUp(self):
        self.clock = SystemClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                                    "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        self.app = LocalApp(self.store, Stats(self.clock), BUILD, self.fresh_cfg, self.fresh_state)
        self.server = Server(("127.0.0.1", 0), make_handler(self.app))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, body=None, raw=None, timeout=40) -> tuple:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        payload = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        try:
            conn.request(method, path, body=payload)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)

    def status(self, method: str, path: str) -> int:
        """The status alone, for a method whose answer need not have a body to read."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            resp.read()
        finally:
            conn.close()
        return resp.status

    def declared(self, path: str, length: int) -> tuple:
        """The answer to a PUT that declares `length` bytes and sends none of
        them: what is refused for its size is refused before it is read."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("PUT", path)
            conn.putheader("Content-Length", str(length))
            conn.endheaders()
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)

    def make_stale(self) -> None:
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, changed=True)


class HttpRoutesTest(Http):
    def test_a_statement_over_1_mib_is_413_before_it_is_read(self):
        """R5.1: the first check."""
        for length in ((1 << 20) + 1, 1 << 30):
            status, body = self.declared("/v1/statement", length)
            self.assertEqual(status, 413)
            self.assertIsInstance(body["error"], str)

    def test_a_statement_of_exactly_1_mib_is_read(self):
        """R5.1: at most 1 MiB."""
        status, _ = self.request("PUT", "/v1/statement", raw=b"{}" + b" " * ((1 << 20) - 2))
        self.assertEqual(status, 400)                           # read, and not a well-formed statement

    def test_a_key_entry_over_8_kib_is_413_before_it_is_read(self):
        """R5.29: the first check."""
        for length in (8193, 1 << 20):
            status, body = self.declared("/v1/key", length)
            self.assertEqual(status, 413)
            self.assertIsInstance(body["error"], str)
        self.assertEqual(self.request("PUT", "/v1/key", raw=b" " * 8193)[0], 413)
        self.assertEqual(self.request("PUT", "/v1/key", raw=b"{" * 8193)[0], 413)               # whatever it holds
        self.assertEqual(self.request("PUT", "/v1/key", raw=b"{}" + b" " * 8190)[0], 400)       # 8 KiB is read

    def test_a_body_that_is_not_json_or_not_what_the_route_takes_is_400(self):
        """R9.10."""
        for path in ("/v1/statement", "/v1/key"):
            for raw in (b"{", b"[]", b"NaN", b"\xff", b'{"signed": 3}', b'{"agents": []}', b"null"):
                status, body = self.request("PUT", path, raw=raw)
                self.assertEqual(status, 400, (path, raw))
                self.assertIsInstance(body["error"], str)
        self.assertEqual(self.request("GET", "/health")[0], 200)          # and the server carries on

    def test_a_put_with_no_length_is_400(self):
        """R9.10: no body is read without its length."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("PUT", "/v1/statement")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 400)
        conn.close()

    def test_put_v1_farm_is_gone(self):
        """5.1, and step 7 of 4.6: there is no such route, and nothing unsigned puts an agent on a board."""
        status, _ = self.request("PUT", "/v1/farm", {"agents": [{"github_account": "bob",
                                                                 "agent_name": "acme-web-pr-98", "state": "busy"}]})
        self.assertEqual(status, 404)
        self.assertEqual(self.request("PUT", "/v1/farm", {"agents": [{"owner": "bob", "name": "acme-web-pr-98",
                                                                      "state": "busy"}]})[0], 404)
        self.assertEqual(self.request("GET", "/v1/agents")[1]["groups"], [{"name": "default", "lead_agents": []}])

    def test_an_unknown_route_is_404(self):
        """The routes are the ones sections 5.1 to 5.6 name; gossip is on its own listener (R3.4)."""
        for method, path in (("GET", "/nope"), ("GET", "/v1"), ("PUT", "/v1/statements"), ("GET", "/v1/keys"),
                             ("POST", "/v1/gossip")):
            self.assertEqual(self.request(method, path, {} if method != "GET" else None)[0], 404, path)

    def test_a_method_a_route_does_not_accept_is_405(self):
        """R5.19 for the views, and the same for the rest."""
        for method, path in (("GET", "/v1/statement"), ("POST", "/v1/statement"), ("DELETE", "/v1/statement"),
                             ("GET", "/v1/key"), ("POST", "/v1/key"), ("DELETE", "/v1/key"),
                             ("PUT", "/v1/agents"), ("POST", "/v1/agents"), ("DELETE", "/v1/agents"),
                             ("PUT", "/health"), ("POST", "/version"),
                             ("PUT", "/v1/mesh"), ("POST", "/v1/mesh"), ("DELETE", "/v1/mesh"),
                             ("PUT", "/v1/mesh/gossip"), ("POST", "/v1/mesh/gossip"), ("DELETE", "/v1/mesh/gossip"),
                             ("PUT", "/v1/tailnet"), ("POST", "/v1/tailnet"), ("GET", "/v1/tailnet/ping"),
                             ("PUT", "/v1/tailnet/ping")):
            body = {} if method in ("PUT", "POST") else None
            self.assertEqual(self.request(method, path, body)[0], 405, (method, path))

    def test_head_and_options_are_methods_a_route_does_not_accept_too(self):
        """R5.19: a method a route does not accept is refused with 405. None of
        the four views accepts HEAD or OPTIONS."""
        views = ("/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web", "/v1/tailnet", "/v1/tailnet/ping?peer=alice")
        answered = {f"{method} {path}": self.status(method, path) for path in views for method in ("HEAD", "OPTIONS")}
        self.assertEqual(answered, dict.fromkeys(answered, 405))

    def test_head_and_options_are_503_like_everything_else_while_the_image_is_stale(self):
        """R5.16, R5.19: while stale, every route answers 503."""
        self.make_stale()
        routes = ("/health", "/v1/agents", "/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web", "/v1/tailnet")
        answered = {f"{method} {path}": self.status(method, path) for path in routes for method in ("HEAD", "OPTIONS")}
        self.assertEqual(answered, dict.fromkeys(answered, 503))

    def test_health_is_200_with_its_fields_while_the_image_is_current(self):
        """R5.14."""
        status, health = self.request("GET", "/health")
        self.assertEqual(status, 200)
        for name in HEALTH_FIELDS:
            self.assertIn(name, health)
        self.assertEqual(sorted(health["rejected"]), COUNTERS)
        self.assertEqual(health["incarnation"], self.store.incarnation)

    def test_version_is_the_baked_git_metadata(self):
        """R5.15."""
        self.assertEqual(self.request("GET", "/version"), (200, BUILD))

    def test_every_route_is_503_while_the_image_is_stale(self):
        """R5.16, R5.1, R5.19, R5.29."""
        self.make_stale()
        for method, path, body in (("GET", "/health", None), ("GET", "/version", None), ("GET", "/v1/agents", None),
                                   ("PUT", "/v1/statement", STATEMENT), ("PUT", "/v1/key", ENTRY),
                                   ("PUT", "/v1/statement", {}), ("GET", "/v1/mesh", None),
                                   ("GET", "/v1/mesh/gossip?lead_agent=alice-web", None), ("GET", "/v1/tailnet", None),
                                   ("POST", "/v1/tailnet/ping?peer=alice", None), ("PUT", "/v1/farm", {"agents": []}),
                                   ("GET", "/nope", None), ("DELETE", "/v1/key", None)):
            status, reply = self.request(method, path, body)
            self.assertEqual(status, 503, (method, path))
            self.assertEqual(reply["tag_commit"], "b" * 40)

    def test_the_mesh_routes_answer_and_take_the_group_as_r5_19_says(self):
        """R5.19, R5.20, R5.36, over HTTP."""
        status, mesh = self.request("GET", "/v1/mesh")
        self.assertEqual((status, mesh["group"], mesh["groups"]), (200, "default", ["default"]))
        self.assertEqual(self.request("GET", "/v1/mesh?group=default")[1]["group"], "default")
        self.assertEqual(self.request("GET", "/v1/mesh?group=other")[0], 404)
        self.assertEqual(self.request("GET", "/v1/mesh?group=Not%20A%20Name")[0], 400)
        status, message = self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web")
        self.assertEqual((status, sorted(message)), (200, ["group", "proto"]))
        self.assertEqual(self.request("GET", "/v1/mesh/gossip")[0], 400)
        self.assertEqual(self.request("GET", "/v1/mesh/gossip?lead_agent=Not%20An%20Id")[0], 400)
        self.assertEqual(self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web&group=other")[0], 404)

    def test_a_bad_after_or_wait_is_400(self):
        """R5.7."""
        for query in ("after=-1", "after=x", "after=1.5", "after=", "wait=-1", "wait=soon", "wait=nan",
                      "after=1&wait=-0.5"):
            status, body = self.request("GET", f"/v1/agents?{query}")
            self.assertEqual(status, 400, query)
            self.assertIsInstance(body["error"], str)

    def test_a_long_poll_with_nothing_happening_answers_at_wait_with_the_current_picture(self):
        """R5.7."""
        status, first = self.request("GET", "/v1/agents")
        self.assertEqual(status, 200)
        started = time.monotonic()
        status, body = self.request("GET", f"/v1/agents?after={first['cursor']}&wait=0.5")
        elapsed = time.monotonic() - started
        self.assertEqual((status, body), (200, first))
        self.assertGreaterEqual(elapsed, 0.45)
        self.assertLess(elapsed, 5)

    def test_an_after_other_than_the_cursor_answers_at_once(self):
        """R5.7, R5.8."""
        cursor = self.request("GET", "/v1/agents")[1]["cursor"]
        for query in ("after=0&wait=30", f"after={cursor + 1}&wait=30", f"after={cursor + 500}&wait=30", "wait=30",
                      f"after={cursor}&wait=0"):
            started = time.monotonic()
            self.assertEqual(self.request("GET", f"/v1/agents?{query}")[0], 200)
            self.assertLess(time.monotonic() - started, 5, query)


@needs_openssl
class HttpPutTest(Http):
    @classmethod
    def setUpClass(cls):
        cls.boss, cls.outsider = Signer(), Signer()
        cls.groups = (("default", cls.boss.public),)

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def statement(self, serial=None, agents=None):
        agents = agents if agents is not None else [agent("acme-web-pr-98 fix tests", account="alice")]
        return self.lead.statement(self.store.now_ms() + 300_000, agents, serial=serial).to_json()

    def test_a_key_entry_and_a_statement_put_over_http_show_on_the_board(self):
        """5.6, 5.1, 5.2."""
        self.assertEqual(self.request("PUT", "/v1/key", self.lead.entry.to_json()), (204, None))
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement()), (204, None))
        status, picture = self.request("GET", "/v1/agents")
        self.assertEqual((status, picture["grange"]), (200, "djp3"))
        lead = picture["groups"][0]["lead_agents"][0]
        self.assertEqual((lead["lead_agent"], lead["key"]), ("alice-web", self.lead.entry.to_json()))
        self.assertEqual(lead["agents"], [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests",
                                           "state": "busy"}])
        mesh = self.request("GET", "/v1/mesh")[1]
        self.assertEqual(mesh["local_api"]["statements_put"], 1)
        message = self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web")[1]
        self.assertEqual(len(message["group"]["lead_agent_statements"]), 1)

    def test_an_entry_written_with_spaces_is_taken(self):
        """R4.10: the spacing of the JSON does not matter, and 8 KiB is room enough (R5.29)."""
        raw = json.dumps(self.lead.entry.to_json(), indent=8).encode()
        self.assertLess(len(raw), 8192)
        self.assertEqual(self.request("PUT", "/v1/key", raw=raw), (204, None))

    def test_each_refusal_has_its_status_and_says_why(self):
        """R5.1, R5.29: a refusal says which of these failed."""
        forged_entry = self.outsider.entry("bob-docs").to_json()
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement())[0], 409)        # no entry yet
        self.assertEqual(self.request("PUT", "/v1/key", forged_entry)[0], 403)
        self.request("PUT", "/v1/key", self.lead.entry.to_json())
        forged = self.outsider.statement("alice-web", 1, self.store.now_ms() + 300_000, []).to_json()
        self.assertEqual(self.request("PUT", "/v1/statement", forged)[0], 403)
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement(serial=5)), (204, None))
        for status, path, body in ((409, "/v1/statement", self.statement(serial=5)),
                                   (403, "/v1/statement", forged), (403, "/v1/key", forged_entry),
                                   (400, "/v1/statement", {}), (400, "/v1/key", {})):
            got, reply = self.request("PUT", path, body)
            self.assertEqual(got, status)
            self.assertEqual(sorted(reply), ["error"])
            self.assertTrue(reply["error"])

    def test_a_statement_put_wakes_a_waiting_long_poll(self):
        """R5.6, R5.7: a change answers a held request immediately."""
        self.request("PUT", "/v1/key", self.lead.entry.to_json())
        cursor = self.request("GET", "/v1/agents")[1]["cursor"]
        result = {}

        def poll():
            result["body"] = self.request("GET", f"/v1/agents?after={cursor}&wait=10")[1]
            result["done"] = time.monotonic()
        waiting = threading.Thread(target=poll)
        waiting.start()
        deadline = time.monotonic() + 5
        while self.store.long_polls != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        put = time.monotonic()
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement())[0], 204)
        waiting.join(8)
        self.assertFalse(waiting.is_alive())
        self.assertLess(result["done"] - put, 5.0)
        self.assertNotEqual(result["body"]["cursor"], cursor)
        self.assertEqual(result["body"]["groups"][0]["lead_agents"][0]["lead_agent"], "alice-web")

    def test_a_refresh_does_not_wake_it(self):
        """R5.6: a refresh does not move the cursor; a reader sees the new `expires_at` with its next answer."""
        agents = [agent("acme-web-pr-98 fix tests", account="alice")]
        self.request("PUT", "/v1/key", self.lead.entry.to_json())
        self.request("PUT", "/v1/statement", self.statement(agents=agents))
        cursor = self.request("GET", "/v1/agents")[1]["cursor"]
        refresh = self.lead.statement(self.store.now_ms() + 400_000, agents).to_json()
        self.assertEqual(self.request("PUT", "/v1/statement", refresh)[0], 204)
        started = time.monotonic()
        status, picture = self.request("GET", f"/v1/agents?after={cursor}&wait=0.4")
        self.assertGreaterEqual(time.monotonic() - started, 0.35)
        self.assertEqual((status, picture["cursor"]), (200, cursor))
        self.assertEqual(picture["groups"][0]["lead_agents"][0]["expires_at"], refresh["signed"]["expires_at"])


if __name__ == "__main__":
    unittest.main()
