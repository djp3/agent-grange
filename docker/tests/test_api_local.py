"""The local API (5.1, 5.2, 5.4, 5.5, 5.6), every call to it signed (5.7): by
calling `LocalApp` where that is all of a route, as the caller a checked
signature gives it, and on an in-process server on loopback for what only
HTTP shows: the limit on a body before it is read, the signature before the
path and the method, the methods a route accepts, and the 503 of a stale
image.

  PUT /v1/statement   each refusal of R5.1 in its order, and 204 (R5.3)
  PUT /v1/key         each refusal of R5.29 in its order, and 204 (R5.30)
  both                what a refusal says: the words, a code, and its fields, in the three tables of R5.42
  GET /v1/agents      the long-poll parameters (R5.7, R5.8), and the board of the call's group (R5.5)
  GET /health         R5.14
  GET /v1/mesh        every field of the table in 5.5 (R5.19, R5.20)
  GET /v1/mesh/gossip what gossip carries about one lead agent or one read-only agent (R5.36)
  over HTTP           what is answered before the signature is looked at, and what after it (R5.46)

The signature of a call itself, each way it fails, and what each kind of key
may ask have a file of their own, `test_signed_calls.py` (R10.9).
"""
import http.client
import json
import re
import threading
import time
import unittest
from pathlib import Path
from typing import NamedTuple
from unittest import mock
from urllib.parse import unquote

import freshness
from grange import keys
from grange.api_gossip import GossipApp
from grange.api_local import LocalApp, make_handler, parse_long_poll
from grange.calls import Caller
from grange.clock import FakeClock, SystemClock
from grange.freshness_watch import FreshnessState
from grange.gossip import Core
from grange.httpbase import Server
from grange.model import ValidationError, encode_json, parse_gossip
from grange.state import Refusal, Store
from grange.stats import Stats
from grange.ticker import Ticker

from helpers import agent, board, lead_rows, listed, make_store, signed_call, superuser
from keysupport import EXAMPLE, Lead, Reader, Signer, needs_openssl

KEY = EXAMPLE["group_superuser_public_key"]
KEY_HASH = EXAMPLE["group_superuser_public_key_hash"]
ENTRY = EXAMPLE["key_entry"]
STATEMENT = EXAMPLE["statement"]
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
TLS_HASH = "sha256:" + "5be1" * 16      # the hash of a TLS key, as a running grange gives it (R5.50)
COUNTERS = ["group", "identity", "key", "overflow", "proto", "statement", "superuser"]
NO_REJECTIONS = dict.fromkeys(COUNTERS, 0)
OWN, ALICE, BOB = "100.64.0.5:7789", "100.64.0.6:7789", "100.64.0.9:7789"
ALICE_IP, STRANGER_IP = "100.64.0.6", "100.64.0.40"
HOURS_72_MS = 72 * 3600 * 1000
PROTO = 5                               # as 5.3 and 5.5 print it since read-only agents' entries (R4.24)
REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image

# R5.42 as the requirements write it, in its three tables and in the order of each: the code, the
# status it comes under, and the fields beside it. Each table is under the line that heads it.
OF_THE_SIGNATURE = {
    "call_not_signed": (401, ()),
    "group_not_carried": (401, ()),
    "group_without_superuser_key": (401, ()),
    "no_key_entry": (401, ()),
    "key_removed": (401, ("key_serial_remembered",)),
    "key_serial_mismatch": (401, ("key_serial_remembered",)),
    "signature_invalid": (401, ()),
    "signed_too_long_ago": (401, ("signed_at", "grange_clock")),
    "signed_too_far_ahead": (401, ("signed_at", "grange_clock")),
}
OF_THE_KEY = {
    "key_kind_not_allowed": (403, ("signer_kind", "signer_kinds_allowed")),
    "not_the_signers_group": (403, ("group",)),
    "not_the_signers_statement": (403, ()),
}
OF_WHAT_WAS_PUT = {
    "body_too_large": (413, ()),
    "malformed": (400, ()),
    "no_key_entry": (409, ()),
    "key_removed": (409, ("key_serial_remembered",)),
    "key_serial_mismatch": (409, ("key_serial_remembered",)),
    "signature_invalid": (403, ()),
    "expired": (409, ("expires_at", "grange_clock")),
    "expires_too_far_ahead": (409, ("expires_at", "grange_clock")),
    "not_newer": (409, ("key_serial_taken", "statement_serial_taken")),
    "key_serial_lower": (409, ("key_serial_remembered",)),
    "key_serial_not_higher": (409, ("key_serial_remembered",)),
    "too_many_lead_agents": (409, ("lead_agents_remembered",)),
    "too_many_read_only_agents": (409, ("read_only_agents_remembered",)),
}
TABLES = (("Of the call's signature, on every route, in the order of R5.46:", OF_THE_SIGNATURE),
          ("Of what the signer's key may do (R5.47):", OF_THE_KEY),
          ("Of what was put, in the order of R5.1, R5.29, and R5.43:", OF_WHAT_WAS_PUT))
# A code that stands in two tables is the same failure of two things, and the status says of which:
# 401 is of the call's signature, and 403 or 409 of what the call carried.
IN_TWO_TABLES = {"no_key_entry", "key_removed", "key_serial_mismatch", "signature_invalid"}
# What a call whose signature has checked is refused with: a row of the second table or of the
# third, which share no code. A 401 is a row of the first, and is held to it by itself.
REFUSALS = {**OF_THE_KEY, **OF_WHAT_WAS_PUT}

# The rows the third table marks as a statement's alone, as an entry's alone, as a removal's alone
# (R5.43), and as an entry's or a removal's.
STATEMENT_ONLY = {"no_key_entry", "key_removed", "key_serial_mismatch", "expired", "expires_too_far_ahead",
                  "not_newer"}
ENTRY_ONLY = {"key_serial_lower"}
REMOVAL_ONLY: set = set()
ENTRY_OR_REMOVAL = {"key_serial_not_higher", "too_many_lead_agents", "too_many_read_only_agents"}
STATEMENT_CODES = set(OF_WHAT_WAS_PUT) - ENTRY_ONLY - REMOVAL_ONLY - ENTRY_OR_REMOVAL
ENTRY_CODES = set(OF_WHAT_WAS_PUT) - STATEMENT_ONLY - REMOVAL_ONLY
REMOVAL_CODES = set(OF_WHAT_WAS_PUT) - STATEMENT_ONLY - ENTRY_ONLY
BEFORE_ANY_CHECK = {"body_too_large", "malformed"}      # answered by the route before LocalApp is asked
# The rows of the second table that each put can meet. Only a statement has a lead agent to be the
# signer's own.
STATEMENT_KEY_CODES = set(OF_THE_KEY)
ENTRY_KEY_CODES = REMOVAL_KEY_CODES = set(OF_THE_KEY) - {"not_the_signers_statement"}
# The two views that take `group=` refuse in the same form (R5.42, with R5.19 and R5.36).
VIEW_REFUSALS = (("not_the_signers_group", 403), ("malformed", 400))

# The example of R5.42, as it is written there: statement 14 put when the grange has taken 15.
EXAMPLE_REFUSAL = {
    "error": "the statement has key serial 1 and statement serial 14; the newest this grange has taken for "
             "alice-web has 1 and 15",
    "refusal_reason": "not_newer", "key_serial_taken": 1, "statement_serial_taken": 15}


def as_json(value):
    """What is put, as the JSON a call carries it: of a statement or an entry
    made for a test, or the value itself."""
    return value.to_json() if hasattr(value, "to_json") else value


class Refusals:
    """What a refusal says (R5.42): `error` in words for a person,
    `refusal_reason` as a code for a program, and each number or name the
    refusal speaks of as a field of its own."""

    def assert_words(self, body: dict) -> None:
        self.assertIsInstance(body.get("error"), str, body)
        self.assertGreater(len(body["error"].split()), 2, body)

    def assert_in_the_table(self, answer: tuple, codes=REFUSALS, table=REFUSALS) -> str:
        """`answer`, (status, body), is a row of `table`: one of `codes`
        under the status of its row, the words, and beside them the fields of
        that row and no others. The table is that of a call whose signature
        has checked, the second and the third of R5.42, unless the first is
        given. Returns the code."""
        status, body = answer[0], answer[1]
        self.assertIsInstance(body, dict, answer)
        code = body.get("refusal_reason")
        self.assertIn(code, codes, body)
        self.assertIn(code, table, body)
        want_status, names = table[code]
        self.assertEqual(status, want_status, body)
        self.assert_words(body)
        self.assertEqual(sorted(body), sorted(("error", "refusal_reason") + names), body)
        self.assertEqual(json.loads(encode_json(body)), body)          # a JSON object, as it goes over the wire
        return code

    def _assert_row(self, answer: tuple, table: dict, code: str, fields: dict) -> dict:
        self.assertEqual(self.assert_in_the_table(answer, table, table), code, answer)
        body = answer[1]
        self.assertEqual(sorted(fields), sorted(table[code][1]), "a value for every field of the row")
        for name, value in fields.items():
            if isinstance(value, list):                                # the kinds of key that may, in any order
                self.assertIsInstance(body[name], list, name)
                self.assertTrue(all(isinstance(item, str) for item in body[name]), body)
                self.assertEqual(sorted(body[name]), sorted(value), name)
            else:
                self.assertIs(type(body[name]), type(value), name)     # a number: no string, and no true or false
                self.assertEqual(body[name], value, name)
        return body

    def assert_refusal(self, answer: tuple, code: str, **fields) -> dict:
        """`answer` is the row for `code` in the tables of a call whose
        signature has checked: of what the signer's key may do, or of what
        was put. Each field beside it has the type and the value given here.
        Returns the body."""
        return self._assert_row(answer, REFUSALS, code, fields)

    def assert_not_signed(self, answer: tuple, code: str, **fields) -> dict:
        """`answer`, (status, body, headers) as it came over HTTP, is the row
        for `code` in the table of the call's signature: 401, with the header
        HTTP asks of one (R5.46), and the fields of that row. Returns the body."""
        self.assertEqual(answer[0], 401, answer)
        challenge = [value for name, value in answer[2].items() if name.lower() == "www-authenticate"]
        self.assertEqual(challenge, ["Grange-Signature"], answer)
        return self._assert_row(answer, OF_THE_SIGNATURE, code, fields)

    def assert_names_no_group_but(self, body: dict, own: str, *others) -> None:
        """R5.42: a refusal names no group but the call's own. None of
        `others` is in it, in its words or beside them."""
        said = encode_json({name: value for name, value in body.items() if name != "refusal_reason"}).decode("utf-8")
        for group in others:
            if group != own:
                self.assertIsNone(re.search(rf"(?<![a-z0-9-]){re.escape(group)}(?![a-z0-9-])", said), (group, said))

    def assert_error_alone(self, answer: tuple, status: int) -> None:
        """Every other refusal of the local API has `error` alone (R5.42)."""
        got, body = answer[0], answer[1]
        self.assertEqual(got, status, answer)
        self.assertEqual(sorted(body), ["error"], body)
        self.assertIsInstance(body["error"], str)
        self.assertTrue(body["error"].strip())


class Local(Refusals, unittest.TestCase):
    """The local API of the grange `djp3`, on a clock the test moves.
    `LocalApp` is asked once a call's signature has checked (R5.46), so
    whatever is put here comes with its caller: the super user of `default`
    where a test names none, whose key may make every call (R5.47)."""
    groups = (("default", KEY),)

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.stats = Stats(self.clock)
        self.app = LocalApp(self.store, self.stats, BUILD, tls_public_key_hash=TLS_HASH)

    def _put(self, take, value, caller, codes: set) -> tuple:
        try:
            answer = take(as_json(value), caller or superuser())
        except ValidationError as e:
            return e.status, {"error": e.message}
        if answer != (204, None):
            self.assert_in_the_table(answer, codes)
        return answer

    def put_statement(self, value, caller: Caller = None) -> tuple:
        """(status, body) as LocalApp answers a statement put to it by
        `caller`: the body is None when it is taken, and otherwise the
        refusal of R5.42, held here to the row of the second or the third
        table it is, whichever that is. A body that is not a well-formed
        statement reaches no check of LocalApp's but what the caller's key
        may do: it raises, and the route answers the 400 and gives it its
        code, which the tests over HTTP look at. Here such a body gives its
        status and its words."""
        return self._put(self.app.put_statement, value, caller,
                         (STATEMENT_CODES - BEFORE_ANY_CHECK) | STATEMENT_KEY_CODES)

    def put_key(self, value, caller: Caller = None) -> tuple:
        """The same for a key entry put."""
        return self._put(self.app.put_key, value, caller, (ENTRY_CODES - BEFORE_ANY_CHECK) | ENTRY_KEY_CODES)

    def remove_key(self, value, caller: Caller = None) -> tuple:
        """The same for a removal sent with `DELETE /v1/key` (R5.43)."""
        return self._put(self.app.remove_key, value, caller, (REMOVAL_CODES - BEFORE_ANY_CHECK) | REMOVAL_KEY_CODES)

    def refused(self, ask, *args) -> tuple:
        """(status, body) of the refusal that `ask` raises, as the route answers it."""
        with self.assertRaises(Refusal) as caught:
            ask(*args)
        return caught.exception.status, caught.exception.body()

    def later(self, seconds: float = 300) -> int:
        """A time `seconds` ahead of this grange's clock, as `expires_at` writes one."""
        return self.store.now_ms() + int(seconds * 1000)

    def state(self) -> tuple:
        """All that a refusal must leave as it was."""
        return (self.store.picture(), [self.store.mesh_view(name) for name in self.store.cfg.group_names],
                list(self.store.events), self.app.health())

    def kept(self) -> tuple:
        """The part of that which no clock moves: the board, the lead agents
        and the read-only agents remembered in each group, what was handed
        on, and the count of statements put."""
        views = [self.store.mesh_view(name) for name in self.store.cfg.group_names]
        return (self.store.picture(), [(view["lead_agents"], view["read_only_agents"]) for view in views],
                list(self.store.events), self.store.statements_put)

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
    """R5.7, R5.8, with what `parse_long_poll` gives handed to the Store as
    the route does, beside the group the call is signed for (R5.5)."""

    def ask(self, query: str) -> tuple:
        started = time.monotonic()
        picture = self.store.wait_for(*parse_long_poll(query), "default")
        return picture, time.monotonic() - started

    def test_a_restarted_grange_starts_its_cursor_from_1(self):
        """R5.8."""
        self.assertEqual(self.store.picture("default")["cursor"], 1)
        self.assertEqual(Store(self.store.cfg, self.clock, log=lambda m: None).picture("default")["cursor"], 1)

    def test_only_after_equal_to_the_cursor_waits(self):
        """After less than the cursor means something changed, and greater
        that the grange restarted: both are answered immediately."""
        cursor = self.store.picture("default")["cursor"]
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

BREAKS_THE_RULE = ("group=Default", "group=", "group=-default", "group=default-", "group=de%20fault",
                   "group=default%0A", "group=" + "x" * 57, "group=%1B%5B2J")


class GroupOfOneTest(Local):
    """R5.19, for a grange that carries one group: the two views are about
    the group the call is signed for (R5.47)."""

    def test_the_calls_group_is_taken_when_the_parameter_is_left_out(self):
        """R5.19."""
        self.assertEqual(self.app.group_of("", superuser()), "default")
        self.assertEqual(self.app.group_of("lead_agent=alice-web", superuser()), "default")

    def test_it_may_still_be_named(self):
        """R5.19: as it had to be up to release 1.2.0 on a grange with
        several groups, and then it names the call's group."""
        self.assertEqual(self.app.group_of("group=default", superuser()), "default")
        self.assertEqual(self.app.group_of("lead_agent=alice-web&group=default", superuser()), "default")

    def test_another_group_is_403(self):
        """R5.19, and R5.42: `not_the_signers_group`, with `group`, the one
        the call is signed for. Up to release 1.2.0 a group not carried was
        404 with the names of the groups carried. The refusal now names no
        group but the call's own."""
        body = self.assert_refusal(self.refused(self.app.group_of, "group=staging", superuser()),
                                   "not_the_signers_group", group="default")
        self.assert_names_no_group_but(body, "default", "staging")

    def test_a_name_that_breaks_the_rule_is_400(self):
        """R5.19 with the rule of section 7, and R5.42: `malformed`, with the
        words and nothing else beside it. The name is not repeated."""
        for query in BREAKS_THE_RULE:
            body = self.assert_refusal(self.refused(self.app.group_of, query, superuser()), "malformed")
            self.assertTrue(body["error"].isprintable(), query)
            given = unquote(query.partition("=")[2])
            self.assertTrue(not given or given not in body["error"], query)


class GroupOfSeveralTest(Local):
    """R5.19, for a grange that carries several: `staging` and `default` with
    a super user key each, and `scratch` with none."""
    groups = (("staging", KEY), ("default", KEY), ("scratch", ""))

    def test_leaving_it_out_takes_the_calls_group(self):
        """R5.19, R5.42: up to release 1.2.0 this was 400, `group_required`,
        with the names of the groups carried. A call now says its group
        before it asks anything. A parameter of another name is not `group=`."""
        for group in ("default", "staging"):
            for query in ("", "lead_agent=alice-web", "groups=scratch", "Group=scratch"):
                self.assertEqual(self.app.group_of(query, superuser(group)), group, query)

    def test_a_call_may_name_its_own_group(self):
        """R5.19."""
        for group in ("default", "staging"):
            self.assertEqual(self.app.group_of(f"group={group}", superuser(group)), group)
            self.assertEqual(self.app.group_of(f"lead_agent=alice-web&group={group}", superuser(group)), group)

    def test_a_name_that_breaks_the_rule_is_400(self):
        """R5.19, and R5.42: `malformed`, for a name that breaks the rule,
        whichever group the call is signed for."""
        for group in ("default", "staging"):
            for query in BREAKS_THE_RULE:
                self.assert_refusal(self.refused(self.app.group_of, query, superuser(group)), "malformed")

    def test_a_group_other_than_the_calls_is_403_whether_this_grange_carries_it_or_not(self):
        """R5.19, and R5.42: `not_the_signers_group`, with `group`. The
        refusal is the same for a group this grange carries, with a super
        user key or with none, and for one it does not carry: it names no
        group but the call's own, and so says nothing of what else is here.
        Up to release 1.2.0 a group not carried was 404, `group_not_carried`,
        with the names of those that are."""
        answers = [self.refused(self.app.group_of, f"group={group}", superuser())
                   for group in ("staging", "scratch", "other", "default-2", "stagin")]
        for answer in answers:
            self.assert_refusal(answer, "not_the_signers_group", group="default")
        self.assertEqual(answers, answers[:1] * len(answers))
        self.assert_refusal(self.refused(self.app.group_of, "group=default", superuser("staging")),
                            "not_the_signers_group", group="staging")
        self.assert_refusal(self.refused(self.app.group_of, "lead_agent=alice-web&group=default",
                                         superuser("staging")), "not_the_signers_group", group="staging")


# --------------------------------------------------------------------------- with keys made for the test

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
        """This grange remembers the key entry of the lead agent, or of the
        read-only agent given: its group's super user has put it."""
        lead = lead or self.lead
        self.assertEqual(self.put_key(lead.entry, superuser(lead.group)), (204, None))

    def lead_agents(self, group="default") -> list:
        return lead_rows(self.app.mesh(group)["lead_agents"])


# --------------------------------------------------------------------------- GET /v1/agents: the board

class BoardTest(Signed):
    """R5.5: what `GET /v1/agents` is answered with, asked of the Store as
    the route asks it: the board of the group the call is signed for."""

    def board_of(self, group: str) -> dict:
        return self.store.wait_for(*parse_long_poll(""), group)

    def test_groups_holds_the_one_group_the_call_is_signed_for(self):
        """R5.5, on a grange that carries three: `groups` holds that one
        group, and stays a list. Up to release 1.2.0 the answer held every
        group this grange carries. The top of the answer is the grange's own
        whichever group is asked (R5.9)."""
        theirs = Lead(self.second, "alice-web", group="staging")
        self.known()
        self.known(theirs)
        mine = self.statement(agents=[agent("acme-web-pr-98 fix tests", account="alice")])
        other = theirs.statement(self.later(), [agent("acme-web-pr-102 review", account="alice")])
        self.assertEqual(self.put_statement(mine, self.lead.caller), (204, None))
        self.assertEqual(self.put_statement(other, theirs.caller), (204, None))
        default, staging = self.board_of("default"), self.board_of("staging")
        self.assertEqual([group["name"] for group in default["groups"]], ["default"])
        self.assertEqual([group["name"] for group in staging["groups"]], ["staging"])
        self.assertEqual([row["agents"][0]["agent_name"] for row in default["groups"][0]["lead_agents"]],
                         ["acme-web-pr-98 fix tests"])
        self.assertEqual([row["agents"][0]["agent_name"] for row in staging["groups"][0]["lead_agents"]],
                         ["acme-web-pr-102 review"])
        self.assertNotIn("acme-web-pr-102", encode_json(default).decode("utf-8"))
        for picture in (default, staging):
            self.assertEqual(sorted(picture), ["cursor", "grange", "groups", "incarnation"])
            self.assertEqual((picture["cursor"], picture["grange"], picture["incarnation"]),
                             (self.store.cursor, "djp3", self.store.incarnation))

    def test_a_group_with_no_statement_has_an_empty_list(self):
        """R5.5, R5.33: a lead agent with a key entry and no statement is not on the board."""
        self.known()
        self.assertEqual(self.board_of("default")["groups"], [{"name": "default", "lead_agents": []}])
        self.assertEqual(self.board_of("staging")["groups"], [{"name": "staging", "lead_agents": []}])

    def test_every_lead_agent_a_statement_is_held_of_is_there_in_order_of_id(self):
        """R5.5. A lead agent with an entry and no statement is not there, and
        a read-only agent is never on a board (R5.33)."""
        for name in ("carol", "alice-web", "djp3", "bob-docs"):
            lead = Lead(self.boss, name)
            self.known(lead)
            self.assertEqual(self.put_statement(self.statement(lead), lead.caller), (204, None))
        self.known(Lead(self.boss, "dave-ops"))
        self.known(Reader(self.boss, "alice-frolic"))
        rows = self.board_of("default")["groups"][0]["lead_agents"]
        self.assertEqual([row["lead_agent"] for row in rows], ["alice-web", "bob-docs", "carol", "djp3"])


# --------------------------------------------------------------------------- PUT /v1/statement

class PutStatementTest(Signed):
    def test_a_statement_is_taken_with_204_and_shows_on_the_board(self):
        """R5.1, R5.3, and the fields of R5.9. The lead agent puts its own,
        in a call signed with the key it signs its statements with (R5.47)."""
        self.known()
        stmt = self.statement(serial=12, agents=[agent("acme-web-pr-98 fix tests", "busy", "alice"),
                                                 agent("acme-web-pr-102 review", "waiting", "alice")])
        before = self.store.picture("default")["cursor"]
        self.assertEqual(self.put_statement(stmt, self.lead.caller), (204, None))
        picture = self.store.picture("default")
        self.assertNotEqual(picture["cursor"], before)
        self.assertEqual(picture["groups"], [{"name": "default", "lead_agents": [{
            "lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": stmt.expires_at,
            "key": self.lead.entry.to_json(),
            "agents": [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
                       {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}]}]}])

    def test_a_body_that_is_not_a_well_formed_statement_is_400(self):
        """R4.16. Over HTTP its code is `malformed` (R5.42)."""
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
        for caller in (superuser(), self.lead.caller):
            for case in cases:
                status, body = self.put_statement(case, caller)
                self.assertEqual(status, 400, repr(case)[:80])
                self.assertTrue(body["error"])
                self.assertLess(len(body["error"]), 200)
        self.assertEqual(self.state(), before)

    def test_a_statement_for_another_group_than_the_calls_is_403(self):
        """R5.1, R5.47, and R5.42: `not_the_signers_group`, with `group`, the
        one the call is signed for. Up to release 1.2.0 a statement for a
        group this grange does not carry was 409 with the names of the groups
        it does. The refusal now names no group but the call's own, and is
        the same whether this grange carries the other group or not, and
        whether the statement would be taken there or not."""
        theirs = Lead(self.second, "alice-web", group="staging")
        self.known()
        self.known(theirs)
        before = self.state()
        good_in_staging = theirs.statement(self.later(), [])
        elsewhere = [self.lead.signer.statement("alice-web", 1, self.later(), [], group=group)
                     for group in ("scratch", "other", "default-2")]
        for caller in (self.lead.caller, superuser()):
            for stmt in [good_in_staging] + elsewhere:
                body = self.assert_refusal(self.put_statement(stmt, caller), "not_the_signers_group",
                                           group="default")
                self.assert_names_no_group_but(body, "default", stmt.group, "staging", "scratch")
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(good_in_staging, theirs.caller), (204, None))     # signed for `staging`

    def test_a_lead_agents_key_puts_its_own_statement_and_no_other(self):
        """R5.1, R5.47, and step 7 of 4.6: `bob-docs` puts a statement for
        `alice-web` that it signed with its own key, in a call signed with
        that key. 403, `not_the_signers_statement` (R5.42). Had the call been
        let through, the statement would have been refused all the same,
        since Alice's key did not sign it. Alice's own statement is no more
        Bob's to put."""
        bob = Lead(self.boss, "bob-docs")
        self.known()
        self.known(bob)
        before = self.state()
        forged = bob.signer.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98")])
        self.assert_refusal(self.put_statement(forged, bob.caller), "not_the_signers_statement")
        self.assert_refusal(self.put_statement(forged, superuser()), "signature_invalid")      # let through
        hers = self.statement(serial=1)
        self.assert_refusal(self.put_statement(hers, bob.caller), "not_the_signers_statement")
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(hers, self.lead.caller), (204, None))
        self.assertEqual(self.put_statement(self.statement(bob), bob.caller), (204, None))
        self.assertEqual(sorted(board(self.store)), ["alice-web", "bob-docs"])

    def test_the_super_users_key_puts_any_statement_of_the_group(self):
        """5.1, R5.47: any lead agent's, when the group's super user calls.
        The statement's own signature is checked as before, and the call's
        does not stand in for it: one the super user's key signed in the lead
        agent's place is 403."""
        bob = Lead(self.boss, "bob-docs")
        self.known()
        self.known(bob)
        self.assertEqual(self.put_statement(self.statement(), superuser()), (204, None))
        self.assertEqual(self.put_statement(self.statement(bob), superuser()), (204, None))
        self.assertEqual(sorted(board(self.store)), ["alice-web", "bob-docs"])
        before = self.state()
        in_his_place = self.boss.statement("bob-docs", 2, self.later(), [])
        self.assert_refusal(self.put_statement(in_his_place, superuser()), "signature_invalid")
        self.assertEqual(self.state(), before)

    def test_a_read_only_agents_key_puts_no_statement(self):
        """R5.1, R5.47, and R5.42: `key_kind_not_allowed`, with `signer_kind`
        and `signer_kinds_allowed`, the kinds that may. Step 4 of the example
        in 5.7: a statement for `alice-frolic`, signed with frolic's key. The
        key is looked at before the statement is, so a body that is no
        statement is answered the same (R5.46)."""
        frolic = Reader(self.boss, "alice-frolic")
        self.known()
        self.known(frolic)
        before = self.state()
        for put in (frolic.statement(self.later(), []), self.statement(), {}, None):
            self.assert_refusal(self.put_statement(put, frolic.caller), "key_kind_not_allowed",
                                signer_kind="read_only_agent", signer_kinds_allowed=["lead_agent", "superuser"])
        self.assertEqual(self.state(), before)

    def test_no_entry_remembered_for_the_lead_agent_is_409_and_says_so(self):
        """R5.1, and R5.42: `no_key_entry`, so that whoever put it knows the
        entry has to be put first. The call is the super user's here. A lead
        agent's own call, signed with a key no entry is remembered for, is
        refused for its signature before the statement is looked at (R5.46)."""
        before = self.state()
        self.assert_refusal(self.put_statement(self.statement()), "no_key_entry")
        self.assertEqual(self.state(), before)

    def test_an_entry_with_another_key_serial_is_409_and_says_which_it_remembers(self):
        """R5.1, and R5.42: `key_serial_mismatch` with `key_serial_remembered`,
        so that the lead agent knows it has to sign with the newer key. The
        serial is the statement's own, whoever signed the call and whatever
        serial the call named."""
        lead = Lead(self.boss, "alice-web", key_serial=41)
        self.known(lead)
        before = self.state()
        for caller in (superuser(), lead.caller):
            for named in (40, 42, 1):
                stmt = lead.signer.statement("alice-web", 1, self.later(), [], key_serial=named)
                self.assert_refusal(self.put_statement(stmt, caller), "key_serial_mismatch",
                                    key_serial_remembered=41)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(lead.statement(self.later(), []), lead.caller), (204, None))

    def test_after_a_new_key_a_statement_the_first_key_signed_is_told_the_serial_remembered(self):
        """Step 8 of 4.6, put to the local API in a call that is let through:
        key serial 2 is remembered, and key serial 1 is named. In a call
        signed with the first key it is the call that is refused, with the
        same code and the same field (R5.46)."""
        first = self.lead.signer
        self.known()
        self.put_statement(self.statement(serial=15), self.lead.caller)
        self.assertEqual(self.put_key(self.lead.new_key()), (204, None))
        old = first.statement("alice-web", 16, self.later(), [], key_serial=1)
        self.assert_refusal(self.put_statement(old), "key_serial_mismatch", key_serial_remembered=2)

    def test_an_entry_in_another_group_is_no_entry_in_this_one(self):
        """R5.1: it remembers, in that group, an entry for the lead agent."""
        in_staging = self.second.entry("alice-web", group="staging", public_key=self.lead.signer.public)
        self.assertEqual(self.put_key(in_staging, superuser("staging")), (204, None))
        self.assert_refusal(self.put_statement(self.statement()), "no_key_entry")     # made for `default`
        made_for_staging = self.lead.signer.statement("alice-web", 1, self.later(), [], group="staging")
        self.assertEqual(self.put_statement(made_for_staging, superuser("staging")), (204, None))
        self.assertEqual((sorted(board(self.store, "staging")), board(self.store, "default")), (["alice-web"], {}))

    def test_a_statement_that_is_not_verified_is_403(self):
        """R5.1, R4.17: signed with a key no super user signed, signed with
        the key of another lead agent, or changed after it was signed. R5.42:
        `signature_invalid`. Each is put in a call the super user signed,
        which is let through and stands in for no signature of a statement
        (R5.47)."""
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
            self.assert_refusal(self.put_statement(forged), "signature_invalid")
        self.assert_refusal(self.put_statement(changed, self.lead.caller), "signature_invalid")   # in her own call too
        self.assertEqual(self.state(), before)

    def test_a_statement_that_has_expired_is_409_and_gives_both_times(self):
        """R5.1, R4.20, and R5.42: `expired`, with `expires_at`, the
        statement's own, and `grange_clock`, this grange's clock when it
        refused, in the same milliseconds."""
        self.known()
        before = self.kept()
        for back in (0, 1, 600_000):
            self.clock.advance(1.5)                             # the clock is read at each refusal
            now = self.store.now_ms()
            self.assert_refusal(self.put_statement(self.lead.statement(now - back, [])), "expired",
                                expires_at=now - back, grange_clock=now)
        self.assert_refusal(self.put_statement(self.lead.statement(1, [])), "expired",
                            expires_at=1, grange_clock=self.store.now_ms())
        self.assertEqual(self.kept(), before)

    def test_a_statement_that_expires_more_than_72_hours_ahead_is_409_and_gives_both_times(self):
        """R5.1, R4.20: 259,200 seconds. R5.42: `expires_too_far_ahead`, with `expires_at` and `grange_clock`."""
        self.known()
        before = self.kept()
        self.assertEqual(HOURS_72_MS, 259_200 * 1000)
        for beyond in (1, 60_000, 362 * 24 * 3600 * 1000):
            self.clock.advance(1.5)
            now = self.store.now_ms()
            expires_at = now + HOURS_72_MS + beyond
            self.assert_refusal(self.put_statement(self.lead.statement(expires_at, [])), "expires_too_far_ahead",
                                expires_at=expires_at, grange_clock=now)
        self.assertEqual(self.kept(), before)

    def test_the_first_and_the_last_moment_a_statement_may_expire_at(self):
        """R4.20: held while the clock reads earlier than `expires_at`, and not more than 72 hours ahead."""
        self.known()
        now = self.store.now_ms()
        self.assertEqual(self.put_statement(self.lead.statement(now + 1, [])), (204, None))
        self.assertEqual(self.put_statement(self.lead.statement(now + HOURS_72_MS, [])), (204, None))

    def test_a_statement_that_is_not_newer_is_409_and_gives_the_serials_of_the_newest_taken(self):
        """R5.1, R4.19, and R5.42: `not_newer`, with `key_serial_taken` and
        `statement_serial_taken`, those of the newest this grange has taken.
        The statement's own serials are the lead agent's to know."""
        self.known()
        self.assertEqual(self.put_statement(self.statement(serial=907), self.lead.caller), (204, None))
        before = self.state()
        for serial in (907, 903, 1):
            stmt = self.statement(serial=serial, agents=[agent("acme-web-pr-102 review")])
            self.assert_refusal(self.put_statement(stmt, self.lead.caller), "not_newer",
                                key_serial_taken=1, statement_serial_taken=907)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_statement(self.statement(serial=908), self.lead.caller), (204, None))
        self.assert_refusal(self.put_statement(self.statement(serial=907), self.lead.caller), "not_newer",
                            key_serial_taken=1, statement_serial_taken=908)

    def test_the_serials_are_still_remembered_after_the_statement_has_expired(self):
        """R4.19: a grange keeps the two serials of the newest it has taken."""
        self.known()
        self.put_statement(self.statement(serial=15, seconds=5))
        self.clock.advance(6)
        self.store.expire()                                     # the ticker's run
        self.assertEqual(board(self.store), {})
        for serial in (14, 15):
            self.assert_refusal(self.put_statement(self.statement(serial=serial)), "not_newer",
                                key_serial_taken=1, statement_serial_taken=15)
        self.assertEqual(self.put_statement(self.statement(serial=16)), (204, None))

    def test_the_checks_come_in_their_order(self):
        """R5.1, R5.42, R5.46: what the signer's key may do, well formed, the
        call's group, the signer's own statement, the entry, the signature,
        the time, newer. A statement that fails several is answered with the
        code of the first."""
        lead, frolic = Lead(self.boss, "alice-web", key_serial=41), Reader(self.boss, "alice-frolic")
        self.known(lead)
        self.known(frolic)
        self.assertEqual(self.remove_key(self.boss.removal("dave-ops", key_serial=3)), (204, None))
        self.assertEqual(self.put_statement(lead.statement(self.later(), [], serial=907), lead.caller), (204, None))
        before = self.state()
        now = self.store.now_ms()
        forged, expired, far = self.outsider, now - 1, now + HOURS_72_MS + 1
        hers, any_of_the_group = lead.caller, superuser()

        malformed = forged.statement("carol", 1, expired, [], group="other").to_json()
        malformed["signed"]["statement_serial"] = 0
        # what the key may do, before the statement is looked at
        self.assert_refusal(self.put_statement(malformed, frolic.caller), "key_kind_not_allowed",
                            signer_kind="read_only_agent", signer_kinds_allowed=["lead_agent", "superuser"])
        # not well formed, before the group and the lead agent it names
        self.assertEqual(self.put_statement(malformed, hers)[0], 400)
        self.assertEqual(self.put_statement(malformed, any_of_the_group)[0], 400)
        fails_several = (
            # the call's group, before the signer's own statement, the entry, the signature, and the time
            (forged.statement("carol", 1, expired, [], group="other"), hers, "not_the_signers_group"),
            (forged.statement("carol", 1, expired, [], group="scratch"), hers, "not_the_signers_group"),
            (forged.statement("carol", 1, far, [], group="staging"), any_of_the_group, "not_the_signers_group"),
            # the signer's own statement, before the entry, the signature, and the time
            (forged.statement("carol", 1, expired, []), hers, "not_the_signers_statement"),
            (forged.statement("dave-ops", 1, far, []), hers, "not_the_signers_statement"),
            # the entry, before the signature, the time, and newer
            (forged.statement("carol", 1, expired, []), any_of_the_group, "no_key_entry"),
            (forged.statement("dave-ops", 1, expired, [], key_serial=2), any_of_the_group, "key_removed"),
            (forged.statement("alice-web", 1, expired, [], key_serial=40), hers, "key_serial_mismatch"),
            (forged.statement("alice-web", 1, far, [], key_serial=42), any_of_the_group, "key_serial_mismatch"),
            # the signature, before the time and newer
            (forged.statement("alice-web", 1, expired, [], key_serial=41), hers, "signature_invalid"),
            (forged.statement("alice-web", 1, far, [], key_serial=41), any_of_the_group, "signature_invalid"),
            # the time, before newer
            (lead.statement(expired, [], serial=1), hers, "expired"),
            (lead.statement(far, [], serial=1), hers, "expires_too_far_ahead"),
            # and newer alone
            (lead.statement(self.later(), [], serial=1), hers, "not_newer"),
        )
        for stmt, caller, code in fails_several:
            with self.subTest(code=code, signed_by=caller.kind):
                status, body = self.put_statement(stmt, caller)
                self.assertEqual((status, body["refusal_reason"]), (REFUSALS[code][0], code))
        self.assertEqual(self.state(), before)

    def test_a_statement_of_any_lead_agent_is_taken(self):
        """5.1, R3.12: a lead agent has no grange of its own, and which grange
        it puts to does not matter. Each puts its own, in a call it signs."""
        for name in ("alice-web", "bob-docs", "djp3", "carol"):
            lead = Lead(self.boss, name)
            self.known(lead)
            self.assertEqual(self.put_statement(self.statement(lead), lead.caller), (204, None), name)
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
        for any group, and the time since the last of them. One that is
        refused is not counted, whichever table its refusal is of."""
        local = self.app.mesh("default")["local_api"]
        self.assertEqual((local["statements_put"], local["last_put_age_s"]), (0, None))
        self.known()
        in_staging = self.second.entry("alice-web", group="staging", public_key=self.lead.signer.public)
        self.put_key(in_staging, superuser("staging"))
        self.put_statement(self.statement(serial=1), self.lead.caller)
        self.put_statement(self.statement(serial=1), self.lead.caller)                 # refused: not counted
        self.clock.advance(4)
        for_staging = self.lead.signer.statement("alice-web", 1, self.later(), [], group="staging")
        self.assertEqual(self.put_statement(for_staging, self.lead.caller)[0], 403)     # in a call for `default`
        self.assertEqual(self.put_statement(for_staging, superuser("staging")), (204, None))
        self.clock.advance(7.2)
        for group in ("default", "staging"):
            local = self.app.mesh(group)["local_api"]
            self.assertEqual((local["statements_put"], local["last_put_age_s"]), (2, 7.2))


# --------------------------------------------------------------------------- PUT /v1/key

class PutKeyTest(Signed):
    def test_a_signed_entry_is_204_and_remembered_and_no_board_changes(self):
        """R5.29, R5.30, R5.33, and step 1 of the example in 5.6: put in a
        call the group's super user signs."""
        before = self.store.picture()
        self.assertEqual(self.put_key(self.lead.entry, superuser()), (204, None))
        self.assertEqual(self.store.picture(), before)          # a key and no statement: on no board
        self.assertEqual(self.lead_agents(), [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0,
                                               "expires_at": None, "agents": None}])
        self.assertEqual(self.kinds(), ["key"])                 # pushed at once (R6.23)
        self.assertEqual(self.store.events[0].key_entry, self.lead.entry)

    def test_a_body_that_is_not_a_well_formed_entry_is_400(self):
        """R4.11, R4.24. Over HTTP its code is `malformed` (R5.42)."""
        good = self.lead.entry.to_json()
        before = self.state()
        cases = [{}, [], None, "x", {"sig": good["sig"]}, {"signed": good["signed"]},
                 {**good, "sig": good["sig"][:-4]}, {**good, "sig": ""}]
        for name, value in (("format_version", 2), ("group", "Default"), ("lead_agent", "alice web"),
                            ("lead_agent", ""), ("key_serial", 0), ("key_serial", "1"),
                            ("key_serial", 9007199254740992), ("public_key", "ml-dsa-44:AAAA"),
                            ("public_key", good["signed"]["public_key"][:-1]),
                            ("read_only_agent", "alice-web")):             # both names: neither kind of entry
            cases.append({**good, "signed": {**good["signed"], name: value}})
        for name in good["signed"]:
            cases.append({**good, "signed": {k: v for k, v in good["signed"].items() if k != name}})
        cases.append({**good, "signed": {**{k: v for k, v in good["signed"].items() if k != "lead_agent"},
                                         "grange": "alice-web"}})          # the name of release 1.1.0
        for case in cases:
            status, body = self.put_key(case)
            self.assertEqual(status, 400, repr(case)[:80])
            self.assertTrue(body["error"])
            self.assertLess(len(body["error"]), 200)
        self.assertEqual(self.state(), before)

    def test_an_entry_for_another_group_than_the_calls_is_403(self):
        """R5.29, R5.47, and R5.42: `not_the_signers_group`, with `group`, the
        one the call is signed for. Up to release 1.2.0 an entry for a group
        this grange does not carry was 409 with the names of the groups it
        does. The refusal now names no group but the call's own, and is the
        same whether this grange carries the other group or not, and whether
        that group's super user signed the entry or not."""
        before = self.state()
        good_in_staging = self.second.entry("alice-web", group="staging")
        for entry in (good_in_staging, self.boss.entry("alice-web", group="staging"),
                      self.boss.entry("alice-web", group="scratch"), self.boss.entry("alice-web", group="other"),
                      self.boss.entry("alice-web", group="default-2")):
            body = self.assert_refusal(self.put_key(entry, superuser()), "not_the_signers_group", group="default")
            self.assert_names_no_group_but(body, "default", entry.group, "staging", "scratch")
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_key(good_in_staging, superuser("staging")), (204, None))    # signed for `staging`

    def test_no_key_but_the_super_users_puts_an_entry(self):
        """5.6, R5.29, R5.47, and step 3 of the example in 5.6: Bob puts an
        entry for `bob-docs` that he signed with a key of his own, in a call
        signed with his lead agent's key. 403, `key_kind_not_allowed`, with
        `signer_kind` and `signer_kinds_allowed` (R5.42). Had the call been
        let through, the entry would have been refused with 403 all the same,
        since the super user's key did not sign it. Nothing is remembered. A
        read-only agent's key puts no entry either, and neither kind of key
        puts one the super user did sign."""
        bob, frolic = Lead(self.boss, "bob-docs"), Reader(self.boss, "alice-frolic")
        self.known(bob)
        self.known(frolic)
        before = self.state()
        his_own = bob.signer.entry("bob-docs", key_serial=2)
        self.assert_refusal(self.put_key(his_own, bob.caller), "key_kind_not_allowed",
                            signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        self.assert_refusal(self.put_key(his_own, superuser()), "signature_invalid")           # let through
        for put in (self.boss.entry("carol"), self.boss.read_only_entry("carol-grange-viz"), {}):
            self.assert_refusal(self.put_key(put, bob.caller), "key_kind_not_allowed",
                                signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
            self.assert_refusal(self.put_key(put, frolic.caller), "key_kind_not_allowed",
                                signer_kind="read_only_agent", signer_kinds_allowed=["superuser"])
        self.assertEqual(self.state(), before)

    def test_an_entry_the_groups_super_user_did_not_sign_is_403(self):
        """R5.29, R4.12: nothing is remembered. R5.42: `signature_invalid`.
        The call is signed by the super user of the group the entry names,
        and the entry's own signature is checked all the same (R5.47)."""
        before = self.state()
        raised = self.lead.entry.to_json()
        raised["signed"]["key_serial"] = 2
        renamed = self.lead.entry.to_json()
        renamed["signed"]["lead_agent"] = "bob-docs"
        rekeyed = self.lead.entry.to_json()
        rekeyed["signed"]["public_key"] = self.outsider.public
        for entry in (self.outsider.entry("bob-docs"), self.outsider.entry("alice-web"),
                      self.second.entry("alice-web", group="default"),     # another group's super user
                      raised, renamed, rekeyed):
            self.assert_refusal(self.put_key(entry, superuser()), "signature_invalid")
        in_staging = self.boss.entry("alice-web", group="staging")          # this group's, for the other
        self.assert_refusal(self.put_key(in_staging, superuser("staging")), "signature_invalid")
        self.assertEqual(self.state(), before)

    def test_a_serial_lower_than_the_one_remembered_is_409(self):
        """R5.29, R4.14, and step 6 of the example in 5.6: the first entry put
        again. R5.42: `key_serial_lower`, with `key_serial_remembered`."""
        first = self.lead.entry
        self.put_key(first)
        second = self.lead.new_key()
        self.assertEqual(self.put_key(second), (204, None))
        before = self.state()
        self.assert_refusal(self.put_key(first), "key_serial_lower", key_serial_remembered=2)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.store.key_entry("default", "alice-web"), second)
        seventh = self.boss.entry("alice-web", key_serial=7)
        self.assertEqual(self.put_key(seventh), (204, None))
        for older in (first, second, self.boss.entry("alice-web", key_serial=6)):
            self.assert_refusal(self.put_key(older), "key_serial_lower", key_serial_remembered=7)
        self.assertEqual(self.lead_agents()[0]["key_serial"], 7)

    def test_the_same_entry_put_again_changes_nothing_and_is_pushed_again(self):
        """R5.30: which is how the super user tries once more when a push may have been lost."""
        self.put_key(self.lead.entry)
        self.put_statement(self.statement(), self.lead.caller)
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
        self.put_statement(self.statement(), self.lead.caller)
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
        self.put_statement(self.statement(serial=15), self.lead.caller)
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
        self.assertEqual(self.put_statement(self.statement(serial=1), self.lead.caller), (204, None))
        self.assertEqual(board(self.store)["alice-web"]["key_serial"], 2)
        self.assertEqual(board(self.store)["alice-web"]["key"], newer.to_json())

    def test_the_checks_come_in_their_order(self):
        """R5.29, R5.42, R5.46: what the signer's key may do, well formed and
        no removal, the call's group, the signature, the serial. An entry
        that fails several is answered with the code of the first."""
        lead = Lead(self.boss, "alice-web", key_serial=5)
        self.known(lead)
        self.assertEqual(self.remove_key(self.boss.removal("dave-ops", key_serial=3)), (204, None))
        before = self.state()
        malformed = self.outsider.entry("alice-web", group="other").to_json()
        malformed["signed"]["key_serial"] = 0
        # what the key may do, before the entry is looked at
        self.assert_refusal(self.put_key(malformed, lead.caller), "key_kind_not_allowed",
                            signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        # not well formed, before the group; and so is a removal, which has a route of its own (R5.43)
        self.assertEqual(self.put_key(malformed)[0], 400)
        status, body = self.put_key(self.outsider.removal("alice-web", group="other", key_serial=1))
        self.assertEqual(status, 400)
        self.assertIn("DELETE /v1/key", body["error"])
        fails_several = (
            # the call's group, before the signature and the serial
            (self.outsider.entry("alice-web", group="other", key_serial=1), "not_the_signers_group"),
            (self.outsider.entry("alice-web", group="scratch", key_serial=1), "not_the_signers_group"),
            (self.outsider.entry("alice-web", group="staging", key_serial=1), "not_the_signers_group"),
            # the signature, before the serial
            (self.outsider.entry("alice-web", key_serial=1), "signature_invalid"),
            (self.outsider.entry("alice-web", key_serial=9), "signature_invalid"),
            (self.outsider.entry("dave-ops", key_serial=3), "signature_invalid"),
            # the serial: lower than the one remembered, and that of the removal remembered (R4.23)
            (self.boss.entry("alice-web", key_serial=4), "key_serial_lower"),
            (self.boss.entry("dave-ops", key_serial=2), "key_serial_lower"),
            (self.boss.entry("dave-ops", key_serial=3), "key_serial_not_higher"),
        )
        for entry, code in fails_several:
            with self.subTest(code):
                status, body = self.put_key(entry)
                self.assertEqual((status, body["refusal_reason"]), (REFUSALS[code][0], code))
        self.assertEqual(self.state(), before)
        self.assertEqual(self.put_key(self.boss.entry("alice-web", key_serial=6)), (204, None))   # 9 raised nothing

    def test_one_lead_agent_more_than_the_cap_is_409(self):
        """R5.29, R5.17: a grange remembers key entries for at most 1000 lead
        agents of a group. R5.42: `too_many_lead_agents`, with
        `lead_agents_remembered`. It is the last check, after the group and
        the signature, and it is counted as R5.17 says; an entry for a lead
        agent already remembered is still taken, and so is a read-only
        agent's, which has a cap of its own (R4.24)."""
        key = self.lead.signer.public
        for i in range(1000):
            self.assertEqual(self.app.put_key(self.boss.entry(f"lead-{i:04d}", public_key=key).to_json(),
                                              superuser()), (204, None))
        self.assertEqual(len(self.lead_agents()), 1000)
        before = self.kept()
        self.assertEqual(self.app.health()["rejected"]["overflow"], 0)
        self.assert_refusal(self.put_key(self.boss.entry("alice-web", public_key=key)), "too_many_lead_agents",
                            lead_agents_remembered=1000)
        self.assertEqual(self.app.health()["rejected"]["overflow"], 1)
        self.assert_refusal(self.put_key(self.outsider.entry("alice-web", public_key=key)), "signature_invalid")
        self.assert_refusal(self.put_key(self.boss.entry("alice-web", group="other")), "not_the_signers_group",
                            group="default")
        self.assertEqual(self.app.health()["rejected"]["overflow"], 1)
        self.assertEqual(self.kept(), before)
        self.assertEqual(self.put_key(self.boss.entry("lead-0007", public_key=key, key_serial=2)), (204, None))
        self.assert_refusal(self.put_key(self.boss.entry("lead-0007", public_key=key, key_serial=1)),
                            "key_serial_lower", key_serial_remembered=2)
        in_staging = self.second.entry("alice-web", group="staging", public_key=key)
        self.assertEqual(self.put_key(in_staging, superuser("staging")), (204, None))     # the cap is each group's own
        self.assertEqual(self.put_key(self.boss.read_only_entry("alice-web", public_key=key)), (204, None))
        self.assertEqual(len(self.lead_agents()), 1000)

    def test_a_read_only_agents_entry_is_taken_by_the_same_checks(self):
        """R5.29, R4.24, R5.33: 204, remembered among the read-only agents and
        shown in `/v1/mesh` under `read_only_agents`, on no board, and pushed
        at once (R6.23). It is held against what is remembered for that
        read-only agent: a lower serial is 409, one the super user did not
        sign is 403, and so is the same entry under a lead agent's name,
        whose signed text has another first line. A lead agent's entry for
        the same id is another thing, with its own serials."""
        frolic = Reader(self.boss, "alice-frolic", key_serial=2)
        before = self.store.picture()
        self.assertEqual(self.put_key(frolic.entry), (204, None))
        self.assertEqual(self.store.picture(), before)
        mesh = self.app.mesh("default")
        self.assertEqual(mesh["read_only_agents"], [{"read_only_agent": "alice-frolic", "key_serial": 2,
                                                     "public_key_hash": keys.key_hash(frolic.signer.public)}])
        self.assertEqual(mesh["lead_agents"], [])
        self.assertEqual(self.kinds(), ["key"])
        self.assertEqual(self.store.events[0].key_entry, frolic.entry)

        kept = self.state()
        self.assert_refusal(self.put_key(self.boss.read_only_entry("alice-frolic", key_serial=1)),
                            "key_serial_lower", key_serial_remembered=2)
        self.assert_refusal(self.put_key(self.outsider.read_only_entry("alice-frolic", key_serial=3)),
                            "signature_invalid")
        renamed = frolic.entry.to_json()
        renamed["signed"]["lead_agent"] = renamed["signed"].pop("read_only_agent")
        self.assert_refusal(self.put_key(renamed), "signature_invalid")
        self.assert_refusal(self.put_key(self.second.read_only_entry("alice-frolic", group="staging")),
                            "not_the_signers_group", group="default")
        self.assertEqual(self.state(), kept)

        self.assertEqual(self.put_key(self.boss.entry("alice-frolic", key_serial=1)), (204, None))
        self.assertEqual(self.lead_agents()[0]["key_serial"], 1)
        self.assertEqual(self.app.mesh("default")["read_only_agents"][0]["key_serial"], 2)

    def test_one_read_only_agent_more_than_the_cap_is_409(self):
        """R5.29, R5.17, R4.24: read-only agents have a cap of their own, and
        a lead agent does not count toward it. R5.42:
        `too_many_read_only_agents`, with `read_only_agents_remembered`. The
        cap is lowered to 2 for this test; the thousand of R5.17 are put for
        lead agents, above."""
        self.known()
        with mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 2):
            for name in ("alice-frolic", "alice-grange-viz"):
                self.assertEqual(self.put_key(self.boss.read_only_entry(name)), (204, None))
            before = self.kept()
            self.assert_refusal(self.put_key(self.boss.read_only_entry("bob-frolic")), "too_many_read_only_agents",
                                read_only_agents_remembered=2)
            self.assertEqual(self.app.health()["rejected"]["overflow"], 1)                     # counted (R5.17)
            self.assertEqual(self.kept(), before)
            self.assertEqual(self.put_key(self.boss.read_only_entry("alice-frolic", key_serial=2)), (204, None))
            self.assertEqual(self.put_key(self.boss.entry("bob-docs")), (204, None))            # a lead agent has room
        self.assertEqual([row["read_only_agent"] for row in self.app.mesh("default")["read_only_agents"]],
                         ["alice-frolic", "alice-grange-viz"])

    def test_which_lead_agent_the_entry_is_for_does_not_matter(self):
        """R5.29: a super user puts every entry to one grange."""
        for name in ("carol", "alice-web", "djp3", "bob-docs"):
            self.assertEqual(self.put_key(self.boss.entry(name, key_serial=3)), (204, None))
        self.assertEqual([(row["lead_agent"], row["key_serial"]) for row in self.lead_agents()],
                         [("alice-web", 3), ("bob-docs", 3), ("carol", 3), ("djp3", 3)])

    def test_an_entry_is_remembered_in_the_group_it_names(self):
        """R5.39: each group has its own super user and its own key entries.
        Each entry is put in a call signed for its group (R5.47)."""
        theirs = self.second.entry("alice-web", group="staging", key_serial=4)
        self.assertEqual(self.put_key(self.lead.entry, superuser("default")), (204, None))
        self.assertEqual(self.put_key(theirs, superuser("staging")), (204, None))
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
        again_app = LocalApp(again, Stats(self.clock), BUILD, tls_public_key_hash=TLS_HASH)
        self.assertEqual(again_app.put_key(first.to_json(), superuser()),
                         (204, None))

    def test_an_entry_as_large_as_one_is_fits_the_8_kib_of_the_route(self):
        """R5.29: about 5 KB as compact JSON, and still under 8 KiB written
        with spaces, a read-only agent's as well (R4.24)."""
        for entry in (self.lead.entry, self.boss.read_only_entry("alice-grange-viz")):
            self.assertLess(len(encode_json(entry.to_json())), 8192)
            self.assertLess(len(json.dumps(entry.to_json(), indent=8)), 8192)


class WhatARefusalSaysTest(Signed):
    """R5.42: the words, the code, and the numbers as fields, with its two examples."""

    def test_the_example_exactly_as_written(self):
        """Alice's lead agent, started again, signs statement 14 when her
        grange has taken 15, and is answered 409 with the object R5.42 prints.
        So it signs 16 without asking anything."""
        self.known()
        self.assertEqual(self.put_statement(self.statement(serial=15), self.lead.caller), (204, None))
        answer = self.put_statement(self.statement(serial=14), self.lead.caller)
        self.assertEqual(answer, (409, EXAMPLE_REFUSAL))
        self.assert_refusal(answer, "not_newer", key_serial_taken=1, statement_serial_taken=15)
        sixteen = answer[1]["statement_serial_taken"] + 1
        self.assertEqual(self.put_statement(self.statement(serial=sixteen), self.lead.caller), (204, None))
        self.assertEqual(board(self.store)["alice-web"]["statement_serial"], 16)

    def test_a_statement_signed_by_a_clock_ten_minutes_slow_is_answered_with_both_times(self):
        """The second example: a statement signed on a machine whose clock is
        ten minutes slow is answered `expired` with both times, which say by
        how much the two clocks differ. This is the statement's own check
        (R5.1), as LocalApp makes it once a call has been let through. A lead
        agent that signs its call by the same slow clock is refused for the
        call's time before that (R5.46), which the tests over HTTP show."""
        self.known()
        lead_clock = self.store.now_ms() - 600_000              # the lead agent's clock, read as it signs
        stmt = self.lead.statement(lead_clock + 300_000, [])    # to expire five minutes on by that clock
        body = self.assert_refusal(self.put_statement(stmt), "expired",
                                   expires_at=lead_clock + 300_000, grange_clock=self.store.now_ms())
        self.assertEqual(body["grange_clock"] - lead_clock, 600_000)
        self.assertEqual(body["expires_at"], stmt.expires_at)

    def test_the_fields_are_numbers_whatever_their_size(self):
        """Each number the refusal speaks of is a field of its own, so no
        program has to read one out of the words: up to the largest serial of R4.11."""
        top = 9007199254740991
        lead = Lead(self.boss, "alice-web", key_serial=top - 1)
        self.known(lead)
        self.assertEqual(self.put_statement(lead.statement(self.later(), [], serial=top), lead.caller), (204, None))
        self.assert_refusal(self.put_statement(lead.statement(self.later(), [], serial=top - 1), lead.caller),
                            "not_newer", key_serial_taken=top - 1, statement_serial_taken=top)
        named = lead.signer.statement("alice-web", 1, self.later(), [], key_serial=top)
        self.assert_refusal(self.put_statement(named), "key_serial_mismatch", key_serial_remembered=top - 1)
        self.assert_refusal(self.put_key(self.boss.entry("alice-web", key_serial=top - 2)), "key_serial_lower",
                            key_serial_remembered=top - 1)

    def test_a_field_that_is_no_number_is_a_name_or_a_list_of_names(self):
        """R5.42, the table of what the signer's key may do: `group` is the
        name of the group the call is signed for, `signer_kind` one of the
        three words of R5.44, and `signer_kinds_allowed` a list of them."""
        self.known()
        other = self.lead.signer.statement("alice-web", 1, self.later(), [], group="staging")
        body = self.assert_refusal(self.put_statement(other, self.lead.caller), "not_the_signers_group",
                                   group="default")
        self.assertIs(type(body["group"]), str)
        body = self.assert_refusal(self.put_key(self.boss.entry("carol"), self.lead.caller), "key_kind_not_allowed",
                                   signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        self.assertIs(type(body["signer_kind"]), str)
        self.assertEqual(body["signer_kinds_allowed"], ["superuser"])
        self.assertLessEqual({body["signer_kind"], *body["signer_kinds_allowed"]},
                             {"lead_agent", "read_only_agent", "superuser"})

    def test_every_refusal_through_local_app_has_a_code_of_the_tables_and_no_other(self):
        """Each row of the second and the third table that LocalApp answers,
        once for each put it is for. The two rows before those,
        `body_too_large` and `malformed`, are the route's own and are looked
        at over HTTP, and so is the first table: a call's signature is
        checked before LocalApp is asked (R5.46)."""
        now = self.store.now_ms()
        bob, frolic = Lead(self.boss, "bob-docs", key_serial=3), Reader(self.boss, "alice-frolic")
        for known in (self.lead, bob, frolic):
            self.known(known)
        self.put_statement(self.statement(serial=5))
        self.assertEqual(self.remove_key(self.boss.removal("dave-ops", key_serial=1)), (204, None))
        statements = ((frolic.statement(self.later(), []), frolic.caller),              # a key that puts nothing
                      (self.lead.signer.statement("alice-web", 6, self.later(), [], group="staging"), None),
                      (self.statement(serial=6), bob.caller),                           # another lead agent's
                      (Lead(self.boss, "carol").statement(self.later(), []), None),
                      (Lead(self.boss, "dave-ops").statement(self.later(), []), None),  # its key was removed (R4.23)
                      (self.lead.signer.statement("alice-web", 6, self.later(), [], key_serial=2), None),
                      (self.outsider.statement("alice-web", 6, self.later(), []), None),
                      (self.lead.statement(now, [], serial=6), None),
                      (self.lead.statement(now + HOURS_72_MS + 1, [], serial=6), None),
                      (self.lead.statement(self.later(), [], serial=5), None))
        seen = {self.assert_in_the_table(self.put_statement(stmt, caller)) for stmt, caller in statements}
        self.assertEqual(seen, (STATEMENT_CODES - BEFORE_ANY_CHECK) | STATEMENT_KEY_CODES)
        entries = ((self.boss.entry("carol"), bob.caller),                              # a key that puts no entry
                   (self.second.entry("alice-web", group="staging"), None),
                   (self.outsider.entry("alice-web"), None), (self.boss.entry("bob-docs", key_serial=2), None),
                   (self.boss.entry("dave-ops", key_serial=1), None))                   # the serial of its removal
        seen = {self.assert_in_the_table(self.put_key(entry, caller)) for entry, caller in entries}
        with mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 1):                        # `alice-frolic` is the one
            seen.add(self.assert_in_the_table(self.put_key(self.boss.read_only_entry("alice-grange-viz"))))
        self.assertEqual(seen, ((ENTRY_CODES - BEFORE_ANY_CHECK) | ENTRY_KEY_CODES)
                         - {"too_many_lead_agents"})                                    # that one has its own test

    def test_the_tables_have_a_row_for_each_route(self):
        """R5.42: nine rows of the call's signature, all 401; three of what
        the signer's key may do, all 403; and thirteen of what was put, of
        which six are a statement's alone, one an entry's alone, none a
        removal's alone, three an entry's or a removal's, and three are for
        all three."""
        self.assertEqual([len(table) for _, table in TABLES], [9, 3, 13])
        self.assertEqual({status for status, _ in OF_THE_SIGNATURE.values()}, {401})
        self.assertEqual({status for status, _ in OF_THE_KEY.values()}, {403})
        self.assertEqual({status for status, _ in OF_WHAT_WAS_PUT.values()}, {400, 403, 409, 413})
        self.assertEqual((len(STATEMENT_ONLY), len(ENTRY_ONLY), len(REMOVAL_ONLY), len(ENTRY_OR_REMOVAL)),
                         (6, 1, 0, 3))
        self.assertEqual((len(STATEMENT_CODES), len(ENTRY_CODES), len(REMOVAL_CODES),
                          len(STATEMENT_CODES & ENTRY_CODES & REMOVAL_CODES)), (9, 7, 6, 3))

    def test_a_code_that_stands_in_two_tables_has_a_status_in_each(self):
        """R5.42: the same failure of two things, and the status says of
        which: 401 is of the call's signature, and 403 or 409 of what the
        call carried, with the same fields beside it. The table of what the
        signer's key may do shares no code with the others, so once a call's
        signature has checked a code names one row."""
        self.assertEqual(set(OF_THE_SIGNATURE) & set(OF_WHAT_WAS_PUT), IN_TWO_TABLES)
        self.assertEqual(set(OF_THE_KEY) & (set(OF_THE_SIGNATURE) | set(OF_WHAT_WAS_PUT)), set())
        self.assertEqual(len(REFUSALS), len(OF_THE_KEY) + len(OF_WHAT_WAS_PUT))
        for code in IN_TWO_TABLES:
            self.assertEqual(OF_THE_SIGNATURE[code][0], 401, code)
            self.assertIn(OF_WHAT_WAS_PUT[code][0], (403, 409), code)
            self.assertEqual(OF_THE_SIGNATURE[code][1], OF_WHAT_WAS_PUT[code][1], code)


class TheRequirementsTest(unittest.TestCase):
    """The tables and the example these tests hold the code to are the ones R5.42 prints."""

    @unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
    def setUp(self):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        start = text.index("- **R5.42**")
        self.section = text[start:text.index("- **R5.2**", start)]
        self.words = " ".join(self.section.split())             # the same, with each run of white space one space

    def printed(self) -> list:
        """The tables of R5.42 in the order they are printed, each as (the
        line that heads it, its rows in order, the rows marked for one kind
        of put). A row is (code, status, the fields beside it), and a mark is
        the words its third cell begins with: `statement`, `entry`,
        `removal`, or `entry or removal`."""
        tables = []
        for line in self.section.splitlines():
            line = line.strip()
            if line.startswith("Of ") and line.endswith(":"):
                tables.append((line, [], {}))
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) == 4 and cells[0].isdigit():
                self.assertTrue(tables, "a row before any table is headed")
                code = cells[1].strip("`")
                tables[-1][1].append((code, int(cells[0]), tuple(re.findall(r"`([a-z_]+)`", cells[3]))))
                mark = re.match(r"(statement|entry or removal|entry|removal)( of a [a-z-]+ agent)?:", cells[2])
                if mark:
                    tables[-1][2].setdefault(mark.group(1), set()).add(code)
        return tables

    def test_the_three_tables(self):
        """Each under the line that heads it, with its rows in the order
        printed: the code, the status it comes under, and the fields beside it."""
        printed = self.printed()
        self.assertEqual([heading for heading, _, _ in printed], [heading for heading, _ in TABLES])
        for (heading, rows, _), (_, table) in zip(printed, TABLES):
            self.assertEqual(rows, [(code, status, names) for code, (status, names) in table.items()], heading)

    def test_the_rows_of_the_third_table_that_are_for_one_kind_of_put(self):
        """A statement's alone, an entry's alone, a removal's alone, and an
        entry's or a removal's. No row of the other two tables is marked."""
        of_the_signature, of_the_key, of_what_was_put = (marked for _, _, marked in self.printed())
        self.assertEqual((of_the_signature, of_the_key), ({}, {}))
        marks = {"statement": STATEMENT_ONLY, "entry": ENTRY_ONLY, "removal": REMOVAL_ONLY,
                 "entry or removal": ENTRY_OR_REMOVAL}
        self.assertLessEqual(set(of_what_was_put), set(marks))
        self.assertEqual({mark: of_what_was_put.get(mark, set()) for mark in marks}, marks)

    def test_a_code_that_stands_in_two_tables(self):
        """The codes printed in more than one table, and what the text says the status then tells."""
        codes = [{code for code, _, _ in rows} for _, rows, _ in self.printed()]
        self.assertEqual(codes[0] & codes[2], IN_TWO_TABLES)
        self.assertEqual(codes[1] & (codes[0] | codes[2]), set())
        self.assertIn("A code that stands in two tables is the same failure of two things, and the status says of "
                      "which: 401 is of the call's signature, and 403 or 409 of what the call carried.", self.words)

    def test_the_example(self):
        """The object R5.42 prints for statement 14 put when the grange has taken 15."""
        printed = re.search(r"```json\n(.*?)```", self.section, re.S).group(1)
        self.assertEqual(json.loads(printed), EXAMPLE_REFUSAL)

    def test_the_refusals_of_the_views(self):
        """The two views that take `group=` refuse with two rows of the
        tables, and the codes they had up to release 1.2.0 are no row's."""
        said = re.search(r"refuse in the same form: `(\w+)`, (\d+), for a group other than the call's, and "
                         r"`(\w+)`, (\d+), for a name or an id that breaks the rule\.", self.words)
        self.assertIsNotNone(said, "what R5.42 says of the two views")
        self.assertEqual(((said.group(1), int(said.group(2))), (said.group(3), int(said.group(4)))), VIEW_REFUSALS)
        for code, status in VIEW_REFUSALS:
            self.assertEqual(REFUSALS[code][0], status, code)
        self.assertIn("Up to release 1.2.0 they had `group_required` and a `group_not_carried` of their own",
                      self.words)
        self.assertNotIn("group_required", {code for _, table in TABLES for code in table})
        self.assertNotIn("group_not_carried", REFUSALS)         # a row of the call's signature now, and of no put


@needs_openssl
class TheExampleTest(Refusals, unittest.TestCase):
    """The key entry of 4.4 and the statement of 4.5, put to a grange at
    14:00:00 UTC on 2026-12-23, when the statement has five minutes left
    (step 2 of 4.6): the entry by the super user of `default`, and the
    statement by `alice-web`, in a call signed with the key of that entry."""
    lead = Caller("default", keys.LEAD_AGENT, "alice-web", 1)

    def setUp(self):
        self.clock = FakeClock(wall=1798034700.0 - 300)
        self.store = make_store("djp3", self.clock, groups=(("default", KEY),))
        self.app = LocalApp(self.store, Stats(self.clock), BUILD, tls_public_key_hash=TLS_HASH)

    def test_both_are_taken_and_the_board_shows_them_as_5_2_writes_it(self):
        """R5.1, R5.29, and the board of 5.2 (R5.5, R5.9)."""
        self.assertEqual(self.app.put_key(ENTRY, superuser()), (204, None))
        self.assertEqual(self.app.put_statement(STATEMENT, self.lead), (204, None))
        picture = self.store.picture("default")
        self.assertEqual(sorted(picture), ["cursor", "grange", "groups", "incarnation"])
        self.assertEqual((picture["grange"], picture["incarnation"]), ("djp3", self.store.incarnation))
        self.assertEqual(picture["groups"], [{"name": "default", "lead_agents": [{
            "lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": 1798034700000,
            "key": ENTRY, "agents": STATEMENT["signed"]["agents"]}]}])

    def test_the_statement_is_refused_before_its_entry_is_put_and_after_its_time(self):
        """R5.1, R5.42: `no_key_entry`, in a call the super user signs, and
        then `expired` with both times."""
        self.assert_refusal(self.app.put_statement(STATEMENT, superuser()), "no_key_entry")
        self.app.put_key(ENTRY, superuser())
        self.clock.advance(300)                                 # 14:05:00, the time signed into it
        self.assert_refusal(self.app.put_statement(STATEMENT, self.lead), "expired",
                            expires_at=1798034700000, grange_clock=1798034700000)
        self.clock.advance(600)
        self.assert_refusal(self.app.put_statement(STATEMENT, self.lead), "expired",
                            expires_at=1798034700000, grange_clock=1798035300000)

    def test_the_example_statements_with_ten_agents_and_with_none(self):
        """4.5: the two other statements of the example file."""
        self.app.put_key(ENTRY, superuser())
        self.assertEqual(self.app.put_statement(EXAMPLE["statement_with_ten_agents"], self.lead), (204, None))
        self.assertEqual(len(board(self.store)["alice-web"]["agents"]), 10)
        self.assertEqual(self.app.put_statement(EXAMPLE["statement_with_no_agents"], self.lead), (204, None))
        self.assertEqual(board(self.store)["alice-web"]["agents"], [])               # serial 13


# --------------------------------------------------------------------------- GET /v1/mesh/gossip

class GossipParametersTest(Local):
    """R5.36, the parameters. No key entry need be remembered to be refused."""
    groups = (("default", KEY), ("staging", KEY))

    def test_neither_both_an_empty_one_or_one_that_breaks_the_rule_is_400(self):
        """One of `lead_agent` and `read_only_agent` is required. And example
        8 of 5.5: no `lead_agent`, or `lead_agent=Not%20An%20Id`. R5.42:
        `malformed`, with the words and nothing else beside it."""
        for query in ("", "group=default", "lead=alice-web", "lead_agents=alice-web",
                      "lead_agent=", "read_only_agent=", "lead_agent=&read_only_agent=",
                      "lead_agent=alice-web&read_only_agent=alice-frolic",
                      "lead_agent=alice-web&read_only_agent=", "lead_agent=&read_only_agent=alice-frolic",
                      "lead_agent=Not%20An%20Id", "read_only_agent=Not%20An%20Id",
                      "lead_agent=Alice-web", "lead_agent=-alice", "lead_agent=alice-", "lead_agent=alice%0A",
                      "lead_agent=" + "a" * 57, "lead_agent=%1B%5B2Jbob",
                      "read_only_agent=Alice-frolic", "read_only_agent=-alice", "read_only_agent=alice-",
                      "read_only_agent=" + "a" * 57, "group=default&lead_agent=Not%20An%20Id",
                      "group=default&read_only_agent="):
            with self.subTest(query):
                self.assert_refusal(self.refused(self.app.gossip, query, superuser()), "malformed")

    def test_the_refusal_does_not_repeat_the_id(self):
        """R5.36."""
        for name in ("lead_agent", "read_only_agent"):
            for given, value in (("Not An Id", "Not%20An%20Id"), ("\x1b[2Jbob", "%1B%5B2Jbob"),
                                 ("ALICE-WEB", "ALICE-WEB")):
                status, body = self.refused(self.app.gossip, f"group=default&{name}={value}", superuser())
                self.assertEqual(status, 400)
                self.assertNotIn(given, json.dumps(body, ensure_ascii=False))
                self.assertTrue(body["error"].isprintable())

    def test_the_group_is_as_r5_19_says(self):
        """R5.36 with R5.19: the group the call is signed for, which `group=`
        may name. Another group is 403 and a name that breaks the rule 400,
        each in the form of R5.42. Up to release 1.2.0 leaving `group=` out
        on a grange with several groups was 400, `group_required`."""
        for group in ("default", "staging"):
            for query in ("lead_agent=alice-web", f"lead_agent=alice-web&group={group}",
                          f"group={group}&read_only_agent=alice-frolic"):
                body = self.app.gossip(query, superuser(group))
                self.assertEqual(body["group"]["name"], group, query)
                self.assertNotIn("refusal_reason", body)
        for other in ("staging", "other"):
            self.assert_refusal(self.refused(self.app.gossip, f"lead_agent=alice-web&group={other}", superuser()),
                                "not_the_signers_group", group="default")
        self.assert_refusal(self.refused(self.app.gossip, "lead_agent=alice-web&group=Default", superuser()),
                            "malformed")

    def test_another_group_is_refused_before_the_id_is_looked_at(self):
        """R5.42: the checks come in the order of the tables, and what the
        signer's key may do is the second. A request that names another
        group and an id that breaks the rule is 403."""
        self.assert_refusal(self.refused(self.app.gossip, "group=staging&lead_agent=Not%20An%20Id", superuser()),
                            "not_the_signers_group", group="default")
        self.assert_refusal(self.refused(self.app.gossip, "group=staging", superuser()),
                            "not_the_signers_group", group="default")

    def test_an_id_no_entry_is_remembered_for_is_200_with_both_lists_empty(self):
        """R5.36, and example 8 of 5.5: the list of granges and the digests whole."""
        for query in ("lead_agent=carol", "read_only_agent=carol", "group=default&lead_agent=carol"):
            body = self.app.gossip(query, superuser())
            self.assertEqual((body["group"]["key_entries"], body["group"]["lead_agent_statements"]), ([], []))
            self.assertEqual((body["group"]["lead_agent_digest"], body["group"]["read_only_agent_digest"]), ({}, {}))
            self.assertEqual(body["group"]["granges"], {"djp3": self.store.own_entry().to_json()})
            parse_gossip(body)

    def test_the_group_need_not_be_named_on_a_grange_that_carries_one_either(self):
        """R5.19: the answer is for the call's group, with what this grange sends for it."""
        app = LocalApp(make_store("djp3", self.clock, groups=(("staging", KEY),)), self.stats, BUILD,
                       tls_public_key_hash=TLS_HASH)
        body = app.gossip("lead_agent=alice-web", superuser("staging"))
        self.assertEqual(body["group"]["name"], "staging")
        self.assertEqual(body["group"]["group_superuser_public_key_hash"], KEY_HASH)


class GossipViewTest(Signed):
    """R5.36: one gossip message in the schema of 5.3, and nothing else."""

    def setUp(self):
        """This grange lists `alice` and `bob`, remembers three lead agents
        and one read-only agent, and holds a statement of `alice-web` alone:
        none has come of `carol`, and the last of `bob-docs` has expired."""
        super().setUp()
        self.gossip_app = GossipApp(self.store, None, self.stats, self.store.cfg, allow_source=lambda ip: True)
        self.app = LocalApp(self.store, self.stats, BUILD, gossip_app=self.gossip_app, tls_public_key_hash=TLS_HASH)
        self.bob, self.carol = Lead(self.boss, "bob-docs", key_serial=2), Lead(self.boss, "carol")
        self.frolic = Reader(self.boss, "alice-frolic", key_serial=3)
        for known in (self.lead, self.bob, self.carol, self.frolic):
            self.known(known)
        self.held = self.statement(serial=12, agents=[agent("acme-web-pr-98 fix tests", "busy", "alice"),
                                                      agent("acme-web-pr-102 review", "waiting", "alice")])
        self.put_statement(self.held, self.lead.caller)
        self.put_statement(self.statement(self.bob, serial=40, seconds=5), self.bob.caller)
        push = {"proto": PROTO, "group": {"name": "default", "sending_grange": "alice",
                                          "group_superuser_public_key_hash": keys.key_hash(self.boss.public),
                                          "granges": {"alice": [1763322000047, 535, False],
                                                      "bob": [1763321990310, 541, False]},
                                          "key_entries": [], "lead_agent_statements": []}}
        self.assertEqual(self.gossip_app.handle(ALICE_IP, encode_json(push)), (204, None))
        self.clock.advance(6)
        self.store.expire()                                     # the ticker's run drops the statement of `bob-docs`

    def ask(self, agent_id: str, group: str = "default", kind: str = "lead_agent") -> dict:
        """The answer to a call signed for `group`, by a key that may read it (R5.19)."""
        return self.app.gossip(f"{kind}={agent_id}", superuser(group))

    def test_the_fields_a_message_has_and_no_others(self):
        """R5.36, with the group object of R5.39 and the two digests of a repair (R5.40)."""
        for lead_agent in ("alice-web", "bob-docs", "carol", "djp3"):
            for kind in ("lead_agent", "read_only_agent"):
                body = self.ask(lead_agent, kind=kind)
                self.assertEqual(sorted(body), ["group", "proto"])
                self.assertEqual(sorted(body["group"]),
                                 ["granges", "group_superuser_public_key_hash", "key_entries", "lead_agent_digest",
                                  "lead_agent_statements", "name", "read_only_agent_digest", "sending_grange"])

    def test_each_answer_passes_the_checks_an_incoming_message_gets(self):
        """R10.6, R9.10: written out and read back as a message."""
        for kind, ids in (("lead_agent", ("alice-web", "bob-docs", "carol", "djp3")),
                          ("read_only_agent", ("alice-frolic", "alice-web"))):
            for agent_id in ids:
                body = self.ask(agent_id, kind=kind)
                msg = parse_gossip(json.loads(encode_json(body)))
                self.assertEqual(msg.to_json(), body)
                self.assertTrue(msg.is_repair)

    def test_what_this_grange_puts_on_every_message_for_the_group(self):
        """R5.36: `proto`, `name`, the hash, and `sending_grange`."""
        group = self.ask("alice-web")["group"]
        self.assertEqual(self.ask("alice-web")["proto"], PROTO)
        self.assertEqual((group["name"], group["sending_grange"]), ("default", "djp3"))
        self.assertEqual(group["group_superuser_public_key_hash"], keys.key_hash(self.boss.public))

    def test_the_whole_list_of_granges_and_the_whole_digests_as_a_repair_would_send_them(self):
        """R5.10, R5.40: whichever lead agent or read-only agent is asked about."""
        request = self.store.repair_request("default").to_json()["group"]
        self.assertEqual(request["granges"], {"djp3": self.store.own_entry().to_json(),
                                              "alice": [1763322000047, 535, False],
                                              "bob": [1763321990310, 541, False]})
        self.assertEqual(request["lead_agent_digest"], {"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]})
        self.assertEqual(request["read_only_agent_digest"], {"alice-frolic": 3})
        for kind, ids in (("lead_agent", ("alice-web", "bob-docs", "carol", "djp3")),
                          ("read_only_agent", ("alice-frolic", "djp3"))):
            for agent_id in ids:
                group = self.ask(agent_id, kind=kind)["group"]
                self.assertEqual((group["granges"], group["lead_agent_digest"], group["read_only_agent_digest"]),
                                 (request["granges"], request["lead_agent_digest"],
                                  request["read_only_agent_digest"]))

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
        """R5.36: both lists empty, the list of granges and the digests whole."""
        group = self.ask("djp3")["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))
        self.assertEqual(len(group["granges"]), 3)
        self.assertEqual((len(group["lead_agent_digest"]), len(group["read_only_agent_digest"])), (3, 1))

    def test_a_read_only_agent_has_its_entry_and_no_statement(self):
        """R5.36, with `read_only_agent=<id>`: `key_entries` holds the entry
        this grange remembers for that read-only agent, written whole, and
        `lead_agent_statements` is empty, since a read-only agent has no
        statement."""
        group = self.ask("alice-frolic", kind="read_only_agent")["group"]
        self.assertEqual(group["key_entries"], [self.frolic.entry.to_json()])
        self.assertEqual(group["key_entries"][0]["signed"]["read_only_agent"], "alice-frolic")
        self.assertEqual(group["lead_agent_statements"], [])

    def test_an_id_is_one_thing_among_lead_agents_and_another_among_read_only_agents(self):
        """R5.36, R4.24: the parameter says which is asked about. A read-only
        agent's id asked for as a lead agent's has both lists empty, and so
        has a lead agent's asked for as a read-only agent's, statement and all."""
        for agent_id, kind in (("alice-frolic", "lead_agent"), ("alice-web", "read_only_agent")):
            group = self.ask(agent_id, kind=kind)["group"]
            self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []), kind)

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
        """Nothing is merged, no counter and no cursor moves, and nothing is
        kept or sent, whether the request is answered or refused."""
        before = (self.state(), self.app.mesh("default"), self.gossip_app.refusals("default"))
        for query in ("lead_agent=alice-web&group=default", "lead_agent=bob-docs&group=default",
                      "lead_agent=carol&group=default", "lead_agent=djp3&group=default", "group=default",
                      "read_only_agent=alice-frolic", "read_only_agent=carol&group=default",
                      "lead_agent=alice-web&read_only_agent=alice-frolic",
                      "lead_agent=Not%20An%20Id&group=default", "lead_agent=alice-web",
                      "lead_agent=alice-web&group=other", "lead_agent=alice-web&group=staging"):
            for _ in range(2):
                try:
                    self.app.gossip(query, superuser())
                except Refusal:
                    pass
        self.assertEqual((self.state(), self.app.mesh("default"), self.gossip_app.refusals("default")), before)

    def test_the_answer_is_about_one_group(self):
        """R5.19, R5.39: the group the call is signed for. In `staging` this
        grange remembers no entry and lists no other grange."""
        group = self.ask("alice-web", "staging")["group"]
        self.assertEqual((group["name"], group["group_superuser_public_key_hash"]),
                         ("staging", keys.key_hash(self.second.public)))
        self.assertEqual((group["granges"], group["lead_agent_digest"], group["read_only_agent_digest"]),
                         ({"djp3": self.store.own_entry().to_json()}, {}, {}))
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))
        self.assertEqual(self.ask("alice-frolic", "staging", "read_only_agent")["group"]["key_entries"], [])

    def test_the_answer_is_not_trimmed_and_text_from_elsewhere_is_in_it_as_it_came(self):
        """R5.36, R9.16: the caps of R5.17 are for the tailnet."""
        odd = "acme-web-pr-98 \x1b[2J\n" + "é" * 110
        full = [agent(f"{odd}{i:03d}", "s" * 256, "a" * 256) for i in range(200)]
        stmt = self.statement(serial=13, agents=full)
        self.assertEqual(self.put_statement(stmt, self.lead.caller), (204, None))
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
            "counter", "cursor", "uptime_s", "tls_public_key_hash", "image", "freshness", "local_api", "lead_agents",
            "read_only_agents",
            "gossip", "duplicate_id", "duplicate_source", "peers", "forgotten", "rejected", "refusals"]))
        json.loads(encode_json(mesh))                           # it can be sent
        self.assertIsInstance(mesh["grange"], str)
        self.assertIsInstance(mesh["address"], str)
        self.assertEqual(mesh["proto"], PROTO)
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
        self.assertEqual(sorted(local), ["last_put_age_s", "long_polls", "signature_refusals", "statements_put"])
        self.assertTrue(is_int(local["long_polls"]) and is_int(local["statements_put"]))
        self.assertTrue(local["last_put_age_s"] is None or is_number(local["last_put_age_s"]))
        self.assertTrue(is_int(local["signature_refusals"]) and local["signature_refusals"] >= 0)

        self.assertIsInstance(mesh["lead_agents"], list)
        for row in mesh["lead_agents"]:
            self.assertEqual(sorted(row), ["agents", "expires_at", "key_serial", "lead_agent", "public_key_hash",
                                           "statement_serial"])
            self.assertTrue(row["public_key_hash"] is None or keys.is_key_hash(row["public_key_hash"]))
            self.assertIsInstance(row["lead_agent"], str)
            self.assertTrue(is_int(row["key_serial"]) and row["key_serial"] >= 1)
            self.assertTrue(is_int(row["statement_serial"]) and row["statement_serial"] >= 0)
            self.assertEqual(row["expires_at"] is None, row["agents"] is None)        # both null, or neither
            self.assertTrue(row["expires_at"] is None or is_int(row["expires_at"]))
            self.assertTrue(row["agents"] is None or is_int(row["agents"]))            # a count only (R5.20)
        self.assertEqual([row["lead_agent"] for row in mesh["lead_agents"]],
                         sorted(row["lead_agent"] for row in mesh["lead_agents"]))

        self.assertIsInstance(mesh["read_only_agents"], list)
        for row in mesh["read_only_agents"]:
            self.assertEqual(sorted(row), ["key_serial", "public_key_hash", "read_only_agent"])
            self.assertIsInstance(row["read_only_agent"], str)
            self.assertTrue(is_int(row["key_serial"]) and row["key_serial"] >= 1)
            self.assertTrue(row["public_key_hash"] is None or keys.is_key_hash(row["public_key_hash"]))
        self.assertEqual([row["read_only_agent"] for row in mesh["read_only_agents"]],
                         sorted(row["read_only_agent"] for row in mesh["read_only_agents"]))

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
            self.assertEqual((mesh["lead_agents"], mesh["read_only_agents"], mesh["peers"], mesh["forgotten"],
                              mesh["refusals"]), ([], [], [], [], []))
            self.assertEqual(mesh["rejected"], NO_REJECTIONS)
            self.assertEqual((mesh["duplicate_id"], mesh["duplicate_source"]), (False, None))
            self.assertEqual(mesh["local_api"], {"long_polls": 0, "statements_put": 0, "last_put_age_s": None,
                                                 "signature_refusals": 0})
            self.assertEqual((mesh["gossip"]["last_ok_age_s"], mesh["gossip"]["discovery_age_s"]), (None, None))

    def test_the_group_asked_about_and_no_other_group_this_grange_carries(self):
        """5.5 (Don, 2026-12-27): `groups` holds the group the answer is
        about and no other, on a grange that carries two, so a key signed
        into one group is not told which others its grange carries (R5.42).
        The hash is the one sent for this group (R5.34)."""
        default, staging = self.app.mesh("default"), self.app.mesh("staging")
        self.assertEqual((default["group"], default["groups"]), ("default", ["default"]))
        self.assertEqual((staging["group"], staging["groups"]), ("staging", ["staging"]))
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
        app = LocalApp(self.store, self.stats, BUILD, fresh_cfg, fresh_state, tls_public_key_hash=TLS_HASH)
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
        app = LocalApp(self.store, self.stats, BUILD, ticker=ticker, tls_public_key_hash=TLS_HASH)
        self.clock.advance(1)
        ticker.run_once()
        self.assertEqual(app.mesh("default")["gossip"]["resumes"], 0)
        self.clock.advance(45 * 60)
        ticker.run_once()
        self.assertEqual(app.mesh("default")["gossip"]["resumes"], 1)
        self.check_mesh(app.mesh("default"))

    def test_calls_refused_for_their_signature_are_counted_for_any_group(self):
        """5.5, `local_api.signature_refusals` (R5.46): calls refused with 401
        since start. The count is the grange's, so the answer for each group
        gives the same."""
        for _ in range(3):
            self.stats.signature_refused()                      # as the handler does at each 401
        for group in ("default", "staging"):
            self.assertEqual(self.app.mesh(group)["local_api"]["signature_refusals"], 3)
        self.check_mesh(self.app.mesh("default"))

    def test_a_request_held_open_on_the_board_is_counted_while_it_waits(self):
        """5.5, `local_api.long_polls`: requests held open on `/v1/agents` at this moment."""
        waiting = threading.Thread(target=self.store.wait_for, args=(self.store.cursor, 1.0, "default"))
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
                            sidecar=NeverCalled(), tls_public_key_hash=TLS_HASH)

    def post(self, granges: dict, source: str = ALICE_IP, sender: str = "alice", **fields) -> tuple:
        group = {"name": "default", "group_superuser_public_key_hash": KEY_HASH, "sending_grange": sender,
                 "granges": granges, "key_entries": [], "lead_agent_statements": [], **fields}
        return self.gossip_app.handle(source, encode_json({"proto": PROTO, "group": group}))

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
                                   lead_agent_digest={}, read_only_agent_digest={})[0], 200)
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
        self.assertEqual(lead_rows(mesh["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": held.expires_at,
             "agents": 2},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": None, "agents": None},
            {"lead_agent": "carol", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None}])
        self.assertEqual(self.app.mesh("staging")["lead_agents"], [])

    def test_read_only_agents_are_listed_by_themselves_in_order_of_id(self):
        """5.5, `read_only_agents`, with its example, and R5.33:
        `alice-frolic` and `alice-grange-viz`, each with its entry's serial
        and the hash of its key, written as for a lead agent. They are not
        among `lead_agents`, and never on a board."""
        viz, frolic = Reader(self.boss, "alice-grange-viz"), Reader(self.boss, "alice-frolic", key_serial=4)
        for known in (self.lead, viz, frolic):
            self.known(known)
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual(mesh["read_only_agents"], [
            {"read_only_agent": "alice-frolic", "key_serial": 4,
             "public_key_hash": keys.key_hash(frolic.signer.public)},
            {"read_only_agent": "alice-grange-viz", "key_serial": 1,
             "public_key_hash": keys.key_hash(viz.signer.public)}])
        self.assertEqual([row["lead_agent"] for row in mesh["lead_agents"]], ["alice-web"])
        self.assertEqual(self.app.mesh("staging")["read_only_agents"], [])
        self.assertEqual(board(self.store), {})

    def test_a_read_only_agent_whose_key_was_removed_is_listed_with_no_key_hash(self):
        """5.5: `public_key_hash` is null when the entry is a removal (R4.23, R4.24)."""
        frolic = Reader(self.boss, "alice-frolic")
        self.known(frolic)
        self.assertEqual(self.remove_key(frolic.removal()), (204, None))
        mesh = self.app.mesh("default")
        self.check_mesh(mesh)
        self.assertEqual(mesh["read_only_agents"], [{"read_only_agent": "alice-frolic", "key_serial": 2,
                                                     "public_key_hash": None}])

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

    def post(self, name="default", source=ALICE_IP, proto=PROTO, **fields) -> tuple:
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
        health = LocalApp(self.store, self.stats, BUILD, fresh_cfg, FreshnessState(30),
                          tls_public_key_hash=TLS_HASH).health()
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
        self.assertEqual(self.post("default", granges={"alice": [5, 2, False]}, lead_agent_digest={},
                                   read_only_agent_digest={})[0], 200)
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
            return gossip_app.handle(ALICE_IP, encode_json({"proto": PROTO, "group": group}))[0]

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

class Signing(NamedTuple):
    """Who signs a call: the key that signs, and the caller its headers name
    (R5.44). A `Lead` and a `Reader` have the same two, for their own calls."""
    signer: Signer
    caller: Caller


def as_superuser(signer: Signer, group: str = "default") -> Signing:
    """The key `signer` signing as the super user of `group`."""
    return Signing(signer, signer.superuser(group))


@needs_openssl
class Http(Refusals, unittest.TestCase):
    """The local API on an in-process server, on loopback and a port the
    system picks. A call is signed (5.7) unless the test sends it unsigned:
    by the super user of `default`, with a key made for the test, where the
    test does not say who signs."""
    clock_type = SystemClock
    health_unsigned = False             # True for the listener the grange's own health check asks (R5.48)

    @classmethod
    def setUpClass(cls):
        cls.boss = Signer()
        cls.groups = (("default", cls.boss.public),)

    def setUp(self):
        self.clock = self.clock_type()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                                    "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        self.stats = Stats(self.clock)
        self.app = LocalApp(self.store, self.stats, BUILD, self.fresh_cfg, self.fresh_state,
                            tls_public_key_hash=TLS_HASH)
        self.server = Server(("127.0.0.1", 0), make_handler(self.app, self.health_unsigned))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    @staticmethod
    def payload(body, raw):
        return raw if raw is not None else (None if body is None else json.dumps(body).encode())

    def call(self, method, target, body=None, raw=None, by=None, signed_at=None, timeout=40) -> tuple:
        """One signed call: (status, the JSON answered or None, the answer's
        headers by name). `by` is who signs, a `Lead`, a `Reader`, or a
        `Signing`, and the super user of `default` when none is given. The
        body is `raw`, or `body` as JSON, and the signature covers it as it
        is sent (R5.45). The call is signed at this grange's own clock unless
        `signed_at` gives another time."""
        by = by or as_superuser(self.boss)
        signed_at = self.store.now_ms() if signed_at is None else signed_at
        return signed_call(self.port, method, target, by.signer, by.caller, signed_at, self.payload(body, raw),
                           timeout=timeout)

    def request(self, method, path, body=None, raw=None, timeout=40, by=None) -> tuple:
        """(status, body) of one signed call."""
        return self.call(method, path, body, raw, by, timeout=timeout)[:2]

    def unsigned(self, method, target, body=None, raw=None) -> tuple:
        """One call with none of the six headers of R5.44, as every call came
        up to release 1.2.0: (status, body, headers)."""
        return signed_call(self.port, method, target, body=self.payload(body, raw))

    def exchange(self, method, target, headers=(), sent: bytes = b"") -> tuple:
        """One request with the headers given and none else of the test's
        making, and `sent` after them whatever they declare: (status, body,
        headers)."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, target)
            for name, value in headers:
                conn.putheader(name, value)
            conn.endheaders()
            if sent:
                conn.send(sent)
            answer = conn.getresponse()
            data = answer.read()
            return answer.status, (json.loads(data) if data else None), dict(answer.getheaders())
        finally:
            conn.close()

    def put(self, path: str, body=None, raw=None, by=None) -> tuple:
        """A signed PUT to one of the two routes that take one. Whatever is
        refused is held here to the tables of R5.42 for a call whose
        signature has checked: a code the route can give, of what the
        signer's key may do or of what was put, under its status, with its
        fields and no others."""
        answer = self.request("PUT", path, body, raw, by=by)
        if answer != (204, None):
            self.assert_in_the_table(answer, {"/v1/statement": STATEMENT_CODES | STATEMENT_KEY_CODES,
                                              "/v1/key": ENTRY_CODES | ENTRY_KEY_CODES}[path])
        return answer

    def put_without_a_length(self, path: str, chunked: bool = False, by=None, signed: bool = True) -> tuple:
        """A PUT with no Content-Length, or with a chunked body: (status,
        body, headers). No body is read without its length (R9.10), so a
        signed one is signed over no body, which is what a grange has to
        check it against (R5.45)."""
        headers = []
        if signed:
            by = by or as_superuser(self.boss)
            headers += by.signer.call_headers(by.caller, self.store.now_ms(), "PUT", path).items()
        if chunked:
            headers.append(("Transfer-Encoding", "chunked"))
        return self.exchange("PUT", path, headers, b"2\r\n{}\r\n0\r\n\r\n" if chunked else b"")

    def status(self, method: str, path: str) -> int:
        """The status alone of a signed call, for a method whose answer need not have a body to read."""
        return self.request(method, path)[0]

    def declared(self, path: str, length, method: str = "PUT") -> tuple:
        """The answer, (status, body), to a call that declares `length` bytes
        and sends none of them, and carries no signature: what is refused for
        its declared size is refused before the body is read and before the
        signature is looked at (R5.46). `length` is a number, or the digits
        of one as the header is to have them."""
        return self.exchange(method, path, [("Content-Length", str(length))])[:2]

    def make_stale(self) -> None:
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, changed=True)


class HttpRoutesTest(Http):
    def test_a_body_declared_over_1_mib_is_413_before_it_is_read_and_before_the_signature(self):
        """R5.1: the first check. R5.46: the 413 for a body whose declared
        length is over 1 MiB, the most any route takes, comes before the
        signature is looked at, so it needs none, and it is the same on any
        route and where there is none, however many digits the length has.
        R5.42: `body_too_large`; it was not read. It is no refusal of a
        signature, and is not counted as one."""
        for length in ((1 << 20) + 1, 1 << 30, 10 ** 18, 10 ** 30, "0" * 30 + "1048577"):
            self.assert_refusal(self.declared("/v1/statement", length), "body_too_large")
        for method, path in (("PUT", "/v1/key"), ("DELETE", "/v1/key"), ("GET", "/v1/agents"),
                             ("POST", "/v1/tailnet/ping?peer=alice"), ("GET", "/nope"), ("PUT", "/v1/farm")):
            self.assert_refusal(self.declared(path, (1 << 20) + 1, method), "body_too_large")
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_a_statement_of_exactly_1_mib_is_read(self):
        """R5.1: at most 1 MiB. Read, it is not a well-formed statement:
        `malformed` (R5.42). R5.46: a body within the limit is read whoever
        sent it, since the signature covers it, and unsigned it is 401."""
        whole = b"{}" + b" " * ((1 << 20) - 2)
        self.assert_refusal(self.put("/v1/statement", raw=whole), "malformed")
        self.assert_not_signed(self.unsigned("PUT", "/v1/statement", raw=whole), "call_not_signed")

    def test_a_key_entry_over_8_kib_is_413_once_the_signature_has_checked(self):
        """R5.29, R5.43: at most 8 KiB. R5.46: a route that takes less than
        1 MiB holds a body to its own limit once the signature has checked,
        so the same body unsigned is 401, and not 413. R5.42:
        `body_too_large`, and `malformed` for one that is within the limit."""
        for method in ("PUT", "DELETE"):
            for raw in (b" " * 8193, b"{" * 8193, b" " * (1 << 20)):                     # whatever it holds
                self.assert_refusal(self.request(method, "/v1/key", raw=raw), "body_too_large")
            self.assert_refusal(self.request(method, "/v1/key", raw=b"{}" + b" " * 8190), "malformed")
            self.assert_not_signed(self.unsigned(method, "/v1/key", raw=b" " * 8193), "call_not_signed")
        self.assertEqual(self.request("GET", "/health")[0], 200)          # and the server carries on

    def test_a_body_that_is_not_json_or_not_what_the_route_takes_is_400(self):
        """R9.10, and R5.42: `malformed`, with the words and nothing else beside it."""
        for path in ("/v1/statement", "/v1/key"):
            for raw in (b"{", b"[]", b"NaN", b"\xff", b'{"signed": 3}', b'{"agents": []}', b"null", b"",
                        b'{"signed": {}, "sig": ""}'):
                with self.subTest(path=path, raw=raw):
                    self.assert_refusal(self.put(path, raw=raw), "malformed")
        # nested deeper than a reader goes, inside each route's limit
        self.assert_refusal(self.put("/v1/statement", raw=b"[" * 400_000), "malformed")
        self.assert_refusal(self.put("/v1/key", raw=b"[" * 8192), "malformed")
        self.assertEqual(self.request("GET", "/health")[0], 200)          # and the server carries on

    def test_a_put_with_no_length_is_400_once_the_signature_has_checked(self):
        """R9.10: no body is read without its length. It is a refusal of the
        route, so it has a code of the table (R5.42): `malformed`, for a body
        that comes with no length. The signature comes first (R5.46): the
        same put with none is 401."""
        for path in ("/v1/statement", "/v1/key"):
            for chunked in (False, True):
                self.assert_refusal(self.put_without_a_length(path, chunked), "malformed")
                self.assert_not_signed(self.put_without_a_length(path, chunked, signed=False), "call_not_signed")

    def test_a_body_that_was_signed_and_came_with_no_length_is_said(self):
        """R5.45, R5.46: the signature is over the body, and none was read, so
        it does not check. The refusal says that too, and says it of no call
        that has no body to send."""
        boss = as_superuser(self.boss)
        for chunked, words in ((True, "chunked bodies are not supported"), (False, "Content-Length is required")):
            headers = list(boss.signer.call_headers(boss.caller, self.store.now_ms(), "PUT", "/v1/key", b"{}").items())
            if chunked:
                headers.append(("Transfer-Encoding", "chunked"))
            answer = self.exchange("PUT", "/v1/key", headers, b"2\r\n{}\r\n0\r\n\r\n" if chunked else b"")
            self.assert_not_signed(answer, "signature_invalid")
            self.assertIn(words, answer[1]["error"])
        headers = boss.signer.call_headers(boss.caller, self.store.now_ms(), "GET", "/version").items()
        answer = self.exchange("GET", "/health", headers)
        self.assert_not_signed(answer, "signature_invalid")
        self.assertNotIn("Content-Length", answer[1]["error"])

    def test_put_v1_farm_is_gone(self):
        """5.1, and step 7 of 4.6: a process with no key asks for the board,
        401, `call_not_signed`, and puts a list of agents to `PUT /v1/farm`,
        401 again, since a call is refused for its signature before its path
        is looked at. Signed, that put is 404: there is no such route, and
        nothing unsigned puts an agent on a board."""
        farm = {"agents": [{"github_account": "bob", "agent_name": "acme-web-pr-98", "state": "busy"}]}
        self.assert_not_signed(self.unsigned("GET", "/v1/agents"), "call_not_signed")
        self.assert_not_signed(self.unsigned("PUT", "/v1/farm", farm), "call_not_signed")
        self.assertEqual(self.request("PUT", "/v1/farm", farm)[0], 404)
        self.assertEqual(self.request("PUT", "/v1/farm", {"agents": [{"owner": "bob", "name": "acme-web-pr-98",
                                                                      "state": "busy"}]})[0], 404)
        self.assertEqual(self.request("GET", "/v1/agents")[1]["groups"], [{"name": "default", "lead_agents": []}])

    def test_an_unsigned_call_is_401_whatever_it_asks(self):
        """R5.46, R9.24, and step 3 of the example in 5.7: a caller with no
        key is answered 401, `call_not_signed`, with `WWW-Authenticate:
        Grange-Signature`, for a route there is, for a path there is no route
        for, where a signed call is 404, and for a method the route does not
        accept, where a signed call is 405. The answers are one and the same,
        so it learns nothing of what the port has."""
        asked = (("GET", "/v1/agents"), ("GET", "/v1/nothing"), ("GET", "/nope"), ("PUT", "/v1/farm"),
                 ("GET", "/health"), ("GET", "/version"), ("GET", "/v1/mesh"),
                 ("GET", "/v1/mesh/gossip?lead_agent=alice-web"), ("GET", "/v1/tailnet"),
                 ("POST", "/v1/tailnet/ping?peer=alice"), ("PUT", "/v1/statement"), ("PUT", "/v1/key"),
                 ("DELETE", "/v1/key"), ("DELETE", "/v1/agents"), ("POST", "/v1/statement"), ("PATCH", "/v1/key"),
                 ("OPTIONS", "/v1/mesh"), ("BREW", "/v1/mesh"))
        answers = []
        for method, path in asked:
            answer = self.unsigned(method, path, {} if method in ("PUT", "POST", "DELETE", "PATCH") else None)
            self.assert_not_signed(answer, "call_not_signed")
            answers.append(answer[:2])
        self.assertEqual(answers, answers[:1] * len(asked))
        status, body, headers = self.unsigned("HEAD", "/v1/mesh")           # the answer to a HEAD has no body
        self.assertEqual((status, body, headers.get("WWW-Authenticate")), (401, None, "Grange-Signature"))
        self.assertEqual(self.status("GET", "/v1/nothing"), 404)
        self.assertEqual(self.status("DELETE", "/v1/agents"), 405)

    def test_an_unknown_route_is_404(self):
        """The routes are the ones sections 5.1 to 5.6 name; gossip is on its
        own listener (R3.4). The path is looked at once the signature has
        checked (R5.46)."""
        for method, path in (("GET", "/nope"), ("GET", "/v1"), ("PUT", "/v1/statements"), ("GET", "/v1/keys"),
                             ("POST", "/v1/gossip")):
            self.assertEqual(self.request(method, path, {} if method != "GET" else None)[0], 404, path)

    def test_a_method_a_route_does_not_accept_is_405(self):
        """R5.19 for the views, and the same for the rest."""
        for method, path in (("GET", "/v1/statement"), ("POST", "/v1/statement"), ("DELETE", "/v1/statement"),
                             ("GET", "/v1/key"), ("POST", "/v1/key"), ("PATCH", "/v1/key"),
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
        """R5.16, R5.19: while stale, every route answers 503, to a call that
        is signed and to one that is not."""
        self.make_stale()
        routes = ("/health", "/v1/agents", "/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web", "/v1/tailnet")
        answered = {f"{method} {path}": (self.status(method, path), self.unsigned(method, path)[0])
                    for path in routes for method in ("HEAD", "OPTIONS")}
        self.assertEqual(answered, dict.fromkeys(answered, (503, 503)))

    def test_health_is_200_with_its_fields_while_the_image_is_current(self):
        """R5.14. Through the published port it is a signed call like any other."""
        status, health = self.request("GET", "/health")
        self.assertEqual(status, 200)
        for name in HEALTH_FIELDS:
            self.assertIn(name, health)
        self.assertEqual(sorted(health["rejected"]), COUNTERS)
        self.assertEqual(health["incarnation"], self.store.incarnation)
        self.assert_not_signed(self.unsigned("GET", "/health"), "call_not_signed")

    def test_version_is_the_baked_git_metadata(self):
        """R5.15."""
        self.assertEqual(self.request("GET", "/version"), (200, BUILD))

    def test_every_route_is_503_while_the_image_is_stale(self):
        """R5.16, R5.1, R5.19, R5.29. R5.46: the 503 comes before the
        signature is looked at, and before the 413 of a body over 1 MiB, so a
        call is answered it signed or not. R5.42: the 503 of a stale image
        has the body of R5.16, and no code of the tables."""
        self.make_stale()
        for method, path, body in (("GET", "/health", None), ("GET", "/version", None), ("GET", "/v1/agents", None),
                                   ("PUT", "/v1/statement", STATEMENT), ("PUT", "/v1/key", ENTRY),
                                   ("PUT", "/v1/statement", {}), ("GET", "/v1/mesh", None),
                                   ("GET", "/v1/mesh/gossip?lead_agent=alice-web", None), ("GET", "/v1/tailnet", None),
                                   ("POST", "/v1/tailnet/ping?peer=alice", None), ("PUT", "/v1/farm", {"agents": []}),
                                   ("GET", "/nope", None), ("DELETE", "/v1/key", None)):
            for status, reply, headers in (self.call(method, path, body), self.unsigned(method, path, body)):
                self.assertEqual(status, 503, (method, path))
                self.assertEqual(reply["tag_commit"], "b" * 40)
                self.assertNotIn("refusal_reason", reply)
                self.assertNotIn("WWW-Authenticate", headers)
        self.assertEqual(self.declared("/v1/statement", (1 << 20) + 1)[0], 503)
        self.assertEqual(self.declared("/v1/key", 8193)[0], 503)
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_what_is_answered_before_the_signature_and_what_after_it(self):
        """R5.46: the 503 of a stale image, then the 413 of a body declared
        over 1 MiB, then the signature, then 404 and 405, then what the
        signer's key may do (R5.47), then what the route itself asks. Each
        call here fails several of them, and is answered with the first."""
        frolic = Reader(self.boss, "alice-frolic")
        self.assertEqual(self.put("/v1/key", frolic.entry.to_json()), (204, None))
        over_1_mib = [("Content-Length", str((1 << 20) + 1))]
        # too large, unsigned, and for no route: the size
        self.assert_refusal(self.exchange("PUT", "/v1/nothing", over_1_mib), "body_too_large")
        # unsigned, and for no route or by a method the route does not accept: the signature
        self.assert_not_signed(self.unsigned("PUT", "/v1/nothing", raw=b"{"), "call_not_signed")
        self.assert_not_signed(self.unsigned("DELETE", "/v1/statement", raw=b"{"), "call_not_signed")
        # by a key that puts nothing, for no route or by a method the route does not accept: the path and the method
        self.assert_error_alone(self.request("PUT", "/v1/nothing", raw=b"{", by=frolic), 404)
        self.assert_error_alone(self.request("DELETE", "/v1/statement", raw=b"{", by=frolic), 405)
        # by a key that puts nothing, with a body over the route's limit or one that is not JSON: the key
        for raw in (b" " * 8193, b"{"):
            self.assert_refusal(self.request("PUT", "/v1/key", raw=raw, by=frolic), "key_kind_not_allowed",
                                signer_kind="read_only_agent", signer_kinds_allowed=["superuser"])
        self.assert_refusal(self.put_without_a_length("/v1/statement", by=frolic), "key_kind_not_allowed",
                            signer_kind="read_only_agent", signer_kinds_allowed=["lead_agent", "superuser"])
        # by a key that may, with a body over the route's limit that is not JSON either: the limit, then the shape
        self.assert_refusal(self.request("PUT", "/v1/key", raw=b"{" * 8193), "body_too_large")
        self.assert_refusal(self.request("PUT", "/v1/key", raw=b"{"), "malformed")
        # and stale, each of those calls is 503
        self.make_stale()
        self.assertEqual(self.exchange("PUT", "/v1/nothing", over_1_mib)[0], 503)
        self.assertEqual(self.unsigned("PUT", "/v1/nothing", raw=b"{")[0], 503)
        self.assertEqual(self.request("DELETE", "/v1/statement", raw=b"{", by=frolic)[0], 503)
        self.assertEqual(self.request("PUT", "/v1/key", raw=b"{", by=frolic)[0], 503)
        self.assertEqual(self.request("PUT", "/v1/key", raw=b"{")[0], 503)

    def test_each_401_is_counted_and_no_other_refusal_is(self):
        """R5.46, and `local_api.signature_refusals` of 5.5: calls refused
        with 401 since start, for any group."""
        def counted() -> int:
            return self.request("GET", "/v1/mesh")[1]["local_api"]["signature_refusals"]

        self.assertEqual(counted(), 0)
        self.unsigned("GET", "/v1/agents")
        self.unsigned("GET", "/nope")
        self.assertEqual(counted(), 2)
        self.assertEqual(self.request("GET", "/nope")[0], 404)
        self.assertEqual(self.request("PUT", "/v1/agents", {})[0], 405)
        self.assertEqual(self.request("GET", "/v1/mesh?group=other")[0], 403)
        self.assertEqual(self.request("PUT", "/v1/statement", {})[0], 400)
        self.assertEqual(self.declared("/v1/statement", (1 << 20) + 1)[0], 413)
        self.assertEqual(counted(), 2)
        answer = self.call("GET", "/v1/mesh", by=as_superuser(self.boss, "other"))
        self.assert_not_signed(answer, "group_not_carried")
        self.assertEqual(counted(), 3)                          # a call for another group, counted all the same

    def test_every_other_refusal_of_the_local_api_has_error_alone(self):
        """R5.42: no route, a method a route does not accept, a bad `after`
        or `wait`, and what the ping route refuses."""
        for method, path in (("GET", "/nope"), ("PUT", "/v1/farm"), ("PUT", "/v1/statements"), ("GET", "/v1/keys")):
            self.assert_error_alone(self.request(method, path, {} if method == "PUT" else None), 404)
        for method, path in (("GET", "/v1/statement"), ("POST", "/v1/statement"), ("DELETE", "/v1/statement"),
                             ("GET", "/v1/key"), ("POST", "/v1/key"), ("PATCH", "/v1/key"),
                             ("PUT", "/v1/agents"), ("PUT", "/v1/mesh"), ("POST", "/v1/mesh/gossip"),
                             ("PUT", "/health"), ("GET", "/v1/tailnet/ping")):
            self.assert_error_alone(self.request(method, path, {} if method in ("PUT", "POST") else None), 405)
        for query in ("after=-1", "after=x", "after=1.5", "wait=-1", "wait=soon", "after=1&wait=nan"):
            self.assert_error_alone(self.request("GET", f"/v1/agents?{query}"), 400)
        self.assert_error_alone(self.request("POST", "/v1/tailnet/ping"), 400)
        self.assert_error_alone(self.request("POST", "/v1/tailnet/ping?peer="), 400)
        self.assert_error_alone(self.request("POST", "/v1/tailnet/ping?peer=alice"), 404)

    def test_the_mesh_routes_answer_and_take_the_group_as_r5_19_says(self):
        """R5.19, R5.20, R5.36, over HTTP, with the refusals in the form of
        R5.42: the two views are about the group the call is signed for."""
        status, mesh = self.request("GET", "/v1/mesh")
        self.assertEqual((status, mesh["group"], mesh["groups"]), (200, "default", ["default"]))
        self.assertEqual(self.request("GET", "/v1/mesh?group=default")[1]["group"], "default")
        self.assert_refusal(self.request("GET", "/v1/mesh?group=other"), "not_the_signers_group", group="default")
        self.assert_refusal(self.request("GET", "/v1/mesh?group=Not%20A%20Name"), "malformed")
        for query in ("lead_agent=alice-web", "read_only_agent=alice-frolic", "lead_agent=alice-web&group=default"):
            status, message = self.request("GET", f"/v1/mesh/gossip?{query}")
            self.assertEqual((status, sorted(message), message["group"]["name"]), (200, ["group", "proto"], "default"))
        self.assert_refusal(self.request("GET", "/v1/mesh/gossip"), "malformed")
        self.assert_refusal(self.request("GET", "/v1/mesh/gossip?lead_agent=Not%20An%20Id"), "malformed")
        self.assert_refusal(self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web&group=other"),
                            "not_the_signers_group", group="default")

    def test_a_bad_after_or_wait_is_400(self):
        """R5.7. It is no refusal of a put, and has `error` alone (R5.42)."""
        for query in ("after=-1", "after=x", "after=1.5", "after=", "wait=-1", "wait=soon", "wait=nan",
                      "after=1&wait=-0.5"):
            self.assert_error_alone(self.request("GET", f"/v1/agents?{query}"), 400)

    def test_a_long_poll_with_nothing_happening_answers_at_wait_with_the_current_picture(self):
        """R5.7. The call is checked when it arrives, and answered when it is due (R5.46)."""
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


class HttpHealthCheckTest(Http):
    """R5.48: the listener on the container's loopback address, which the
    grange's own health check asks from inside the container, where nothing
    holds a key."""
    health_unsigned = True

    def test_get_health_is_answered_without_a_signature(self):
        """R5.14, R5.48."""
        status, health, _ = self.unsigned("GET", "/health")
        self.assertEqual(status, 200)
        for name in HEALTH_FIELDS:
            self.assertIn(name, health)
        self.assertEqual(self.request("GET", "/health")[0], 200)          # and with one

    def test_it_is_the_one_call_answered_unsigned(self):
        """R5.48: `/version`, and every other route, is refused unsigned on
        loopback as anywhere, and so is `/health` by any method but GET."""
        for method, path in (("GET", "/version"), ("GET", "/v1/agents"), ("GET", "/v1/mesh"), ("GET", "/v1/tailnet"),
                             ("GET", "/v1/mesh/gossip?lead_agent=alice-web"), ("POST", "/v1/tailnet/ping?peer=alice"),
                             ("PUT", "/health"), ("POST", "/health"), ("DELETE", "/health"), ("GET", "/healthz"),
                             ("GET", "/nope")):
            self.assert_not_signed(self.unsigned(method, path), "call_not_signed")
        self.assertEqual(self.unsigned("HEAD", "/health")[0], 401)
        self.assertEqual(self.request("GET", "/version"), (200, BUILD))   # signed, as anywhere

    def test_it_is_503_while_the_image_is_stale(self):
        """R5.14, R5.16: which is what the health check is there to find."""
        self.make_stale()
        status, reply, _ = self.unsigned("GET", "/health")
        self.assertEqual((status, reply["tag_commit"]), (503, "b" * 40))


class HttpPutTest(Http):
    """On a grange that carries two groups: `default`, and `staging` with a
    super user of its own."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public))

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def statement(self, serial=None, agents=None):
        agents = agents if agents is not None else [agent("acme-web-pr-98 fix tests", account="alice")]
        return self.lead.statement(self.store.now_ms() + 300_000, agents, serial=serial).to_json()

    def held_open(self, target: str, by=None) -> tuple:
        """A long poll sent from a thread of its own, once this grange holds
        it open: (the thread, what it will have been answered with)."""
        result = {}

        def poll():
            result["body"] = self.request("GET", target, by=by)[1]
            result["done"] = time.monotonic()
        waiting = threading.Thread(target=poll)
        waiting.start()
        deadline = time.monotonic() + 5
        while self.store.long_polls != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        return waiting, result

    def test_a_key_entry_and_a_statement_put_over_http_show_on_the_board(self):
        """5.6, 5.1, 5.2: the entry in a call the group's super user signs,
        and the statement in one the lead agent signs with the key of that
        entry (R5.47). R5.5: the board is of the call's group alone, on a
        grange that carries two."""
        self.assertEqual(self.request("PUT", "/v1/key", self.lead.entry.to_json()), (204, None))
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement(), by=self.lead), (204, None))
        status, picture = self.request("GET", "/v1/agents", by=self.lead)
        self.assertEqual((status, picture["grange"]), (200, "djp3"))
        self.assertEqual([group["name"] for group in picture["groups"]], ["default"])
        lead = picture["groups"][0]["lead_agents"][0]
        self.assertEqual((lead["lead_agent"], lead["key"]), ("alice-web", self.lead.entry.to_json()))
        self.assertEqual(lead["agents"], [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests",
                                           "state": "busy"}])
        theirs = self.request("GET", "/v1/agents", by=as_superuser(self.second, "staging"))[1]
        self.assertEqual(theirs["groups"], [{"name": "staging", "lead_agents": []}])
        mesh = self.request("GET", "/v1/mesh")[1]
        self.assertEqual(mesh["local_api"]["statements_put"], 1)
        message = self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web")[1]
        self.assertEqual(len(message["group"]["lead_agent_statements"]), 1)

    def test_an_entry_written_with_spaces_is_taken(self):
        """R4.10: the spacing of the JSON does not matter, and 8 KiB is room
        enough (R5.29). The call's signature is over the bytes as they are
        sent (R5.45)."""
        raw = json.dumps(self.lead.entry.to_json(), indent=8).encode()
        self.assertLess(len(raw), 8192)
        self.assertEqual(self.request("PUT", "/v1/key", raw=raw), (204, None))

    def test_each_refusal_has_its_status_and_says_why(self):
        """R5.1, R5.29: a refusal says which of these failed, in words and as a code (R5.42)."""
        forged_entry = self.outsider.entry("bob-docs").to_json()
        self.assert_refusal(self.put("/v1/statement", self.statement()), "no_key_entry")      # no entry yet
        self.assert_refusal(self.put("/v1/key", forged_entry), "signature_invalid")
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        self.assert_refusal(self.put("/v1/key", self.lead.entry.to_json(), by=self.lead), "key_kind_not_allowed",
                            signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        forged = self.outsider.statement("alice-web", 1, self.store.now_ms() + 300_000, []).to_json()
        self.assert_refusal(self.put("/v1/statement", forged, by=self.lead), "signature_invalid")
        self.assertEqual(self.put("/v1/statement", self.statement(serial=5), by=self.lead), (204, None))
        self.assert_refusal(self.put("/v1/statement", self.statement(serial=5), by=self.lead), "not_newer",
                            key_serial_taken=1, statement_serial_taken=5)
        self.assert_refusal(self.put("/v1/statement", {}, by=self.lead), "malformed")
        self.assert_refusal(self.put("/v1/key", {}), "malformed")
        before = self.store.now_ms()
        body = self.put("/v1/statement", self.lead.statement(1, []).to_json(), by=self.lead)[1]
        self.assertEqual((body["refusal_reason"], body["expires_at"]), ("expired", 1))
        self.assertTrue(before <= body["grange_clock"] <= self.store.now_ms())       # this grange's clock, then

    def test_a_statement_put_wakes_a_waiting_long_poll(self):
        """R5.6, R5.7: a change answers a held request immediately."""
        self.request("PUT", "/v1/key", self.lead.entry.to_json())
        cursor = self.request("GET", "/v1/agents")[1]["cursor"]
        waiting, result = self.held_open(f"/v1/agents?after={cursor}&wait=10", by=self.lead)
        put = time.monotonic()
        self.assertEqual(self.request("PUT", "/v1/statement", self.statement(), by=self.lead)[0], 204)
        waiting.join(8)
        self.assertFalse(waiting.is_alive())
        self.assertLess(result["done"] - put, 5.0)
        self.assertNotEqual(result["body"]["cursor"], cursor)
        self.assertEqual(result["body"]["groups"][0]["lead_agents"][0]["lead_agent"], "alice-web")

    def test_a_change_in_another_group_answers_it_early_with_a_board_that_has_not_changed(self):
        """R5.6: the cursor is the grange's and not a group's. A change in any
        group it carries moves it, so a reader of `default` is answered when
        a statement is put in `staging`, with the board of `default` as it was."""
        theirs = Lead(self.second, "alice-web", group="staging")
        self.assertEqual(self.request("PUT", "/v1/key", theirs.entry.to_json(),
                                      by=as_superuser(self.second, "staging")), (204, None))
        first = self.request("GET", "/v1/agents")[1]
        waiting, result = self.held_open(f"/v1/agents?after={first['cursor']}&wait=10")
        put = time.monotonic()
        stmt = theirs.statement(self.store.now_ms() + 300_000, [agent("acme-web-pr-102 review")]).to_json()
        self.assertEqual(self.request("PUT", "/v1/statement", stmt, by=theirs)[0], 204)
        waiting.join(8)
        self.assertFalse(waiting.is_alive())
        self.assertLess(result["done"] - put, 5.0)
        self.assertNotEqual(result["body"]["cursor"], first["cursor"])
        self.assertEqual(result["body"]["groups"], first["groups"])
        self.assertEqual(first["groups"], [{"name": "default", "lead_agents": []}])

    def test_a_refresh_does_not_wake_it(self):
        """R5.6: a refresh does not move the cursor; a reader sees the new `expires_at` with its next answer."""
        agents = [agent("acme-web-pr-98 fix tests", account="alice")]
        self.request("PUT", "/v1/key", self.lead.entry.to_json())
        self.request("PUT", "/v1/statement", self.statement(agents=agents), by=self.lead)
        cursor = self.request("GET", "/v1/agents")[1]["cursor"]
        refresh = self.lead.statement(self.store.now_ms() + 400_000, agents).to_json()
        self.assertEqual(self.request("PUT", "/v1/statement", refresh, by=self.lead)[0], 204)
        started = time.monotonic()
        status, picture = self.request("GET", f"/v1/agents?after={cursor}&wait=0.4")
        self.assertGreaterEqual(time.monotonic() - started, 0.35)
        self.assertEqual((status, picture["cursor"]), (200, cursor))
        self.assertEqual(picture["groups"][0]["lead_agents"][0]["expires_at"], refresh["signed"]["expires_at"])


class HttpRefusalsTest(Http):
    """R5.42 over HTTP, on a clock the test moves: each row of the tables
    that a put can meet, once for each route it is for, as the JSON object
    that comes over the wire."""
    clock_type = FakeClock

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def later(self, seconds: float = 300) -> int:
        return self.store.now_ms() + int(seconds * 1000)

    def test_the_example_exactly_as_written(self):
        """Statement 14 when the grange has taken 15: 409, with the object
        R5.42 prints. Alice's lead agent signs each call with its own key."""
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        self.assertEqual(self.put("/v1/statement", self.lead.statement(self.later(), [], serial=15).to_json(),
                                  by=self.lead), (204, None))
        answer = self.put("/v1/statement", self.lead.statement(self.later(), [], serial=14).to_json(), by=self.lead)
        self.assertEqual(answer, (409, EXAMPLE_REFUSAL))
        self.assertEqual(self.put("/v1/statement", self.lead.statement(self.later(), [], serial=16).to_json(),
                                  by=self.lead), (204, None))

    def test_each_row_of_the_tables_for_a_statement(self):
        """Twelve rows once the signature has checked: the three of what the
        signer's key may do, and nine of what was put, each with its status,
        its code, and its fields, and none of an entry's."""
        signer, now = self.lead.signer, self.store.now_ms()
        bob, frolic = Lead(self.boss, "bob-docs"), Reader(self.boss, "alice-frolic")
        seen = set()

        def refused(answer, code, **fields):
            self.assert_refusal(answer, code, **fields)
            seen.add(code)

        def put(statement, by=None):
            return self.put("/v1/statement", statement.to_json(), by=by)

        for known in (bob, frolic):
            self.assertEqual(self.put("/v1/key", known.entry.to_json()), (204, None))
        refused(self.declared("/v1/statement", (1 << 20) + 1), "body_too_large")
        refused(self.put("/v1/statement", raw=b"{"), "malformed")
        refused(self.put("/v1/statement", {"signed": {}, "sig": ""}), "malformed")
        refused(put(frolic.statement(self.later(), []), by=frolic), "key_kind_not_allowed",
                signer_kind="read_only_agent", signer_kinds_allowed=["lead_agent", "superuser"])
        refused(put(signer.statement("alice-web", 1, self.later(), [], group="staging")), "not_the_signers_group",
                group="default")
        refused(put(signer.statement("alice-web", 1, self.later(), []), by=bob), "not_the_signers_statement")
        refused(put(self.lead.statement(self.later(), [], serial=1)), "no_key_entry")
        self.assertEqual(self.request("DELETE", "/v1/key", self.boss.removal("carol-api", key_serial=3).to_json()),
                         (204, None))
        refused(put(Lead(self.boss, "carol-api").statement(self.later(), [])), "key_removed",
                key_serial_remembered=3)
        self.assertEqual(self.put("/v1/key", self.boss.entry("alice-web", public_key=signer.public,
                                                             key_serial=41).to_json()), (204, None))
        refused(put(self.lead.statement(self.later(), [], serial=1)), "key_serial_mismatch", key_serial_remembered=41)
        refused(put(self.outsider.statement("alice-web", 1, self.later(), [], key_serial=41)), "signature_invalid")
        refused(put(signer.statement("alice-web", 1, now - 600_000, [], key_serial=41)), "expired",
                expires_at=now - 600_000, grange_clock=now)
        refused(put(signer.statement("alice-web", 1, now + HOURS_72_MS + 1, [], key_serial=41)),
                "expires_too_far_ahead", expires_at=now + HOURS_72_MS + 1, grange_clock=now)
        self.assertEqual(put(signer.statement("alice-web", 907, self.later(), [], key_serial=41)), (204, None))
        refused(put(signer.statement("alice-web", 903, self.later(), [], key_serial=41)), "not_newer",
                key_serial_taken=41, statement_serial_taken=907)
        self.assertEqual(seen, STATEMENT_CODES | STATEMENT_KEY_CODES)

    def test_each_row_of_the_tables_for_an_entry(self):
        """Nine rows once the signature has checked: two of what the signer's
        key may do and seven of what was put, and none of a statement's. The
        cap of R5.17 on lead agents is reached through LocalApp, to save a
        thousand requests, and the entry beyond it is put over HTTP; the cap
        on read-only agents is lowered to the one remembered for that put."""
        key = self.lead.signer.public
        seen = set()

        def refused(answer, code, **fields):
            self.assert_refusal(answer, code, **fields)
            seen.add(code)

        def put(entry, by=None):
            return self.put("/v1/key", entry.to_json(), by=by)

        refused(self.put("/v1/key", raw=b" " * 8193), "body_too_large")
        refused(self.put("/v1/key", raw=b"{"), "malformed")
        refused(self.put("/v1/key", {"signed": {}, "sig": ""}), "malformed")
        self.assertEqual(put(self.lead.entry), (204, None))
        refused(put(self.boss.entry("bob-docs", public_key=key), by=self.lead), "key_kind_not_allowed",
                signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        refused(put(self.second.entry("alice-web", group="staging", public_key=key)), "not_the_signers_group",
                group="default")
        refused(put(self.outsider.entry("alice-web", public_key=key)), "signature_invalid")
        self.assertEqual(put(self.boss.entry("alice-web", public_key=key, key_serial=7)), (204, None))
        refused(put(self.boss.entry("alice-web", public_key=key, key_serial=6)), "key_serial_lower",
                key_serial_remembered=7)
        self.assertEqual(self.request("DELETE", "/v1/key", self.boss.removal("alice-web", key_serial=8).to_json()),
                         (204, None))
        refused(put(self.boss.entry("alice-web", public_key=key, key_serial=8)), "key_serial_not_higher",
                key_serial_remembered=8)                                  # the serial of the removal (R4.23)
        for i in range(999):
            self.assertEqual(self.app.put_key(self.boss.entry(f"lead-{i:04d}", public_key=key).to_json(),
                                              superuser()), (204, None))
        refused(put(self.boss.entry("bob-docs", public_key=key)), "too_many_lead_agents",
                lead_agents_remembered=1000)
        self.assertEqual(put(self.boss.read_only_entry("alice-frolic", public_key=key)), (204, None))
        with mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 1):
            refused(put(self.boss.read_only_entry("alice-grange-viz", public_key=key)), "too_many_read_only_agents",
                    read_only_agents_remembered=1)
        self.assertEqual(seen, ENTRY_CODES | ENTRY_KEY_CODES)

    def test_the_size_is_the_first_check_and_the_shape_the_second(self):
        """R5.1, R5.29, R5.42: `body_too_large` whatever the body would have
        held, and `malformed` whatever else is wrong with it: another group
        than the call's, a signature that does not check, a time that has
        passed."""
        self.assert_refusal(self.declared("/v1/statement", (1 << 20) + 1), "body_too_large")
        self.assert_refusal(self.put("/v1/key", raw=b"{" * 8193), "body_too_large")
        other = self.outsider.entry("alice-web", group="other").to_json()
        other["signed"]["key_serial"] = 0
        self.assert_refusal(self.put("/v1/key", other), "malformed")
        stated = self.outsider.statement("alice-web", 1, 1, [], group="other").to_json()
        stated["signed"]["statement_serial"] = 0
        self.assert_refusal(self.put("/v1/statement", stated), "malformed")

    def test_a_code_that_stands_in_two_tables_is_the_same_failure_of_two_things(self):
        """R5.42: the status says of which. 401 is of the call's signature,
        and 403 or 409 of what the call carried. Each of the four codes,
        first for a call `alice-web` signs with its own key (R5.46), and then
        for its statement in a call the super user signs, which is let
        through to the statement's own checks (R5.1). Step 9 of the example
        in 5.6 is the last: 401, `key_removed`, before the statement is
        looked at."""
        lead = self.lead

        def both(statement) -> tuple:
            body = statement.to_json()
            return self.call("PUT", "/v1/statement", body, by=lead), self.request("PUT", "/v1/statement", body)

        hers, let_through = both(lead.statement(self.later(), []))        # no entry is remembered for her
        self.assert_not_signed(hers, "no_key_entry")
        self.assert_refusal(let_through, "no_key_entry")

        newer = self.boss.entry("alice-web", public_key=lead.signer.public, key_serial=41)
        self.assertEqual(self.put("/v1/key", newer.to_json()), (204, None))
        hers, let_through = both(lead.statement(self.later(), []))        # she names serial 1, and 41 is remembered
        self.assert_not_signed(hers, "key_serial_mismatch", key_serial_remembered=41)
        self.assert_refusal(let_through, "key_serial_mismatch", key_serial_remembered=41)

        forger = Signing(self.outsider, Caller("default", keys.LEAD_AGENT, "alice-web", 41))
        forged = self.outsider.statement("alice-web", 1, self.later(), [], key_serial=41).to_json()
        self.assert_not_signed(self.call("PUT", "/v1/statement", forged, by=forger), "signature_invalid")
        self.assert_refusal(self.request("PUT", "/v1/statement", forged), "signature_invalid")

        self.assertEqual(self.request("DELETE", "/v1/key", self.boss.removal("alice-web", key_serial=42).to_json()),
                         (204, None))
        hers, let_through = both(lead.statement(self.later(), []))        # her key was removed
        self.assert_not_signed(hers, "key_removed", key_serial_remembered=42)
        self.assert_refusal(let_through, "key_removed", key_serial_remembered=42)
        self.assertEqual(self.request("GET", "/v1/agents")[1]["groups"], [{"name": "default", "lead_agents": []}])

    def test_a_call_for_a_group_this_grange_cannot_check_is_401_and_nothing_is_taken(self):
        """R5.46, and R5.42: `group_not_carried` for a group this grange does
        not carry, and `group_without_superuser_key` for one it carries with
        no super user key, whatever the call asks. Up to release 1.2.0 these
        were refusals of a put, 409, the first with the names of the groups
        carried. A caller whose key has not been checked is told nothing of
        them: the refusal names no group but the call's own."""
        for group, code in (("other", "group_not_carried"), ("scratch", "group_without_superuser_key")):
            by = as_superuser(self.boss, group)
            entry = self.boss.entry("alice-web", group=group, public_key=self.lead.signer.public).to_json()
            stmt = self.lead.signer.statement("alice-web", 1, self.later(), [], group=group).to_json()
            for method, path, body in (("PUT", "/v1/key", entry), ("PUT", "/v1/statement", stmt),
                                       ("GET", "/v1/agents", None), ("GET", "/v1/mesh", None),
                                       ("GET", "/v1/nothing", None)):
                refusal = self.assert_not_signed(self.call(method, path, body, by=by), code)
                self.assert_names_no_group_but(refusal, group, "default", "staging", "scratch")
        self.assertEqual([self.app.mesh(group)["lead_agents"] for group in ("default", "staging", "scratch")],
                         [[], [], []])
        self.assertEqual(self.stats.signature_refusals, 10)

    def test_a_lead_agent_whose_clock_is_ten_minutes_slow_is_told_both_clocks(self):
        """The second example of R5.42, as R5.46 has it for a lead agent that
        signs its call by the clock it signs its statement by: the call's
        time is checked before the statement is looked at. 401,
        `signed_too_long_ago`, with `signed_at` and `grange_clock`, 600,000
        apart, so it can say by how much the two clocks differ. The same
        statement in a call signed by a clock that is right is refused for
        its own time: 409, `expired`, with `expires_at` and `grange_clock`."""
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        now = self.store.now_ms()
        lead_clock = now - 600_000
        stmt = self.lead.statement(lead_clock + 300_000, []).to_json()      # to expire five minutes on by that clock
        answer = self.call("PUT", "/v1/statement", stmt, by=self.lead, signed_at=lead_clock)
        body = self.assert_not_signed(answer, "signed_too_long_ago", signed_at=lead_clock, grange_clock=now)
        self.assertEqual(body["grange_clock"] - body["signed_at"], 600_000)
        self.assert_refusal(self.put("/v1/statement", stmt, by=self.lead), "expired",
                            expires_at=lead_clock + 300_000, grange_clock=now)

    def test_the_two_views_refuse_in_the_same_form(self):
        """R5.42 with R5.19 and R5.36: `not_the_signers_group`, 403, for a
        group other than the call's, the same whether this grange carries it
        or not, and `malformed`, 400, for a name or an id that breaks the
        rule. Up to release 1.2.0 they had `group_required` and a
        `group_not_carried` of their own; a call now says its group, so one
        that leaves `group=` out is answered."""
        staging = as_superuser(self.second, "staging")
        for path in ("/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web"):
            more = "&" if "?" in path else "?"
            self.assertEqual(self.request("GET", path)[0], 200)
            self.assertEqual(self.request("GET", f"{path}{more}group=default")[0], 200)
            others = [self.request("GET", f"{path}{more}group={group}") for group in ("staging", "scratch", "other")]
            for refusal in others:
                self.assert_refusal(refusal, "not_the_signers_group", group="default")
            self.assertEqual(others, others[:1] * 3)
            self.assert_refusal(self.request("GET", f"{path}{more}group=Not%20A%20Name"), "malformed")
            self.assertEqual(self.request("GET", f"{path}{more}group=staging", by=staging)[0], 200)
            self.assert_refusal(self.request("GET", f"{path}{more}group=default", by=staging),
                                "not_the_signers_group", group="staging")
        for query in ("group=default", "group=default&lead_agent=", "group=default&lead_agent=Not%20An%20Id",
                      "lead_agent=alice-web&read_only_agent=alice-frolic"):
            self.assert_refusal(self.request("GET", f"/v1/mesh/gossip?{query}"), "malformed")

    def test_a_refusal_changes_nothing_and_a_taken_put_has_no_body(self):
        """R5.1, R5.29, R5.3, R5.30: 204 with no body when taken. R5.46: a
        call refused for its signature changes nothing either, and is counted."""
        frolic = Reader(self.boss, "alice-frolic")
        for known in (self.lead, frolic):
            self.assertEqual(self.put("/v1/key", known.entry.to_json()), (204, None))
        self.assertEqual(self.put("/v1/statement", self.lead.statement(self.later(), [], serial=15).to_json(),
                                  by=self.lead), (204, None))
        before = (self.request("GET", "/v1/agents"), self.request("GET", "/v1/mesh?group=default"))
        self.put("/v1/statement", self.lead.statement(self.later(), [], serial=14).to_json(), by=self.lead)
        self.put("/v1/statement", self.outsider.statement("alice-web", 16, self.later(), []).to_json())
        self.put("/v1/statement", self.lead.statement(self.later(), [], serial=16).to_json(), by=frolic)
        self.put("/v1/key", self.outsider.entry("alice-web", key_serial=2).to_json())
        self.put("/v1/key", self.second.entry("alice-web", group="staging", key_serial=2).to_json())
        self.put("/v1/key", raw=b"{")
        self.assertEqual((self.request("GET", "/v1/agents"), self.request("GET", "/v1/mesh?group=default")), before)
        newer = self.lead.statement(self.later(), [], serial=17).to_json()
        self.assert_not_signed(self.unsigned("PUT", "/v1/statement", newer), "call_not_signed")
        after = (self.request("GET", "/v1/agents"), self.request("GET", "/v1/mesh?group=default"))
        self.assertEqual(after[1][1]["local_api"]["signature_refusals"], 1)
        after[1][1]["local_api"]["signature_refusals"] = 0
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
