"""A removal of a key (R4.23, R4.24), and the route that takes one, `DELETE /v1/key` (R5.43).

A removal is a key entry with `null` for its key and a serial higher than that of the entry it removes, signed
by the group's super user over a text of its own. It takes away a lead agent's key, or a read-only agent's.
These tests hold the code to what the requirements say of it: what it is and how it is checked, when a grange
takes it, what taking it does to a lead agent's statement and to what the agent signs afterwards, a statement
or a call (R5.46), how gossip and repair carry it, how an agent is given a key again, what `/v1/mesh` and
`/v1/mesh/gossip` show, and each refusal of the route in its order, through LocalApp and over HTTP. Every call
is signed (5.7), and the super user's key alone removes a key (R5.47). The keys are real ML-DSA-44 keys made
for the run.
"""
from __future__ import annotations

import email.message
import http.client
import json
import re
import threading
import unittest
from pathlib import Path
from unittest import mock

import freshness
from grange import calls, keys
from grange.api_local import LocalApp, make_handler
from grange.clock import FakeClock
from grange.config import PROTO
from grange.freshness_watch import FreshnessState
from grange.httpbase import Server
from grange.model import GossipMessage, ValidationError, encode_json, parse_key_entry
from grange.state import KEY, Refusal
from grange.stats import Stats

from helpers import GROUP, agent, board, make_store, repair, signed_call, superuser
from keysupport import EXAMPLE, Lead, Reader, Signer, needs_openssl

SOURCE = "100.64.0.9:7789"
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
TLS_HASH = "sha256:" + "5be1" * 16      # the hash of a TLS key, as a running grange gives it (R5.50)
REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image
READ_ONLY = keys.READ_ONLY_AGENT

# What a call that sends a removal can be refused with, as the three tables of R5.42 write it: for each
# status and code, the fields beside the words and the code.
OF_THE_CALLS_SIGNATURE = {      # 401, on every route, in the order of R5.46
    "call_not_signed": (), "group_not_carried": (), "group_without_superuser_key": (), "no_key_entry": (),
    "key_removed": ("key_serial_remembered",), "key_serial_mismatch": ("key_serial_remembered",),
    "signature_invalid": (), "signed_too_long_ago": ("signed_at", "grange_clock"),
    "signed_too_far_ahead": ("signed_at", "grange_clock")}
OF_WHAT_THE_KEY_MAY_DO = {      # 403 (R5.47); the third row of that table is of a statement alone
    "key_kind_not_allowed": ("signer_kind", "signer_kinds_allowed"), "not_the_signers_group": ("group",)}
OF_THE_REMOVAL = {              # in the order of R5.43
    "body_too_large": (413, ()), "malformed": (400, ()), "signature_invalid": (403, ()),
    "key_serial_not_higher": (409, ("key_serial_remembered",)),
    "too_many_lead_agents": (409, ("lead_agents_remembered",)),
    "too_many_read_only_agents": (409, ("read_only_agents_remembered",))}
AFTER_THE_REMOVAL = {           # of a statement, and of an entry, put once a removal is remembered (R5.1, R5.29)
    "key_removed": (409, ("key_serial_remembered",)), "key_serial_lower": (409, ("key_serial_remembered",))}
ROWS = {(401, code): names for code, names in OF_THE_CALLS_SIGNATURE.items()}
ROWS.update(((403, code), names) for code, names in OF_WHAT_THE_KEY_MAY_DO.items())
ROWS.update(((status, code), names) for code, (status, names) in {**OF_THE_REMOVAL, **AFTER_THE_REMOVAL}.items())


def message(entries=(), statements=(), group=GROUP, sender="erin", digest=None) -> GossipMessage:
    """A gossip message as it reaches a Store: a push, or a repair when it has a digest."""
    return GossipMessage(proto=PROTO, group=group, sender=sender, digest=digest, granges={},
                         key_entries=tuple(entries), statements=tuple(statements))


def as_headers(pairs: dict) -> email.message.Message:
    """The headers of a call as a grange reads them: by name, without regard to case (R5.44)."""
    headers = email.message.Message()
    for name, value in pairs.items():
        headers[name] = value
    return headers


class Refusals:
    """What a refusal says (R5.42): `error` in words, `refusal_reason` as a code, and each thing the
    refusal speaks of as a field of its own."""

    def assert_refusal(self, answer: tuple, status: int, code: str, **fields) -> dict:
        """`answer`, (status, body), is the row of R5.42 for that status and that code: the words, the
        code, and beside them the fields of the row and no others, each with the value given here."""
        answered, body = answer[0], answer[1]
        self.assertIsInstance(body, dict, answer)
        self.assertEqual((answered, body.get("refusal_reason")), (status, code), body)
        self.assertEqual(sorted(fields), sorted(ROWS[(status, code)]), "a value for every field of the row")
        self.assertEqual(sorted(body), sorted(("error", "refusal_reason") + ROWS[(status, code)]), body)
        self.assertIsInstance(body["error"], str)
        self.assertGreater(len(body["error"].split()), 2, body)
        for name, value in fields.items():
            self.assertIs(type(body[name]), type(value), name)         # a number is a number, and no string
            self.assertEqual(body[name], value, name)
        self.assertEqual(json.loads(encode_json(body)), body)          # a JSON object, as it goes over the wire
        return body


# ------------------------------------------------------------------------- what a removal is

@needs_openssl
class TheRemovalItselfTest(unittest.TestCase):
    """R4.23 with R4.10 to R4.12: the form, the signed text, and the check."""

    @classmethod
    def setUpClass(cls):
        cls.boss = Signer()
        cls.removal = cls.boss.removal("alice-web", key_serial=2)

    def test_the_signed_text_is_four_lines_with_a_first_line_of_its_own(self):
        """The text the requirements print: 48 bytes for `alice-web` in `default`, serial 2."""
        text = keys.removal_text(1, "default", "alice-web", 2)
        self.assertEqual(text, b"agent-grange key removal v1\ndefault\nalice-web\n2\n")
        self.assertEqual((len(text), text.count(b"\n")), (48, 4))
        self.assertEqual(self.removal.signed_text(), text)
        key = EXAMPLE["key_entry"]["signed"]["public_key"]
        self.assertFalse(keys.signed_text(1, "default", "alice-web", 2, key).startswith(text.split(b"\n")[0] + b"\n"))

    def test_the_serial_is_written_in_decimal_digits_with_no_sign_and_no_leading_zero(self):
        self.assertEqual(keys.removal_text(1, "staging", "bob-docs", 9007199254740991),
                         b"agent-grange key removal v1\nstaging\nbob-docs\n9007199254740991\n")

    def test_it_is_a_key_entry_with_null_for_its_key(self):
        """The fields of an entry, all of them there, and `public_key` null. 3344 bytes as compact JSON."""
        body = self.removal.to_json()
        self.assertEqual(body["signed"], {"format_version": 1, "group": "default", "lead_agent": "alice-web",
                                          "key_serial": 2, "public_key": None})
        self.assertEqual(sorted(body), ["sig", "signed"])
        self.assertIn(b'"public_key":null', encode_json(body))
        self.assertEqual(len(encode_json(body)), 3344)
        parsed = parse_key_entry(json.loads(encode_json(body)))
        self.assertEqual(parsed, self.removal)
        self.assertTrue(parsed.removed)
        self.assertIsNone(parsed.public_key_hash())

    def test_an_entry_with_a_key_is_no_removal(self):
        entry = parse_key_entry(EXAMPLE["key_entry"])
        self.assertFalse(entry.removed)
        self.assertEqual(entry.public_key_hash(), keys.key_hash(entry.public_key))

    def test_the_field_is_there_either_way(self):
        """R4.11: `public_key` left out is not a removal; it is not an entry at all."""
        body = self.removal.to_json()
        del body["signed"]["public_key"]
        with self.assertRaises(ValidationError) as caught:
            parse_key_entry(body)
        self.assertEqual(caught.exception.status, 400)

    def test_only_null_makes_a_removal(self):
        for value in (False, 0, "", "null", [], {}, [None]):
            body = self.removal.to_json()
            body["signed"]["public_key"] = value
            with self.assertRaises(ValidationError, msg=repr(value)):
                parse_key_entry(body)

    def test_it_is_verified_against_the_super_users_key_over_its_own_text(self):
        """R4.12. Change the lead agent, the group, or the serial, and it no longer is."""
        self.assertTrue(self.removal.verified_by(self.boss.public))
        self.assertFalse(self.removal.verified_by(Signer().public))
        self.assertFalse(self.removal.verified_by(""))                      # no super user key: nothing verified
        for change in ({"lead_agent": "bob-docs"}, {"group": "staging"}, {"key_serial": 3}):
            body = self.removal.to_json()
            body["signed"].update(change)
            self.assertFalse(parse_key_entry(body).verified_by(self.boss.public), change)

    def test_the_signature_of_a_removal_is_that_of_no_entry_and_the_other_way_round(self):
        """The first line is the removal's own, so neither signature passes for the other."""
        lead = Signer()
        entry = self.boss.entry("alice-web", public_key=lead.public, key_serial=2)
        as_removal = entry.to_json()
        as_removal["signed"]["public_key"] = None                           # an entry's signature on a removal
        self.assertFalse(parse_key_entry(as_removal).verified_by(self.boss.public))
        as_entry = self.removal.to_json()
        as_entry["signed"]["public_key"] = lead.public                      # a removal's signature on an entry
        self.assertFalse(parse_key_entry(as_entry).verified_by(self.boss.public))

    def test_no_statement_is_verified_against_a_removal(self):
        """R4.17: a removal has no key."""
        lead = Signer()
        stmt = lead.statement("alice-web", 1, 1_800_000_000_000, [], key_serial=2)
        self.assertTrue(stmt.verified_by(self.boss.entry("alice-web", public_key=lead.public, key_serial=2)))
        self.assertFalse(stmt.verified_by(self.removal))

    def test_a_read_only_agents_removal_has_a_text_of_its_own(self):
        """R4.24: four lines that begin `agent-grange read-only key removal v1`. For serial 2 of
        `alice-frolic` in `default` the text is 61 bytes, and the removal 3352 bytes as compact JSON."""
        text = keys.removal_text(1, "default", "alice-frolic", 2, READ_ONLY)
        self.assertEqual(text, b"agent-grange read-only key removal v1\ndefault\nalice-frolic\n2\n")
        self.assertEqual((len(text), text.count(b"\n")), (61, 4))
        removal = self.boss.read_only_removal("alice-frolic", key_serial=2)
        self.assertEqual(removal.signed_text(), text)
        body = removal.to_json()
        self.assertEqual(body["signed"], {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic",
                                          "key_serial": 2, "public_key": None})
        self.assertEqual(len(encode_json(body)), 3352)
        parsed = parse_key_entry(json.loads(encode_json(body)))
        self.assertEqual(parsed, removal)
        self.assertEqual((parsed.removed, parsed.kind, parsed.public_key_hash()), (True, READ_ONLY, None))
        self.assertTrue(parsed.verified_by(self.boss.public))
        self.assertFalse(parsed.verified_by(Signer().public))

    def test_a_removal_of_one_kind_is_the_removal_of_no_agent_of_the_other(self):
        """R4.24: nobody turns the one into the other by renaming a field, since the first line of
        its text is then another; and a removal that names both, or neither, is not well formed."""
        of_a_reader = self.boss.read_only_removal("alice-web", key_serial=2).to_json()
        of_a_lead = self.removal.to_json()
        for body, was, now in ((of_a_reader, "read_only_agent", "lead_agent"),
                               (of_a_lead, "lead_agent", "read_only_agent")):
            self.assertTrue(parse_key_entry(body).verified_by(self.boss.public))
            renamed = json.loads(json.dumps(body))
            renamed["signed"][now] = renamed["signed"].pop(was)
            self.assertFalse(parse_key_entry(renamed).verified_by(self.boss.public), now)
            both = json.loads(json.dumps(body))
            both["signed"][now] = "alice-web"
            neither = json.loads(json.dumps(body))
            del neither["signed"][was]
            for broken in (both, neither):
                with self.assertRaises(ValidationError) as caught:
                    parse_key_entry(broken)
                self.assertEqual(caught.exception.status, 400)


# ----------------------------------------------------------------------------- in the Store

@needs_openssl
class Removing(unittest.TestCase):
    """A grange that carries `default` with a super user key, `staging` with another, and `scratch` with none."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        self.s = make_store("djp3", groups=self.groups)
        self.lead = Lead(self.boss, "alice-web")
        self.reader = Reader(self.boss, "alice-frolic")

    def later(self, seconds: float = 300) -> int:
        return self.s.now_ms() + int(seconds * 1000)

    def check(self, by, method: str = "GET", target: str = "/v1/agents", body: bytes = b""):
        """What the check of R5.46 makes of a call that `by`, a lead agent or a read-only agent, signs
        now with the key it has: who the caller is, or the Refusal."""
        headers = as_headers(by.signer.call_headers(by.caller, self.s.now_ms(), method, target, body))
        return calls.check(self.s, headers, method, target, body)

    def on_the_board(self, lead=None, serial=None):
        """The lead agent's entry is remembered and a statement of it held."""
        lead = lead or self.lead
        self.s.put_key(lead.entry)
        stmt = lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")], serial=serial)
        self.s.put_statement(stmt)
        self.assertIn(lead.id, board(self.s, lead.group))
        return stmt

    def refusal(self, fn, *args, **kwargs) -> Refusal:
        with self.assertRaises(Refusal) as caught:
            fn(*args, **kwargs)
        return caught.exception

    def row(self, lead: str = "alice-web", group: str = GROUP) -> dict:
        rows = [r for r in self.s.mesh_view(group)["lead_agents"] if r["lead_agent"] == lead]
        self.assertEqual(len(rows), 1, rows)
        return rows[0]

    def reader_row(self, reader: str = "alice-frolic", group: str = GROUP) -> dict:
        rows = [r for r in self.s.mesh_view(group)["read_only_agents"] if r["read_only_agent"] == reader]
        self.assertEqual(len(rows), 1, rows)
        return rows[0]

    def kept(self) -> tuple:
        views = [self.s.mesh_view(name) for name in self.s.cfg.group_names]
        return (self.s.picture(), [view["lead_agents"] for view in views],
                [view["read_only_agents"] for view in views], self.s.cursor, list(self.s.events))


class TakingARemovalTest(Removing):
    """R4.23, R5.43: when it is taken, and what taking it does."""

    def test_a_higher_serial_takes_the_key_away_and_drops_the_statement(self):
        self.on_the_board()
        cursor, events = self.s.cursor, len(self.s.events)
        removal = self.lead.removal()
        self.assertEqual(removal.key_serial, 2)
        self.assertTrue(self.s.remove_key(removal))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)     # remembered as its newest entry
        self.assertEqual(board(self.s), {})                                 # the statement is dropped,
        self.assertIsNone(self.s.statement(GROUP, "alice-web"))
        self.assertGreater(self.s.cursor, cursor)                           # the cursor moves,
        pushed = self.s.events[events:]
        self.assertEqual([(e.kind, e.group, e.source, e.key_entry) for e in pushed], [(KEY, GROUP, None, removal)])

    def test_the_mesh_lists_it_with_the_removals_serial_and_no_key_hash(self):
        """R5.20: `public_key_hash` is the hash of the key, and null once the key is removed."""
        self.on_the_board(serial=12)
        self.assertEqual(self.row(), {"lead_agent": "alice-web", "key_serial": 1,
                                      "public_key_hash": keys.key_hash(self.lead.signer.public),
                                      "statement_serial": 12, "expires_at": self.later(), "agents": 1})
        self.assertTrue(keys.is_key_hash(self.row()["public_key_hash"]))
        self.s.remove_key(self.lead.removal())
        self.assertEqual(self.row(), {"lead_agent": "alice-web", "key_serial": 2, "public_key_hash": None,
                                      "statement_serial": 0, "expires_at": None, "agents": None})

    def test_with_no_statement_held_the_cursor_stays(self):
        self.s.put_key(self.lead.entry)
        cursor = self.s.cursor
        self.assertTrue(self.s.remove_key(self.lead.removal()))
        self.assertEqual(self.s.cursor, cursor)

    def test_a_grange_that_remembers_nothing_for_the_lead_agent_takes_it_too(self):
        """R5.43: it cannot know that no other grange has the entry, and remembering the removal is what keeps
        the entry out when it comes."""
        removal = self.lead.removal()
        self.assertTrue(self.s.remove_key(removal))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)
        self.assertEqual([e.key_entry for e in self.s.events if e.kind == KEY], [removal])
        refusal = self.refusal(self.s.put_key, self.lead.entry)             # the entry it removes, when it comes
        self.assertEqual((refusal.status, refusal.reason), (409, "key_serial_lower"))

    def test_the_removal_already_remembered_changes_nothing_and_is_pushed_again(self):
        """R5.43, as R5.30 says of an entry."""
        self.on_the_board()
        removal = self.lead.removal()
        self.s.remove_key(removal)
        cursor, events, rows = self.s.cursor, len(self.s.events), self.s.mesh_view(GROUP)["lead_agents"]
        self.assertFalse(self.s.remove_key(removal))
        self.assertEqual((self.s.cursor, self.s.mesh_view(GROUP)["lead_agents"]), (cursor, rows))
        self.assertEqual([(e.kind, e.key_entry) for e in self.s.events[events:]], [(KEY, removal)])
        again = self.boss.removal("alice-web", key_serial=2)                # signed again: other bytes, the same removal
        self.assertNotEqual(again.sig, removal.sig)
        self.assertFalse(self.s.remove_key(again))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)

    def test_a_serial_that_is_not_higher_is_refused(self):
        """R5.43: the serial of the entry remembered, or a lower one, or a lower one than a removal remembered."""
        lead = Lead(self.boss, "alice-web", key_serial=7)
        self.on_the_board(lead)
        before = self.kept()
        for serial in (7, 6, 1):
            refusal = self.refusal(self.s.remove_key, self.boss.removal("alice-web", key_serial=serial))
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "key_serial_not_higher", {"key_serial_remembered": 7}), serial)
            self.assertEqual(self.kept(), before)                           # and nothing changes
        self.s.remove_key(self.boss.removal("alice-web", key_serial=9))
        refusal = self.refusal(self.s.remove_key, self.boss.removal("alice-web", key_serial=8))
        self.assertEqual((refusal.reason, refusal.detail), ("key_serial_not_higher", {"key_serial_remembered": 9}))

    def test_a_later_removal_replaces_an_earlier_one(self):
        self.s.put_key(self.lead.entry)
        self.s.remove_key(self.boss.removal("alice-web", key_serial=2))
        later = self.boss.removal("alice-web", key_serial=5)
        self.assertTrue(self.s.remove_key(later))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), later)

    def test_the_checks_come_in_their_order(self):
        """R5.43, once the removal is known to be of the call's group: it is verified, then its serial
        is higher, then there is room for its lead agent under the cap."""
        self.s.put_key(self.lead.entry)
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 1):
            cases = ((self.outsider.removal("alice-web", key_serial=1), 403, "signature_invalid"),     # and not higher
                     (self.outsider.removal("bob-docs", key_serial=1), 403, "signature_invalid"),      # and no room
                     (self.boss.removal("alice-web", key_serial=1), 409, "key_serial_not_higher"),
                     (self.boss.removal("bob-docs", key_serial=1), 409, "too_many_lead_agents"))
            for removal, status, reason in cases:
                refusal = self.refusal(self.s.remove_key, removal)
                self.assertEqual((refusal.status, refusal.reason), (status, reason))

    def test_a_removal_is_verified_only_in_a_group_this_grange_has_a_super_user_key_for(self):
        """R4.12: a grange with no super user key for a group verifies nothing in it, and it takes
        nothing for a group it does not carry, whoever signed. Through the route no such removal gets as
        far: the call that brings it is signed for a group this grange can check calls for (R5.46)."""
        self.on_the_board()
        before = self.kept()
        for group in ("scratch", "other"):
            for signer in (self.boss, self.outsider):
                self.refusal(self.s.remove_key, signer.removal("alice-web", group=group, key_serial=9))
        self.assertEqual(self.kept(), before)

    def test_a_removal_signed_for_another_group_is_not_this_groups(self):
        """Each group has its own super user (R5.39): the super user of `staging` removes nothing in `default`."""
        self.on_the_board()
        refusal = self.refusal(self.s.remove_key, self.second.removal("alice-web", key_serial=2))
        self.assertEqual((refusal.status, refusal.reason), (403, "signature_invalid"))
        self.assertIn("alice-web", board(self.s))
        staged = Lead(self.second, "alice-web", group="staging")
        self.on_the_board(staged)
        self.assertTrue(self.s.remove_key(staged.removal()))                # and its own removes nothing here
        self.assertEqual((sorted(board(self.s)), board(self.s, "staging")), (["alice-web"], {}))
        self.assertIsNotNone(self.row()["public_key_hash"])
        self.assertIsNone(self.row(group="staging")["public_key_hash"])

    def test_the_cap_on_lead_agents_counts_a_removal(self):
        """R5.17: a removal for a lead agent not yet remembered is one lead agent more."""
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 2):
            self.s.put_key(self.lead.entry)
            self.assertTrue(self.s.remove_key(self.boss.removal("bob-docs", key_serial=4)))
            refusal = self.refusal(self.s.remove_key, self.boss.removal("carol-api", key_serial=1))
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "too_many_lead_agents", {"lead_agents_remembered": 2}))
            self.assertTrue(self.s.remove_key(self.lead.removal()))         # one it remembers has room
            refusal = self.refusal(self.s.put_key, self.boss.entry("dave-ops"))
            self.assertEqual(refusal.reason, "too_many_lead_agents")        # a removed lead agent still counts

    def test_the_wrong_kind_is_turned_away_by_either_method(self):
        """An entry with a key is not removed with, and a removal is not put."""
        refusal = self.refusal(self.s.remove_key, self.lead.entry)
        self.assertEqual((refusal.status, refusal.reason), (400, "malformed"))
        refusal = self.refusal(self.s.put_key, self.lead.removal())
        self.assertEqual((refusal.status, refusal.reason), (400, "malformed"))
        self.assertEqual(self.s.mesh_view(GROUP)["lead_agents"], [])


class AfterARemovalTest(Removing):
    """R4.23: the lead agent has no key on this grange, the removed entry stays out, and nothing is banned."""

    def setUp(self):
        super().setUp()
        self.held = self.on_the_board(serial=5)
        self.removal = self.lead.removal()
        self.s.remove_key(self.removal)

    def test_a_statement_put_is_refused_whatever_key_serial_it_names(self):
        """R5.1: 409 `key_removed`, with the removal's serial."""
        before = self.kept()
        for key_serial in (1, 2, 3):
            stmt = self.lead.signer.statement("alice-web", 6, self.later(), [], key_serial=key_serial)
            refusal = self.refusal(self.s.put_statement, stmt)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "key_removed", {"key_serial_remembered": 2}), key_serial)
            self.assertIn("removed", refusal.message)
        self.assertEqual(self.kept(), before)

    def test_a_call_signed_with_the_removed_key_is_refused_whatever_it_asks(self):
        """R5.46, R4.23: 401 `key_removed`, with the removal's serial, at the third of the checks of a
        call's signature. So what the call carries is never looked at."""
        other = Lead(self.boss, "bob-docs")
        self.s.put_key(other.entry)
        self.assertEqual(self.check(other), other.caller)                   # a key that was not removed
        stmt = encode_json(self.lead.statement(self.later(), []).to_json())
        before = self.kept()
        for method, target, body in (("GET", "/v1/agents", b""), ("GET", "/health", b""), ("GET", "/v1/nothing", b""),
                                     ("PUT", "/v1/statement", stmt), ("PUT", "/v1/statement", b"{"),
                                     ("PUT", "/v1/key", encode_json(self.lead.entry.to_json()))):
            refusal = self.refusal(self.check, self.lead, method, target, body)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (401, "key_removed", {"key_serial_remembered": 2}), (method, target))
            self.assertIn("removed", refusal.message)
        self.assertEqual(self.kept(), before)

    def test_a_key_with_a_higher_serial_signs_calls_again_and_the_removed_one_does_not(self):
        """R4.23: a removal bans nothing; R5.46: the call's serial is that of the entry remembered."""
        removed = self.lead.signer, self.lead.caller
        self.s.put_key(self.lead.new_key())
        self.assertEqual(self.check(self.lead), calls.Caller(GROUP, keys.LEAD_AGENT, "alice-web", 3))
        headers = as_headers(removed[0].call_headers(removed[1], self.s.now_ms(), "GET", "/v1/agents"))
        refusal = self.refusal(calls.check, self.s, headers, "GET", "/v1/agents", b"")
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (401, "key_serial_mismatch", {"key_serial_remembered": 3}))

    def test_a_statement_from_gossip_is_passed_over_and_the_rest_of_the_message_taken(self):
        """R5.41: no refusal and no count, whatever key serial it names; another lead agent's is taken."""
        other = Lead(self.boss, "bob-docs")
        theirs = other.statement(self.later(), [agent("acme-api-pr-7", account="bob")])
        for key_serial in (1, 2):
            late = self.lead.signer.statement("alice-web", 6 + key_serial, self.later(), [], key_serial=key_serial)
            self.s.take_push(message(entries=[other.entry], statements=[late, theirs]), SOURCE)
            self.assertEqual(sorted(board(self.s)), ["bob-docs"])
            self.assertIsNone(self.s.statement(GROUP, "alice-web"))

    def test_the_removed_entry_is_refused_when_put_and_passed_over_from_gossip(self):
        """It still verifies, and is treated as any entry with a lower serial is."""
        self.assertTrue(self.lead.entry.verified_by(self.boss.public))
        refusal = self.refusal(self.s.put_key, self.lead.entry)
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (409, "key_serial_lower", {"key_serial_remembered": 2}))
        before = self.kept()
        self.s.take_push(message(entries=[self.lead.entry], statements=[self.held]), SOURCE)
        self.assertEqual(self.kept(), before)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.removal)

    def test_a_key_with_the_removals_serial_is_refused_when_put_and_passed_over_from_gossip(self):
        """R4.14, R4.23, R5.29 (decision 92): a removal gives way only to a higher serial. An entry signed with
        the removal's serial, for the removed key or another, does not take its place on this grange."""
        before = self.kept()
        for public_key in (self.lead.signer.public, self.outsider.public):
            entry = self.boss.entry("alice-web", public_key=public_key, key_serial=2)
            self.assertTrue(entry.verified_by(self.boss.public))
            refusal = self.refusal(self.s.put_key, entry)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "key_serial_not_higher", {"key_serial_remembered": 2}))
            self.assertEqual(self.s.take_push(message(entries=[entry]), SOURCE), 0)
        self.assertEqual(self.kept(), before)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.removal)
        self.assertIsNone(self.row()["public_key_hash"])
        refusal = self.refusal(self.s.put_statement,
                               self.lead.signer.statement("alice-web", 6, self.later(), [], key_serial=2))
        self.assertEqual(refusal.reason, "key_removed")

    def test_what_is_passed_over_is_passed_over_unchecked(self):
        """R5.41: an older entry, or a removal that is not newer, with a signature that would not check."""
        forged_entry = self.outsider.entry("alice-web", key_serial=1)
        forged_removal = self.outsider.removal("alice-web", key_serial=2)
        before = self.kept()
        self.s.take_push(message(entries=[forged_entry, forged_removal]), SOURCE)
        self.assertEqual(self.kept(), before)

    def test_an_entry_with_a_higher_serial_gives_the_lead_agent_a_key_again(self):
        """R4.23: a removal bans nothing. The same key, signed again with serial 3, and its statements are taken."""
        cursor = self.s.cursor
        again = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=3)
        self.assertTrue(self.s.put_key(again))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), again)
        self.assertEqual(self.row()["public_key_hash"], keys.key_hash(self.lead.signer.public))
        old_serial = self.lead.signer.statement("alice-web", 6, self.later(), [], key_serial=1)
        refusal = self.refusal(self.s.put_statement, old_serial)            # signed as before the removal
        self.assertEqual((refusal.reason, refusal.detail), ("key_serial_mismatch", {"key_serial_remembered": 3}))
        back = self.lead.signer.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98", account="alice")],
                                          key_serial=3)
        self.assertTrue(self.s.put_statement(back))
        self.assertEqual(board(self.s)["alice-web"]["key_serial"], 3)
        self.assertGreater(self.s.cursor, cursor)

    def test_another_key_with_a_higher_serial_does_as_well(self):
        new = self.lead.new_key()
        self.assertEqual(new.key_serial, 3)
        self.assertTrue(self.s.put_key(new))
        self.assertTrue(self.s.put_statement(self.lead.statement(self.later(), [])))
        self.assertIn("alice-web", board(self.s))

    def test_the_digest_gives_the_removals_serial_and_no_statement(self):
        """R5.40: `[key_serial, statement_serial]`, with the serial of the removal and 0."""
        self.assertEqual(self.s.repair_request(GROUP).digest, {"alice-web": (2, 0)})

    def test_the_gossip_view_holds_the_removal_and_no_statement(self):
        """R5.36: `key_entries` holds the removal, with null for its key."""
        view = self.s.gossip_view(GROUP, "alice-web").to_json()["group"]
        self.assertEqual(view["key_entries"], [self.removal.to_json()])
        self.assertIsNone(view["key_entries"][0]["signed"]["public_key"])
        self.assertEqual(view["lead_agent_statements"], [])
        self.assertEqual(view["lead_agent_digest"], {"alice-web": [2, 0]})

    def test_the_board_has_no_place_for_a_lead_agent_with_no_key(self):
        self.assertEqual(self.s.picture(GROUP)["groups"], [{"name": "default", "lead_agents": []}])


class ByGossipTest(Removing):
    """R4.23, R5.40, R5.41: a removal is carried in `key_entries` and taken with a higher serial."""

    def test_a_removal_from_gossip_is_taken_drops_the_statement_and_is_pushed_on(self):
        self.on_the_board()
        cursor, events = self.s.cursor, len(self.s.events)
        removal = self.lead.removal()
        self.assertEqual(self.s.take_push(message(entries=[removal]), SOURCE), 1)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), board(self.s)), (removal, {}))
        self.assertGreater(self.s.cursor, cursor)
        self.assertEqual([(e.kind, e.source, e.key_entry) for e in self.s.events[events:]], [(KEY, SOURCE, removal)])

    def test_the_first_thing_a_grange_hears_of_a_lead_agent_may_be_its_removal(self):
        removal = self.boss.removal("alice-web", key_serial=2)
        self.assertEqual(self.s.take_push(message(entries=[removal]), SOURCE), 1)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)

    def test_one_with_the_serial_of_the_entry_remembered_is_passed_over(self):
        """From gossip an entry is taken for a higher serial alone (R4.14), and so is a removal."""
        self.on_the_board()
        before = self.kept()
        for serial in (1,):
            self.assertEqual(self.s.take_push(message(entries=[self.boss.removal("alice-web", key_serial=serial)]),
                                              SOURCE), 0)
        self.assertEqual(self.kept(), before)

    def test_a_removal_that_is_not_signed_by_the_super_user_refuses_the_whole_message(self):
        """R5.41: 403, counted as `rejected.key`, and nothing in it merged."""
        self.on_the_board()
        other = Lead(self.boss, "bob-docs")
        before = self.kept()
        refusal = self.refusal(self.s.take_push, message(entries=[other.entry,
                                                                  self.outsider.removal("alice-web", key_serial=2)]),
                               SOURCE)
        self.assertEqual((refusal.status, refusal.counter), (403, "key"))
        self.assertEqual(self.kept(), before)
        self.assertIsNone(self.s.key_entry(GROUP, "bob-docs"))

    def test_a_removal_and_a_statement_of_its_lead_agent_in_one_message(self):
        """The removal is taken first, so the statement has no key to be checked against and is passed over."""
        self.s.put_key(self.lead.entry)
        removal = self.lead.removal()
        stmt = self.lead.statement(self.later(), [])
        self.assertEqual(self.s.take_push(message(entries=[removal], statements=[stmt]), SOURCE), 1)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), board(self.s)), (removal, {}))

    def test_repair_brings_a_removal_to_a_grange_that_lacks_it(self):
        """R5.40: to one that remembers the entry it removes, and to one that remembers nothing."""
        self.on_the_board()
        removal = self.lead.removal()
        self.s.remove_key(removal)
        behind = make_store("bob", groups=self.groups)                      # it missed the removal
        behind.put_key(self.lead.entry)
        behind.put_statement(self.lead.signer.statement("alice-web", 9, self.later(), [], key_serial=1))
        self.assertIn("alice-web", board(behind))
        answer = self.s.answer_repair(behind.repair_request(GROUP), source="bob")
        self.assertEqual(answer.key_entries, (removal,))
        repair(behind, self.s)
        self.assertEqual((behind.key_entry(GROUP, "alice-web"), board(behind)), (removal, {}))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)     # and what it pushed back changed nothing
        fresh = make_store("carol", groups=self.groups)                     # it has just started
        repair(fresh, self.s)
        self.assertEqual(fresh.key_entry(GROUP, "alice-web"), removal)

    def test_repair_takes_a_removal_from_a_grange_that_has_it_to_one_that_asks_it(self):
        """The requester pushes what the answer's digest shows the answerer to lack (R5.40)."""
        self.on_the_board()
        ahead = make_store("bob", groups=self.groups)
        removal = self.lead.removal()
        ahead.remove_key(removal)
        repair(ahead, self.s)                                               # the one with the removal asks
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), board(self.s)), (removal, {}))

    def test_a_grange_that_has_just_started_takes_the_removed_entry_until_repair_brings_the_removal(self):
        """R9.17: it remembers nothing, so the older entry is the first it hears; its first repair drops it."""
        self.on_the_board()
        removal = self.lead.removal()
        self.s.remove_key(removal)
        fresh = make_store("erin", groups=self.groups)
        old = self.lead.signer.statement("alice-web", 3, self.later(), [agent("acme-web-pr-98", account="alice")],
                                         key_serial=1)
        fresh.take_push(message(entries=[self.lead.entry], statements=[old]), SOURCE)
        self.assertIn("alice-web", board(fresh))
        repair(fresh, self.s)
        self.assertEqual((fresh.key_entry(GROUP, "alice-web"), board(fresh)), (removal, {}))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), removal)     # what it pushed on was passed over

    def test_when_no_grange_remembers_the_removal_the_removed_entry_is_taken_again(self):
        """R9.17: what a removal does not survive. The super user sends the removal again, as an entry is put
        again (R5.31)."""
        removal = self.lead.removal()
        restarted = make_store("djp3", groups=self.groups)                  # every grange has restarted since
        self.assertTrue(restarted.put_key(self.lead.entry))
        self.assertTrue(restarted.put_statement(self.lead.statement(restarted.now_ms() + 300_000, [])))
        self.assertIn("alice-web", board(restarted))
        self.assertTrue(restarted.remove_key(removal))                      # the removal, from the file the tool left
        self.assertEqual(board(restarted), {})


class ReadOnlyRemovalTest(Removing):
    """R4.24: a removal of a read-only agent's key is a removal in everything, with the differences that
    rule gives: the names are apart, there is no statement to drop, it is carried with its serial in
    `read_only_agent_digest`, and read-only agents have a cap of their own."""

    def setUp(self):
        super().setUp()
        self.s.put_key(self.reader.entry)

    def entry(self, reader: str = "alice-frolic"):
        return self.s.key_entry(GROUP, reader, READ_ONLY)

    def test_it_takes_the_key_away_and_moves_no_cursor(self):
        """There is no statement, so taking it drops nothing; it is pushed on as a lead agent's is."""
        self.on_the_board()                                                 # a lead agent, with a statement held
        self.assertEqual(self.check(self.reader), self.reader.caller)       # its key signs a call
        cursor, events, shown = self.s.cursor, len(self.s.events), self.s.picture()
        removal = self.reader.removal()
        self.assertEqual((removal.key_serial, removal.kind, removal.public_key), (2, READ_ONLY, None))
        self.assertTrue(self.s.remove_key(removal))
        self.assertEqual(self.entry(), removal)                             # remembered as its newest entry
        self.assertEqual((self.s.cursor, self.s.picture()), (cursor, shown))
        self.assertEqual([(e.kind, e.group, e.source, e.key_entry) for e in self.s.events[events:]],
                         [(KEY, GROUP, None, removal)])

    def test_the_mesh_lists_it_with_the_removals_serial_and_no_key_hash(self):
        """The table of 5.5: `public_key_hash` is `null` when the entry is a removal."""
        self.assertEqual(self.reader_row(), {"read_only_agent": "alice-frolic", "key_serial": 1,
                                             "public_key_hash": keys.key_hash(self.reader.signer.public)})
        self.s.remove_key(self.reader.removal())
        self.assertEqual(self.reader_row(), {"read_only_agent": "alice-frolic", "key_serial": 2,
                                             "public_key_hash": None})

    def test_from_then_on_its_calls_are_refused(self):
        """R4.24, R5.46: 401 `key_removed`, with the removal's serial, whatever the call asks."""
        self.s.remove_key(self.reader.removal())
        for method, target in (("GET", "/v1/agents"), ("GET", "/v1/mesh"), ("POST", "/v1/tailnet/ping?peer=alice"),
                               ("GET", "/health")):
            refusal = self.refusal(self.check, self.reader, method, target)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (401, "key_removed", {"key_serial_remembered": 2}), target)

    def test_the_names_are_apart(self):
        """An entry of one kind never replaces, removes, or outranks an entry of the other: a removal
        of the read-only agent `alice-web` leaves the lead agent `alice-web` its key, and the other way."""
        held = self.on_the_board()
        namesake = Reader(self.boss, "alice-web", key_serial=5)
        self.s.put_key(namesake.entry)
        self.assertTrue(self.s.remove_key(namesake.removal()))              # serial 6, among the read-only agents
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.s.statement(GROUP, "alice-web")),
                         (self.lead.entry, held))
        self.assertEqual(self.check(self.lead), self.lead.caller)
        self.assertEqual(self.refusal(self.check, namesake).reason, "key_removed")
        self.assertTrue(self.s.remove_key(self.lead.removal()))             # serial 2, among the lead agents
        self.assertEqual(self.s.key_entry(GROUP, "alice-web", READ_ONLY).key_serial, 6)
        self.assertEqual((self.row()["key_serial"], self.reader_row("alice-web")["key_serial"]), (2, 6))
        lead_of_that_name = Lead(self.boss, "alice-frolic")
        self.assertTrue(self.s.remove_key(lead_of_that_name.removal()))     # no lead agent's entry: taken as one
        self.assertEqual(self.entry(), self.reader.entry)                   # and the read-only agent keeps its key
        self.assertEqual(self.check(self.reader), self.reader.caller)

    def test_a_grange_that_remembers_nothing_for_the_read_only_agent_takes_it_too(self):
        removal = self.boss.read_only_removal("alice-grange-viz", key_serial=4)
        self.assertTrue(self.s.remove_key(removal))
        self.assertEqual(self.entry("alice-grange-viz"), removal)
        refusal = self.refusal(self.s.put_key, self.boss.read_only_entry("alice-grange-viz", key_serial=3))
        self.assertEqual((refusal.status, refusal.reason), (409, "key_serial_lower"))

    def test_the_removal_already_remembered_changes_nothing_and_is_pushed_again(self):
        removal = self.reader.removal()
        self.s.remove_key(removal)
        events, rows = len(self.s.events), self.s.mesh_view(GROUP)["read_only_agents"]
        self.assertFalse(self.s.remove_key(removal))
        self.assertEqual(self.s.mesh_view(GROUP)["read_only_agents"], rows)
        self.assertEqual([(e.kind, e.key_entry) for e in self.s.events[events:]], [(KEY, removal)])

    def test_a_serial_that_is_not_higher_is_refused(self):
        """R5.43, held against what is remembered for that read-only agent."""
        self.s.put_key(self.reader.new_key())                               # serial 2
        before = self.kept()
        for serial in (2, 1):
            refusal = self.refusal(self.s.remove_key, self.boss.read_only_removal("alice-frolic", key_serial=serial))
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "key_serial_not_higher", {"key_serial_remembered": 2}), serial)
        self.assertEqual(self.kept(), before)

    def test_a_removal_the_super_user_did_not_sign_is_refused(self):
        before = self.kept()
        for signer in (self.outsider, self.second):
            refusal = self.refusal(self.s.remove_key, signer.read_only_removal("alice-frolic"))
            self.assertEqual((refusal.status, refusal.reason), (403, "signature_invalid"))
        as_a_leads = self.boss.removal("alice-frolic", key_serial=2).to_json()     # signed as a lead agent's,
        as_a_leads["signed"]["read_only_agent"] = as_a_leads["signed"].pop("lead_agent")    # and renamed
        refusal = self.refusal(self.s.remove_key, parse_key_entry(as_a_leads))
        self.assertEqual((refusal.status, refusal.reason), (403, "signature_invalid"))
        self.assertEqual(self.kept(), before)

    def test_read_only_agents_have_a_cap_of_their_own(self):
        """R5.17, R4.24: a removal for a read-only agent not yet remembered is one more, lead agents
        do not count toward it, and the refusal has its own code and field (R5.42)."""
        with mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 2), mock.patch("grange.state.MAX_LEAD_AGENTS", 1):
            self.s.put_key(self.lead.entry)                                 # the one lead agent there is room for
            self.assertTrue(self.s.remove_key(self.boss.read_only_removal("alice-grange-viz", key_serial=4)))
            refusal = self.refusal(self.s.remove_key, self.boss.read_only_removal("bob-frolic", key_serial=1))
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "too_many_read_only_agents", {"read_only_agents_remembered": 2}))
            self.assertTrue(self.s.remove_key(self.reader.removal()))       # one it remembers has room
            refusal = self.refusal(self.s.remove_key, self.boss.removal("bob-docs"))
            self.assertEqual((refusal.reason, refusal.detail), ("too_many_lead_agents", {"lead_agents_remembered": 1}))

    def test_an_entry_with_a_higher_serial_gives_it_a_key_again(self):
        """R4.23 as R4.24 has it hold for a read-only agent: nothing is banned, and an entry with
        the removal's own serial does not take its place."""
        removal = self.reader.removal()
        self.s.remove_key(removal)
        tied = self.boss.read_only_entry("alice-frolic", public_key=self.reader.signer.public, key_serial=2)
        refusal = self.refusal(self.s.put_key, tied)
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (409, "key_serial_not_higher", {"key_serial_remembered": 2}))
        refusal = self.refusal(self.s.put_key, self.reader.entry)           # the entry that was removed
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (409, "key_serial_lower", {"key_serial_remembered": 2}))
        self.assertEqual(self.s.take_push(message(entries=[tied, self.reader.entry]), SOURCE), 0)
        self.assertEqual(self.entry(), removal)
        again = self.reader.new_key()
        self.assertEqual(again.key_serial, 3)
        self.assertTrue(self.s.put_key(again))
        self.assertEqual(self.check(self.reader), calls.Caller(GROUP, READ_ONLY, "alice-frolic", 3))
        self.assertEqual(self.reader_row()["public_key_hash"], keys.key_hash(self.reader.signer.public))

    def test_gossip_carries_it_in_key_entries_with_its_serial_in_the_digest_of_read_only_agents(self):
        """R4.24, R5.40: taken from a push with a higher serial and pushed on; repair brings it to a
        grange that lacks it, so that the removal reaches them all."""
        behind = make_store("bob", groups=self.groups)
        behind.put_key(self.reader.entry)
        removal = self.reader.removal()
        events = len(self.s.events)
        self.assertEqual(self.s.take_push(message(entries=[removal]), SOURCE), 1)
        self.assertEqual(self.entry(), removal)
        self.assertEqual([(e.kind, e.source, e.key_entry) for e in self.s.events[events:]], [(KEY, SOURCE, removal)])
        request = self.s.repair_request(GROUP)
        self.assertEqual((request.read_only_digest, request.digest), ({"alice-frolic": 2}, {}))
        self.assertEqual(request.to_json()["group"]["read_only_agent_digest"], {"alice-frolic": 2})
        self.assertEqual(self.s.take_push(message(entries=[self.reader.entry, removal]), SOURCE), 0)   # not newer
        answer = self.s.answer_repair(behind.repair_request(GROUP), source="bob")
        self.assertEqual(answer.key_entries, (removal,))
        repair(behind, self.s)
        self.assertEqual(behind.key_entry(GROUP, "alice-frolic", READ_ONLY), removal)
        fresh = make_store("carol", groups=self.groups)                     # it has just started
        repair(fresh, self.s)
        self.assertEqual(fresh.key_entry(GROUP, "alice-frolic", READ_ONLY), removal)
        self.assertIsNone(fresh.key_entry(GROUP, "alice-frolic"))

    def test_a_removal_that_is_not_signed_by_the_super_user_refuses_the_whole_message(self):
        """R5.41: 403, counted as `rejected.key`, and nothing in it merged."""
        other = Reader(self.boss, "alice-grange-viz")
        before = self.kept()
        refusal = self.refusal(self.s.take_push,
                               message(entries=[other.entry, self.outsider.read_only_removal("alice-frolic")]), SOURCE)
        self.assertEqual((refusal.status, refusal.counter), (403, "key"))
        self.assertEqual(self.kept(), before)
        self.assertIsNone(self.entry("alice-grange-viz"))

    def test_the_gossip_view_holds_the_removal_and_no_statement(self):
        """R5.36: with `read_only_agent=<id>`, `key_entries` holds the removal this grange remembers."""
        removal = self.reader.removal()
        self.s.remove_key(removal)
        view = self.s.gossip_view(GROUP, "alice-frolic", READ_ONLY).to_json()["group"]
        self.assertEqual((view["key_entries"], view["lead_agent_statements"]), ([removal.to_json()], []))
        self.assertIsNone(view["key_entries"][0]["signed"]["public_key"])
        self.assertEqual(view["read_only_agent_digest"], {"alice-frolic": 2})
        self.assertEqual(self.s.gossip_view(GROUP, "alice-frolic").to_json()["group"]["key_entries"], [])


# --------------------------------------------------------------------------- through LocalApp

class LocalRemovalTest(Removing, Refusals):
    """`DELETE /v1/key` as LocalApp answers it (R5.43) to a caller whose signature has checked, with each
    refusal held to the tables of R5.42. Don is the super user of `default`."""

    def setUp(self):
        super().setUp()
        self.app = LocalApp(self.s, Stats(self.s.clock), dict(BUILD), tls_public_key_hash=TLS_HASH)
        self.don = superuser(GROUP)

    def answer(self, route, value, caller) -> tuple:
        """(status, body) as LocalApp answers what is sent: the body is None when it is taken, and the
        refusal of R5.42 otherwise. A body that is not well formed raises, and the route answers that 400
        with the code `malformed`, which the tests over HTTP look at; here it gives its status and words."""
        try:
            return route(value.to_json() if hasattr(value, "to_json") else value, caller or self.don)
        except ValidationError as e:
            return e.status, {"error": e.message}

    def remove_key(self, value, caller=None) -> tuple:
        return self.answer(self.app.remove_key, value, caller)

    def put_key(self, value, caller=None) -> tuple:
        return self.answer(self.app.put_key, value, caller)

    def put_statement(self, value, caller=None) -> tuple:
        return self.answer(self.app.put_statement, value, caller)

    def known(self, *agents) -> None:
        """This grange remembers the key entry of each: the lead agent of these tests when none is named."""
        for one in agents or (self.lead,):
            self.assertEqual(self.put_key(one.entry), (204, None))

    def statement(self, lead=None):
        return (lead or self.lead).statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])

    def test_a_removal_the_super_user_sends_is_204_and_the_lead_agent_leaves_the_board(self):
        self.known()
        self.assertEqual(self.put_statement(self.statement(), self.lead.caller), (204, None))
        self.assertIn("alice-web", board(self.s))
        self.assertEqual(self.remove_key(self.lead.removal()), (204, None))
        self.assertEqual(board(self.s), {})
        self.assertEqual(self.app.mesh("default")["lead_agents"],
                         [{"lead_agent": "alice-web", "key_serial": 2, "public_key_hash": None,
                           "statement_serial": 0, "expires_at": None, "agents": None}])
        self.assertTrue([line for line in self.s.log if "alice-web" in line and "removed" in line
                         and "serial 2" in line], self.s.log)

    def test_the_same_removal_again_is_204_and_says_nothing_in_the_log(self):
        self.known()
        removal = self.lead.removal()
        self.assertEqual(self.remove_key(removal), (204, None))
        logged = len(self.s.log)
        self.assertEqual(self.remove_key(removal), (204, None))
        self.assertEqual(len(self.s.log), logged)

    def test_the_super_users_key_alone_removes_a_key(self):
        """R5.47: a lead agent's key, the removed agent's own included, and a read-only agent's are
        refused with 403 `key_kind_not_allowed`, and the refusal names the kind that may. What the key
        may do is looked at before what the route was given (R5.46), so the body does not matter."""
        other = Lead(self.boss, "bob-docs")
        self.known(self.lead, other, self.reader)
        self.put_statement(self.statement(), self.lead.caller)
        before = self.kept()
        for removal in (self.lead.removal(), self.reader.removal(), self.outsider.removal("alice-web"), {}, None):
            for caller in (self.lead.caller, other.caller, self.reader.caller):
                self.assert_refusal(self.remove_key(removal, caller), 403, "key_kind_not_allowed",
                                    signer_kind=caller.kind, signer_kinds_allowed=["superuser"])
        self.assertEqual(self.kept(), before)
        self.assertEqual(self.remove_key(self.boss.removal("alice-web", key_serial=4)), (204, None))

    def test_a_removal_for_another_group_than_the_calls_is_403(self):
        """R5.43, R5.47: `not_the_signers_group`, with the call's own group and no other (R5.42),
        whether this grange carries the group named or not, and before the removal's signature is
        checked. Each group has its own super user (R5.39): the super user of `staging` removes
        nothing in `default`."""
        self.known()
        staged = Lead(self.second, "alice-web", group="staging")
        self.assertEqual(self.put_key(staged.entry, superuser("staging")), (204, None))
        before = self.kept()
        said = [self.assert_refusal(self.remove_key(removal), 403, "not_the_signers_group", group="default")
                for removal in (staged.removal(), self.boss.removal("alice-web", group="staging"),
                                self.boss.removal("alice-web", group="other"),
                                self.outsider.removal("alice-web", group="scratch"))]
        self.assertEqual(said, said[:1] * 4)
        self.assert_refusal(self.remove_key(self.lead.removal(), superuser("staging")),
                            403, "not_the_signers_group", group="staging")
        self.assert_refusal(self.remove_key(self.second.removal("alice-web", key_serial=5)), 403, "signature_invalid")
        self.assertEqual(self.kept(), before)
        self.assertEqual(self.remove_key(self.second.removal("alice-web", group="staging", key_serial=9),
                                         superuser("staging")), (204, None))    # and its own removes nothing here
        self.assertIsNotNone(self.row()["public_key_hash"])
        self.assertIsNone(self.row(group="staging")["public_key_hash"])

    def test_a_statement_of_a_removed_lead_agent_is_refused_with_its_own_code(self):
        """R5.1, R5.42: 409 `key_removed`, with the removal's serial, when the group's super user,
        whose key puts any statement of the group, puts it; the removed key itself signs no call
        (R5.46), which the tests over HTTP show."""
        self.known()
        self.assertEqual(self.remove_key(self.lead.removal()), (204, None))
        for key_serial in (1, 2, 3):
            stmt = self.lead.signer.statement("alice-web", 6, self.later(), [], key_serial=key_serial)
            self.assert_refusal(self.put_statement(stmt), 409, "key_removed", key_serial_remembered=2)
        status, body = self.put_statement(Lead(self.boss, "bob-docs").statement(self.later(), []))
        self.assertEqual((status, body["refusal_reason"]), (409, "no_key_entry"))       # so the two are told apart

    def test_the_checks_of_the_route_come_in_the_order_of_r5_43(self):
        """Well formed, with null for its key, or 400; of the call's group, or 403; verified, or 403; a
        higher serial, or 409; room under the cap, or 409. Each refusal names the first that failed."""
        self.known(Lead(self.boss, "alice-web", key_serial=3))
        entry_elsewhere = self.outsider.entry("alice-web", group="staging", key_serial=1)
        self.assertEqual(self.remove_key(entry_elsewhere)[0], 400)                      # a key, and all else wrong
        self.assert_refusal(self.remove_key(self.outsider.removal("alice-web", group="staging", key_serial=1)),
                            403, "not_the_signers_group", group="default")              # then the group
        self.assert_refusal(self.remove_key(self.outsider.removal("alice-web", key_serial=1)),
                            403, "signature_invalid")                                   # then the signature
        for serial in (3, 2):
            self.assert_refusal(self.remove_key(self.boss.removal("alice-web", key_serial=serial)),
                                409, "key_serial_not_higher", key_serial_remembered=3)  # then the serial
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 1):
            self.assert_refusal(self.remove_key(self.outsider.removal("bob-docs")), 403, "signature_invalid")
            self.assert_refusal(self.remove_key(self.boss.removal("bob-docs")),
                                409, "too_many_lead_agents", lead_agents_remembered=1)  # and then the cap
            self.assertEqual(self.remove_key(self.boss.removal("alice-web", key_serial=4)), (204, None))

    def test_a_refusal_changes_nothing(self):
        self.known()
        self.put_statement(self.statement(), self.lead.caller)
        before = self.kept()
        for removal in (self.outsider.removal("alice-web"), self.boss.removal("alice-web", key_serial=1),
                        self.boss.removal("alice-web", group="other"), self.lead.entry, {}):
            self.assertNotEqual(self.remove_key(removal), (204, None))
        self.assertNotEqual(self.remove_key(self.boss.removal("alice-web", key_serial=8), self.lead.caller),
                            (204, None))
        self.assertEqual(self.kept(), before)

    def test_an_entry_with_a_key_is_not_a_removal_and_a_removal_is_not_put(self):
        """R5.29, R5.43: 400 either way, before any other check, and the words name the other route."""
        status, body = self.remove_key(self.outsider.entry("alice-web", group="other"))
        self.assertEqual(status, 400)
        self.assertIn("PUT /v1/key", body["error"])
        status, body = self.put_key(self.outsider.removal("alice-web", group="other"))
        self.assertEqual(status, 400)
        self.assertIn("DELETE /v1/key", body["error"])
        for wrong in (self.boss.read_only_entry("alice-frolic"), self.boss.entry("alice-web")):
            self.assertEqual(self.remove_key(wrong)[0], 400)
        self.assertEqual(self.put_key(self.boss.read_only_removal("alice-frolic"))[0], 400)
        mesh = self.app.mesh("default")
        self.assertEqual((mesh["lead_agents"], mesh["read_only_agents"]), ([], []))

    def test_a_body_that_is_no_entry_at_all_is_400(self):
        nameless = self.boss.removal("alice-web").to_json()
        del nameless["signed"]["lead_agent"]
        two_names = self.boss.removal("alice-web").to_json()
        two_names["signed"]["read_only_agent"] = "alice-web"
        for body in (None, [], {}, {"signed": {}, "sig": ""}, {"lead_agent": "alice-web"}, nameless, two_names):
            self.assertEqual(self.remove_key(body)[0], 400, body)

    def test_a_read_only_agents_key_is_removed_in_the_same_way(self):
        """R5.43, R4.24: the body is a removal of a lead agent's key or of a read-only agent's. No
        board changes and no cursor moves, and `/v1/mesh` lists it with `null` for the hash of its key."""
        self.known(self.lead, self.reader)
        self.put_statement(self.statement(), self.lead.caller)
        cursor, shown = self.s.cursor, board(self.s)
        self.assertEqual(self.remove_key(self.reader.removal()), (204, None))
        mesh = self.app.mesh("default")
        self.assertEqual(mesh["read_only_agents"], [{"read_only_agent": "alice-frolic", "key_serial": 2,
                                                     "public_key_hash": None}])
        self.assertEqual(mesh["lead_agents"][0]["public_key_hash"], keys.key_hash(self.lead.signer.public))
        self.assertEqual((self.s.cursor, board(self.s)), (cursor, shown))
        self.assertTrue([line for line in self.s.log if "alice-frolic" in line and "removed" in line
                         and "serial 2" in line], self.s.log)
        view = self.app.gossip("read_only_agent=alice-frolic", self.don)["group"]
        self.assertEqual((view["key_entries"][0]["signed"]["public_key"], view["lead_agent_statements"]), (None, []))

    def test_each_refusal_of_a_read_only_agents_removal(self):
        """The same checks in the same order, held against what is remembered for that read-only
        agent and under the cap for read-only agents (R5.29, R5.43)."""
        self.known(Reader(self.boss, "alice-frolic", key_serial=3), Lead(self.boss, "alice-frolic", key_serial=9))
        self.assert_refusal(self.remove_key(self.boss.read_only_removal("alice-frolic", group="staging")),
                            403, "not_the_signers_group", group="default")
        self.assert_refusal(self.remove_key(self.outsider.read_only_removal("alice-frolic", key_serial=4)),
                            403, "signature_invalid")
        self.assert_refusal(self.remove_key(self.boss.read_only_removal("alice-frolic", key_serial=3)),
                            409, "key_serial_not_higher", key_serial_remembered=3)      # its own serials, not 9
        with mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 1):
            self.assert_refusal(self.remove_key(self.boss.read_only_removal("alice-grange-viz")),
                                409, "too_many_read_only_agents", read_only_agents_remembered=1)
            self.assertEqual(self.remove_key(self.boss.removal("bob-docs")), (204, None))   # a lead agent has room
        for caller in (self.lead.caller, self.reader.caller):
            self.assert_refusal(self.remove_key(self.boss.read_only_removal("alice-frolic", key_serial=4), caller),
                                403, "key_kind_not_allowed", signer_kind=caller.kind,
                                signer_kinds_allowed=["superuser"])
        self.assertEqual(self.remove_key(self.boss.read_only_removal("alice-frolic", key_serial=4)), (204, None))
        self.assertEqual(self.row("alice-frolic")["key_serial"], 9)         # the lead agent of that name keeps its key


# --------------------------------------------------------------------------------- over HTTP

@needs_openssl
class HttpRemovalTest(Refusals, unittest.TestCase):
    """`DELETE /v1/key` on an in-process server, on a clock the test moves: each call signed (5.7), and
    the JSON that comes over the wire (R5.42, R5.43). Don is the super user of `default`; `staging` has
    another, and `scratch` none."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                               "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        self.app = LocalApp(self.store, Stats(self.clock), dict(BUILD), fresh_cfg, self.fresh_state,
                            tls_public_key_hash=TLS_HASH)
        self.server = Server(("127.0.0.1", 0), make_handler(self.app))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.lead = Lead(self.boss, "alice-web")
        self.reader = Reader(self.boss, "alice-frolic")
        self.don = (self.boss, superuser(GROUP))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def later(self, seconds: float = 300) -> int:
        return self.store.now_ms() + int(seconds * 1000)

    def call(self, method: str, target: str, body=None, raw: bytes = None, by=None, signed: bool = True) -> tuple:
        """One call: (status, the JSON answered or None). It is signed with Don's super user key, or
        with the key of `by`, a lead agent, a read-only agent, or a pair of a Signer and a Caller; with
        `signed` false it carries no signature. `body` is sent as JSON, and `raw` as it is."""
        if raw is None and body is not None:
            raw = encode_json(body.to_json() if hasattr(body, "to_json") else body)
        signer, caller = (by.signer, by.caller) if hasattr(by, "caller") else by or self.don
        if not signed:
            signer, caller = None, None
        status, answer, headers = signed_call(self.port, method, target, signer, caller, self.store.now_ms(), raw)
        self.assertEqual(status == 401, headers.get("WWW-Authenticate") == "Grange-Signature", headers)   # R5.46
        return status, answer

    def remove(self, body=None, raw: bytes = None, by=None, signed: bool = True) -> tuple:
        return self.call("DELETE", "/v1/key", body, raw, by, signed)

    def put_key(self, entry, by=None) -> tuple:
        return self.call("PUT", "/v1/key", entry, by=by)

    def put_statement(self, statement, by=None) -> tuple:
        return self.call("PUT", "/v1/statement", statement, by=by)

    def declared(self, method: str, length: int) -> tuple:
        """The answer to a request that declares `length` bytes and sends none of them, and no signature."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, "/v1/key")
            conn.putheader("Content-Length", str(length))
            conn.endheaders()
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)

    def mesh(self, by=None) -> dict:
        status, mesh = self.call("GET", "/v1/mesh", by=by)
        self.assertEqual(status, 200, mesh)
        return mesh

    def kept(self) -> tuple:
        views = [self.store.mesh_view(name) for name in self.store.cfg.group_names]
        return (self.store.picture(), [view["lead_agents"] for view in views],
                [view["read_only_agents"] for view in views], self.store.cursor, list(self.store.events))

    def test_a_removal_is_taken_and_the_lead_agent_is_off_the_board(self):
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        stmt = self.lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        self.assertEqual(self.put_statement(stmt, self.lead), (204, None))
        self.assertEqual(len(self.call("GET", "/v1/agents")[1]["groups"][0]["lead_agents"]), 1)
        self.assertEqual(self.remove(self.lead.removal()), (204, None))
        status, picture = self.call("GET", "/v1/agents")
        self.assertEqual((status, picture["groups"]), (200, [{"name": "default", "lead_agents": []}]))
        row = self.mesh()["lead_agents"][0]
        self.assertEqual((row["lead_agent"], row["key_serial"], row["public_key_hash"]), ("alice-web", 2, None))
        status, view = self.call("GET", "/v1/mesh/gossip?lead_agent=alice-web&group=default")
        self.assertEqual(status, 200)
        self.assertEqual(view["proto"], 5)
        self.assertIsNone(view["group"]["key_entries"][0]["signed"]["public_key"])
        self.assertEqual(view["group"]["lead_agent_statements"], [])

    def test_the_example_of_r4_23(self):
        """`alice-web` has an entry with serial 1, and her machine is lost. Each answer the example
        gives, on one grange."""
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        stmt = self.lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        self.assertEqual(self.put_statement(stmt, self.lead), (204, None))
        lost = (self.lead.signer, self.lead.caller)                 # the old key, with whoever has the machine
        removal = self.lead.removal()                               # Don signs a removal with serial 2
        self.assertEqual(self.remove(removal), (204, None))         # and sends it to his own grange
        self.assertEqual(self.call("GET", "/v1/agents")[1]["groups"], [{"name": "default", "lead_agents": []}])
        row = self.mesh()["lead_agents"][0]
        self.assertEqual((row["lead_agent"], row["key_serial"], row["public_key_hash"]), ("alice-web", 2, None))
        before = self.kept()
        # a statement signed with the old key, in a call signed with it: before the statement is looked at
        late = self.lead.statement(self.later(), [])
        self.assert_refusal(self.put_statement(late, lost), 401, "key_removed", key_serial_remembered=2)
        self.assert_refusal(self.call("PUT", "/v1/statement", raw=b"{", by=lost),
                            401, "key_removed", key_serial_remembered=2)
        # the entry of serial 1 again: 401 as well, since the call is signed with a removed key
        self.assert_refusal(self.put_key(self.lead.entry, lost), 401, "key_removed", key_serial_remembered=2)
        # sent in a gossip message, both are passed over
        self.assertEqual(self.store.take_push(message(entries=[self.lead.entry], statements=[late]), SOURCE), 0)
        # an entry for a key with serial 2, the removal's own, in a call the super user signs
        tied = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=2)
        self.assert_refusal(self.put_key(tied), 409, "key_serial_not_higher", key_serial_remembered=2)
        self.assertEqual(self.kept(), before)
        # a week later Don makes her a new key, which has serial 3, and her lead agent is back on the board
        self.clock.advance(7 * 24 * 3600)
        new = self.lead.new_key()
        self.assertEqual(new.key_serial, 3)
        self.assertEqual(self.put_key(new), (204, None))
        back = self.lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        self.assertEqual((back.key_serial, self.put_statement(back, self.lead)), (3, (204, None)))
        (shown,) = self.call("GET", "/v1/agents")[1]["groups"][0]["lead_agents"]
        self.assertEqual((shown["lead_agent"], shown["key_serial"], shown["key"]), ("alice-web", 3, new.to_json()))
        self.assert_refusal(self.put_statement(late, lost), 401, "key_serial_mismatch", key_serial_remembered=3)

    def test_each_refusal_of_the_route_in_the_order_of_r5_43(self):
        """Every row of the table of what was put that a removal can meet, and the row of R5.47 for
        its group, each with its status, its code, and its fields, and none of a statement's alone."""
        seen = set()

        def refused(answer, status, code, **fields):
            self.assert_refusal(answer, status, code, **fields)
            seen.add(code)

        refused(self.remove(raw=b" " * 8193), 413, "body_too_large")        # over the 8 KiB of the route
        refused(self.remove(raw=b"{"), 400, "malformed")
        refused(self.remove({"signed": {}, "sig": ""}), 400, "malformed")
        refused(self.remove(self.lead.entry), 400, "malformed")             # an entry with a key
        refused(self.remove(self.second.removal("alice-web", group="staging")),
                403, "not_the_signers_group", group="default")
        refused(self.remove(self.boss.removal("alice-web", group="other")),
                403, "not_the_signers_group", group="default")
        refused(self.remove(self.outsider.removal("alice-web")), 403, "signature_invalid")
        self.assertEqual(self.put_key(self.boss.entry("alice-web", key_serial=7)), (204, None))
        refused(self.remove(self.boss.removal("alice-web", key_serial=7)),
                409, "key_serial_not_higher", key_serial_remembered=7)
        self.assertEqual(self.put_key(self.reader.entry), (204, None))
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 1), mock.patch("grange.state.MAX_READ_ONLY_AGENTS", 1):
            refused(self.remove(self.boss.removal("bob-docs")), 409, "too_many_lead_agents", lead_agents_remembered=1)
            refused(self.remove(self.boss.read_only_removal("alice-grange-viz")),
                    409, "too_many_read_only_agents", read_only_agents_remembered=1)
        self.assertEqual(seen, set(OF_THE_REMOVAL) | {"not_the_signers_group"})
        self.assertEqual(self.remove(self.boss.removal("alice-web", key_serial=8)), (204, None))

    def test_an_earlier_check_that_fails_is_the_one_the_refusal_names(self):
        """R5.42, R5.43: the size, then well formed, then the group, then the signature."""
        entry_elsewhere = encode_json(self.outsider.entry("alice-web", group="staging").to_json())
        self.assert_refusal(self.remove(raw=entry_elsewhere + b" " * 4096), 413, "body_too_large")
        self.assert_refusal(self.remove(raw=entry_elsewhere), 400, "malformed")
        self.assert_refusal(self.remove(self.outsider.removal("alice-web", group="staging")),
                            403, "not_the_signers_group", group="default")
        self.assertEqual(self.put_key(self.boss.entry("alice-web", key_serial=7)), (204, None))
        self.assert_refusal(self.remove(self.outsider.removal("alice-web", key_serial=7)), 403, "signature_invalid")

    def test_the_super_users_key_alone_removes_a_key(self):
        """R5.47, R5.42: 403 `key_kind_not_allowed`, with the kind that signed and the kinds that may,
        whatever the body; and a call with no signature is 401 (R5.46). Nothing changes."""
        other = Lead(self.boss, "bob-docs")
        for one in (self.lead, other, self.reader):
            self.assertEqual(self.put_key(one.entry), (204, None))
        before = self.kept()
        removals = (self.lead.removal(), self.reader.removal(), self.outsider.removal("alice-web", group="staging"))
        for removal in removals:
            for by, kind in ((self.lead, "lead_agent"), (other, "lead_agent"), (self.reader, "read_only_agent")):
                self.assert_refusal(self.remove(removal, by=by), 403, "key_kind_not_allowed",
                                    signer_kind=kind, signer_kinds_allowed=["superuser"])
            self.assert_refusal(self.remove(removal, signed=False), 401, "call_not_signed")
            self.assert_refusal(self.remove(removal, by=(self.outsider, superuser(GROUP))), 401, "signature_invalid")
        self.assert_refusal(self.remove(raw=b"{", by=self.lead), 403, "key_kind_not_allowed",
                            signer_kind="lead_agent", signer_kinds_allowed=["superuser"])
        self.assert_refusal(self.remove(raw=b" " * 8193, by=self.reader), 403, "key_kind_not_allowed",
                            signer_kind="read_only_agent", signer_kinds_allowed=["superuser"])
        self.assertEqual(self.kept(), before)

    def test_a_removal_for_a_group_this_grange_cannot_check_calls_for_gets_no_further_than_the_call(self):
        """R5.46, R5.42: the group is the call's, so one this grange does not carry, or carries with
        no super user key, is refused with 401 before the removal is looked at, where up to release
        1.2.0 the removal was refused with 409. The refusal names no group this grange carries."""
        cases = (("other", "group_not_carried"), ("scratch", "group_without_superuser_key"))
        for group, code in cases:
            removal = self.boss.removal("alice-web", group=group)
            body = self.assert_refusal(self.remove(removal, by=(self.boss, superuser(group))), 401, code)
            for carried in {"default", "staging", "scratch"} - {group}:
                self.assertNotIn(carried, json.dumps(body))
        answer = self.remove(self.second.removal("alice-web", group="staging"), by=(self.second, superuser("staging")))
        self.assertEqual(answer, (204, None))                               # a group it can check calls for
        self.assertEqual(self.mesh()["lead_agents"], [])                    # and `default` has nothing of it

    def test_a_key_with_the_serial_of_the_removal_is_409_key_serial_not_higher(self):
        """R5.29, R5.42, the example of R4.23: put after the removal, an entry for a key with the removal's
        serial is refused with its code and changes nothing; one with a higher serial is taken."""
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual(self.remove(self.lead.removal()), (204, None))
        tied = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=2)
        self.assert_refusal(self.put_key(tied), 409, "key_serial_not_higher", key_serial_remembered=2)
        row = self.mesh()["lead_agents"][0]
        self.assertEqual((row["key_serial"], row["public_key_hash"]), (2, None))
        higher = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=3)
        self.assertEqual(self.put_key(higher), (204, None))
        row = self.mesh()["lead_agents"][0]
        self.assertEqual((row["key_serial"], row["public_key_hash"]), (3, keys.key_hash(self.lead.signer.public)))

    def test_a_removal_put_with_put_is_malformed_and_names_the_route(self):
        """R5.29: 400, and the words name `DELETE /v1/key`."""
        for removal in (self.lead.removal(), self.reader.removal()):
            body = self.assert_refusal(self.put_key(removal), 400, "malformed")
            self.assertIn("DELETE /v1/key", body["error"])
        mesh = self.mesh()
        self.assertEqual((mesh["lead_agents"], mesh["read_only_agents"]), ([], []))

    def test_a_statement_after_the_removal(self):
        """R5.46: in a call signed with the removed key it is 401 `key_removed`, before the statement
        is looked at. R5.1: in a call the group's super user signs it is 409 `key_removed`, the route's
        own. R5.42: the status says which of the two failed."""
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual(self.remove(self.lead.removal()), (204, None))
        stmt = self.lead.statement(self.later(), [])
        self.assert_refusal(self.put_statement(stmt, self.lead), 401, "key_removed", key_serial_remembered=2)
        self.assert_refusal(self.put_statement({"signed": {}, "sig": ""}, self.lead),
                            401, "key_removed", key_serial_remembered=2)
        self.assert_refusal(self.put_statement(stmt), 409, "key_removed", key_serial_remembered=2)
        self.assert_refusal(self.put_key(self.lead.entry), 409, "key_serial_lower", key_serial_remembered=2)
        self.assertEqual(self.mesh()["local_api"]["signature_refusals"], 2)         # the two 401s, and no other

    def test_a_read_only_agents_key_is_removed_and_its_calls_are_refused(self):
        """R5.43, R4.24, and step 9 of the example of 5.7: Don removes the key of `alice-frolic`, the
        removal has serial 2, a call signed with that key is answered 401 `key_removed`, and a new key
        has serial 3."""
        self.assertEqual(self.put_key(self.lead.entry), (204, None))
        self.assertEqual(self.put_key(self.reader.entry), (204, None))
        stmt = self.lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        self.assertEqual(self.put_statement(stmt, self.lead), (204, None))
        shown = self.call("GET", "/v1/agents?after=0", by=self.reader)
        self.assertEqual((shown[0], len(shown[1]["groups"][0]["lead_agents"])), (200, 1))
        removal = self.reader.removal()
        self.assertEqual(removal.key_serial, 2)
        self.assertEqual(self.remove(removal), (204, None))
        mesh = self.mesh()
        self.assertEqual(mesh["read_only_agents"], [{"read_only_agent": "alice-frolic", "key_serial": 2,
                                                     "public_key_hash": None}])
        self.assertEqual((mesh["cursor"], self.call("GET", "/v1/agents")[1]), (shown[1]["cursor"], shown[1]))
        status, view = self.call("GET", "/v1/mesh/gossip?read_only_agent=alice-frolic")
        self.assertEqual((status, view["group"]["key_entries"], view["group"]["lead_agent_statements"]),
                         (200, [removal.to_json()], []))
        self.assertEqual(view["group"]["read_only_agent_digest"], {"alice-frolic": 2})
        for method, target in (("GET", "/v1/agents"), ("GET", "/v1/mesh"), ("GET", "/v1/mesh/gossip?lead_agent=x"),
                               ("GET", "/v1/tailnet"), ("POST", "/v1/tailnet/ping?peer=alice"), ("GET", "/health"),
                               ("GET", "/version"), ("GET", "/v1/nothing")):
            self.assert_refusal(self.call(method, target, by=self.reader), 401, "key_removed",
                                key_serial_remembered=2)
        self.assert_refusal(self.put_key(self.reader.entry), 409, "key_serial_lower", key_serial_remembered=2)
        old = (self.reader.signer, self.reader.caller)
        new = self.reader.new_key()
        self.assertEqual((new.key_serial, self.put_key(new)), (3, (204, None)))
        self.assertEqual(self.call("GET", "/v1/agents", by=self.reader)[0], 200)
        self.assert_refusal(self.call("GET", "/v1/agents", by=old), 401, "key_serial_mismatch",
                            key_serial_remembered=3)

    def test_the_size_of_the_body(self):
        """R5.46: a declared length over 1 MiB is 413 before the signature, and the body is not read.
        R5.43: within that the body is read, since the signature covers it, and held to the route's
        8 KiB once the signature has checked; a removal is some 3 KB."""
        for length in ((1 << 20) + 1, 1 << 30):
            self.assert_refusal(self.declared("DELETE", length), 413, "body_too_large")
        removal = self.lead.removal()
        raw = encode_json(removal.to_json())
        self.assertLess(len(raw), 8192)
        self.assert_refusal(self.remove(raw=raw + b" " * (8193 - len(raw))), 413, "body_too_large")
        self.assert_refusal(self.remove(raw=raw + b" " * (8193 - len(raw)), signed=False), 401, "call_not_signed")
        self.assertIsNone(self.store.key_entry(GROUP, "alice-web"))
        self.assertEqual(self.remove(raw=raw + b" " * (8192 - len(raw))), (204, None))      # 8 KiB is taken
        self.assertEqual(self.store.key_entry(GROUP, "alice-web"), removal)

    def test_a_delete_with_no_body_is_400(self):
        """A removal is its body: a `DELETE` that names nothing removes nothing."""
        self.assert_refusal(self.remove(), 400, "malformed")
        self.assert_refusal(self.remove(raw=b""), 400, "malformed")
        self.assert_refusal(self.call("DELETE", "/v1/key?lead_agent=alice-web"), 400, "malformed")

    def test_a_stale_image_answers_503(self):
        """R5.16: as every route does, before the signature is looked at (R5.46)."""
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, changed=True)
        self.assertEqual(self.remove(self.lead.removal())[0], 503)
        self.assertEqual(self.remove(self.lead.removal(), signed=False)[0], 503)
        self.assertEqual(self.remove(self.lead.removal(), by=self.lead)[0], 503)

    def test_no_other_route_takes_delete(self):
        """R5.46: 405 once the signature has checked, and 401 without one."""
        for path in ("/v1/statement", "/v1/agents", "/v1/mesh", "/v1/mesh/gossip", "/v1/tailnet", "/health"):
            self.assertEqual(self.call("DELETE", path)[0], 405, path)
            self.assert_refusal(self.call("DELETE", path, signed=False), 401, "call_not_signed")


class TheRequirementsTest(unittest.TestCase):
    """The rows these tests hold a refusal to are the ones the three tables of R5.42 print."""

    @unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
    def setUp(self):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        start = text.index("- **R5.42**")
        section = text[start:text.index("- **R5.2**", start)]
        self.tables = []                                    # one for each table: code -> (status, why, fields)
        for line in section.splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if cells[0] == "status":
                self.tables.append({})
            elif len(cells) == 4 and cells[0].isdigit():
                self.tables[-1][cells[1].strip("`")] = (int(cells[0]), cells[2],
                                                        tuple(re.findall(r"`([a-z_]+)`", cells[3])))

    def test_the_three_tables(self):
        of_the_signature, of_the_key, of_what_was_put = self.tables
        self.assertEqual({code: row[::2] for code, row in of_the_signature.items()},
                         {code: (401, names) for code, names in OF_THE_CALLS_SIGNATURE.items()})
        self.assertEqual({code: row[::2] for code, row in of_the_key.items() if code != "not_the_signers_statement"},
                         {code: (403, names) for code, names in OF_WHAT_THE_KEY_MAY_DO.items()})
        of_a_removal = {code: row[::2] for code, row in of_what_was_put.items()
                        if not row[1].startswith(("statement:", "entry:"))}
        self.assertEqual(of_a_removal, OF_THE_REMOVAL)
        for code, row in AFTER_THE_REMOVAL.items():
            self.assertEqual(of_what_was_put[code][::2], row, code)
        self.assertTrue(of_what_was_put["key_removed"][1].startswith("statement:"))
        self.assertTrue(of_what_was_put["key_serial_lower"][1].startswith("entry:"))

    def test_a_code_that_stands_in_two_tables_is_told_apart_by_its_status(self):
        """R5.42: 401 is of the call's signature, and 403 or 409 of what the call carried."""
        of_the_signature, _, of_what_was_put = self.tables
        twice = set(of_the_signature) & set(of_what_was_put)
        self.assertIn("key_removed", twice)
        for code in twice:
            self.assertEqual(of_the_signature[code][0], 401)
            self.assertIn(of_what_was_put[code][0], (403, 409), code)


if __name__ == "__main__":
    unittest.main()
