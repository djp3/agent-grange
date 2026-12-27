"""A removal of a lead agent's key (R4.23), and the route that takes one, `DELETE /v1/key` (R5.43).

A removal is a key entry with `null` for its key and a serial higher than that of the entry it removes, signed
by the group's super user over a text of its own. These tests hold the code to what the requirements say of it:
what it is and how it is checked, when a grange takes it, what taking it does to the lead agent's statement and
to what the lead agent signs afterwards, how gossip and repair carry it, how a lead agent is given a key again,
what `/v1/mesh` and `/v1/mesh/gossip` show, and each refusal of the route in its order, through LocalApp and over
HTTP. The keys are real ML-DSA-44 keys made for the run.
"""
from __future__ import annotations

import http.client
import json
import unittest
from unittest import mock

from grange import keys
from grange.config import PROTO
from grange.model import GossipMessage, ValidationError, encode_json, parse_key_entry
from grange.state import KEY, Refusal

from helpers import GROUP, agent, board, make_store, repair
from keysupport import EXAMPLE, Lead, Signer, needs_openssl
from test_api_local import (BEFORE_ANY_CHECK, ENTRY_CODES, REMOVAL_CODES, STATEMENT_CODES, Http, Signed)

SOURCE = "100.64.0.9:7789"


def message(entries=(), statements=(), group=GROUP, sender="erin", digest=None) -> GossipMessage:
    """A gossip message as it reaches a Store: a push, or a repair when it has a digest."""
    return GossipMessage(proto=PROTO, group=group, sender=sender, digest=digest, granges={},
                         key_entries=tuple(entries), statements=tuple(statements))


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

    def later(self, seconds: float = 300) -> int:
        return self.s.now_ms() + int(seconds * 1000)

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

    def kept(self) -> tuple:
        return (self.s.picture(), [self.s.mesh_view(name)["lead_agents"] for name in self.s.cfg.group_names],
                self.s.cursor, list(self.s.events))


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
        """R5.43: the group carried, with a super user key, then the signature, then the serial, then the cap."""
        self.s.put_key(self.lead.entry)
        cases = ((self.outsider.removal("alice-web", group="other", key_serial=1), 409, "group_not_carried"),
                 (self.outsider.removal("alice-web", group="scratch", key_serial=1), 409,
                  "group_without_superuser_key"),
                 (self.outsider.removal("alice-web", key_serial=1), 403, "signature_invalid"),
                 (self.boss.removal("alice-web", key_serial=1), 409, "key_serial_not_higher"))
        for removal, status, reason in cases:
            refusal = self.refusal(self.s.remove_key, removal)
            self.assertEqual((refusal.status, refusal.reason), (status, reason))
        self.assertEqual(self.refusal(self.s.remove_key, cases[0][0]).detail,
                         {"groups": ["default", "staging", "scratch"]})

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
        self.assertEqual(self.s.picture()["groups"], [{"name": name, "lead_agents": []}
                                                      for name in ("default", "scratch", "staging")])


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


# --------------------------------------------------------------------------- through LocalApp

@needs_openssl
class LocalRemovalTest(Signed):
    """`DELETE /v1/key` as LocalApp answers it (R5.43), with each refusal held to the table of R5.42."""

    def remove_key(self, value) -> tuple:
        try:
            answer = self.app.remove_key(value.to_json() if hasattr(value, "to_json") else value)
        except ValidationError as e:
            return e.status, {"error": e.message}
        if answer != (204, None):
            self.assert_in_the_table(answer, REMOVAL_CODES - BEFORE_ANY_CHECK)
        return answer

    def test_a_signed_removal_is_204_and_the_lead_agent_leaves_the_board(self):
        self.known()
        self.assertEqual(self.put_statement(self.statement()), (204, None))
        self.assertIn("alice-web", board(self.store))
        self.assertEqual(self.remove_key(self.lead.removal()), (204, None))
        self.assertEqual(board(self.store), {})
        self.assertEqual(self.app.mesh("default")["lead_agents"],
                         [{"lead_agent": "alice-web", "key_serial": 2, "public_key_hash": None,
                           "statement_serial": 0, "expires_at": None, "agents": None}])
        self.assertIn("key: the key of alice-web in default removed, serial 2", self.store.log)

    def test_the_same_removal_again_is_204_and_says_nothing_in_the_log(self):
        self.known()
        removal = self.lead.removal()
        self.assertEqual(self.remove_key(removal), (204, None))
        logged = len(self.store.log)
        self.assertEqual(self.remove_key(removal), (204, None))
        self.assertEqual(len(self.store.log), logged)

    def test_a_statement_of_a_removed_lead_agent_is_refused_with_its_own_code(self):
        """R5.1, R5.42: `key_removed`, with the removal's serial, so the lead agent can tell it from `no_key_entry`."""
        self.known()
        self.assertEqual(self.remove_key(self.lead.removal()), (204, None))
        self.assert_refusal(self.put_statement(self.statement()), "key_removed", key_serial_remembered=2)
        self.assert_refusal(self.put_statement(Lead(self.boss, "bob-docs").statement(self.later(), [])),
                            "no_key_entry")

    def test_every_refusal_of_a_removal_has_a_code_of_the_table_and_no_other(self):
        """Each row of the table that comes after the body is read, for a removal."""
        self.known(Lead(self.boss, "alice-web", key_serial=3))
        removals = (self.boss.removal("alice-web", group="other"), self.boss.removal("alice-web", group="scratch"),
                    self.outsider.removal("alice-web", key_serial=4), self.boss.removal("alice-web", key_serial=3))
        seen = {self.assert_in_the_table(self.remove_key(removal)) for removal in removals}
        self.assertEqual(seen, REMOVAL_CODES - BEFORE_ANY_CHECK - {"too_many_lead_agents"})
        self.assert_refusal(self.remove_key(self.boss.removal("alice-web", key_serial=2)), "key_serial_not_higher",
                            key_serial_remembered=3)
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 1):
            self.assert_refusal(self.remove_key(self.boss.removal("bob-docs")), "too_many_lead_agents",
                                lead_agents_remembered=1)

    def test_a_refusal_changes_nothing(self):
        self.known()
        self.put_statement(self.statement())
        before = self.kept()
        for removal in (self.outsider.removal("alice-web"), self.boss.removal("alice-web", key_serial=1),
                        self.boss.removal("alice-web", group="other")):
            self.assertNotEqual(self.remove_key(removal), (204, None))
        self.assertEqual(self.kept(), before)

    def test_an_entry_with_a_key_is_not_a_removal_and_a_removal_is_not_put(self):
        """R5.29, R5.43: 400 either way, before any other check, and the words name the other route."""
        status, body = self.remove_key(self.outsider.entry("alice-web", group="other"))
        self.assertEqual(status, 400)
        self.assertIn("PUT /v1/key", body["error"])
        status, body = self.put_key(self.outsider.removal("alice-web", group="other"))
        self.assertEqual(status, 400)
        self.assertIn("DELETE /v1/key", body["error"])
        self.assertEqual(self.app.mesh("default")["lead_agents"], [])

    def test_a_body_that_is_no_entry_at_all_is_400(self):
        for body in (None, [], {}, {"signed": {}, "sig": ""}, {"lead_agent": "alice-web"}):
            self.assertEqual(self.remove_key(body)[0], 400, body)


# --------------------------------------------------------------------------------- over HTTP

@needs_openssl
class HttpRemovalTest(Http):
    """`DELETE /v1/key` on an in-process server: the JSON that comes over the wire (R5.42, R5.43)."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def later(self, seconds: float = 300) -> int:
        return self.store.now_ms() + int(seconds * 1000)

    def remove(self, body=None, raw=None) -> tuple:
        answer = self.request("DELETE", "/v1/key", body, raw)
        if answer != (204, None):
            self.assert_in_the_table(answer, REMOVAL_CODES)
        return answer

    def declared(self, method: str, length: int) -> tuple:
        """The answer to a request that declares `length` bytes and sends none of them."""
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

    def test_a_removal_is_taken_and_the_lead_agent_is_off_the_board(self):
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        stmt = self.lead.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        self.assertEqual(self.put("/v1/statement", stmt.to_json()), (204, None))
        self.assertEqual(len(self.request("GET", "/v1/agents")[1]["groups"][0]["lead_agents"]), 1)
        self.assertEqual(self.remove(self.lead.removal().to_json()), (204, None))
        status, picture = self.request("GET", "/v1/agents")
        self.assertEqual((status, [g["lead_agents"] for g in picture["groups"]]), (200, [[], [], []]))
        row = self.request("GET", "/v1/mesh?group=default")[1]["lead_agents"][0]
        self.assertEqual((row["lead_agent"], row["key_serial"], row["public_key_hash"]), ("alice-web", 2, None))
        status, view = self.request("GET", "/v1/mesh/gossip?lead_agent=alice-web&group=default")
        self.assertEqual(status, 200)
        self.assertEqual(view["proto"], 4)
        self.assertIsNone(view["group"]["key_entries"][0]["signed"]["public_key"])
        self.assertEqual(view["group"]["lead_agent_statements"], [])

    def test_each_row_of_the_table_for_a_removal(self):
        """Seven rows, each with its status, its code, and its fields, and none of a statement's or an entry's
        alone."""
        seen = set()

        def refused(answer, code, **fields):
            self.assert_refusal(answer, code, **fields)
            seen.add(code)

        refused(self.declared("DELETE", 8193), "body_too_large")
        refused(self.remove(raw=b"{"), "malformed")
        refused(self.remove({"signed": {}, "sig": ""}), "malformed")
        refused(self.remove(self.lead.entry.to_json()), "malformed")        # an entry with a key
        refused(self.remove(self.boss.removal("alice-web", group="other").to_json()), "group_not_carried",
                groups=["default", "staging", "scratch"])
        refused(self.remove(self.boss.removal("alice-web", group="scratch").to_json()),
                "group_without_superuser_key")
        refused(self.remove(self.outsider.removal("alice-web").to_json()), "signature_invalid")
        self.assertEqual(self.put("/v1/key", self.boss.entry("alice-web", key_serial=7).to_json()), (204, None))
        refused(self.remove(self.boss.removal("alice-web", key_serial=7).to_json()), "key_serial_not_higher",
                key_serial_remembered=7)
        with mock.patch("grange.state.MAX_LEAD_AGENTS", 1):
            refused(self.remove(self.boss.removal("bob-docs").to_json()), "too_many_lead_agents",
                    lead_agents_remembered=1)
        self.assertEqual(seen, REMOVAL_CODES)
        self.assertEqual(self.remove(self.boss.removal("alice-web", key_serial=8).to_json()), (204, None))

    def test_a_key_with_the_serial_of_the_removal_is_409_key_serial_not_higher(self):
        """R5.29, R5.42, the example of R4.23: put after the removal, an entry for a key with the removal's
        serial is refused with its code and changes nothing; one with a higher serial is taken."""
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        self.assertEqual(self.remove(self.lead.removal().to_json()), (204, None))
        tied = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=2)
        self.assert_refusal(self.put("/v1/key", tied.to_json()), "key_serial_not_higher", key_serial_remembered=2)
        row = self.request("GET", "/v1/mesh?group=default")[1]["lead_agents"][0]
        self.assertEqual((row["key_serial"], row["public_key_hash"]), (2, None))
        higher = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=3)
        self.assertEqual(self.put("/v1/key", higher.to_json()), (204, None))
        row = self.request("GET", "/v1/mesh?group=default")[1]["lead_agents"][0]
        self.assertEqual((row["key_serial"], row["public_key_hash"]), (3, keys.key_hash(self.lead.signer.public)))

    def test_a_removal_put_with_put_is_malformed_and_names_the_route(self):
        """R5.29: 400, and the words name `DELETE /v1/key`."""
        answer = self.put("/v1/key", self.lead.removal().to_json())
        body = self.assert_refusal(answer, "malformed")
        self.assertIn("DELETE /v1/key", body["error"])
        self.assertEqual(self.request("GET", "/v1/mesh?group=default")[1]["lead_agents"], [])

    def test_a_statement_after_the_removal_is_409_key_removed(self):
        self.assertEqual(self.put("/v1/key", self.lead.entry.to_json()), (204, None))
        self.assertEqual(self.remove(self.lead.removal().to_json()), (204, None))
        answer = self.put("/v1/statement", self.lead.statement(self.later(), []).to_json())
        body = self.assert_refusal(answer, "key_removed", key_serial_remembered=2)
        self.assertEqual(json.loads(encode_json(body))["refusal_reason"], "key_removed")
        self.assert_refusal(self.put("/v1/key", self.lead.entry.to_json()), "key_serial_lower",
                            key_serial_remembered=2)

    def test_the_size_is_the_first_check(self):
        """R5.43: over 8 KiB is 413 before it is read, whatever it would have held."""
        self.assert_refusal(self.declared("DELETE", 8193), "body_too_large")
        self.assert_refusal(self.declared("DELETE", 1 << 30), "body_too_large")

    def test_a_delete_with_no_body_is_400(self):
        """A removal is its body: a `DELETE` that names nothing removes nothing."""
        self.assert_refusal(self.request("DELETE", "/v1/key"), "malformed")
        self.assertEqual(self.request("DELETE", "/v1/key?lead_agent=alice-web")[0], 400)

    def test_a_stale_image_answers_503(self):
        """R5.16: as every route does."""
        self.make_stale()
        self.assertEqual(self.request("DELETE", "/v1/key", self.lead.removal().to_json())[0], 503)

    def test_no_other_route_takes_delete(self):
        for path in ("/v1/statement", "/v1/agents", "/v1/mesh", "/v1/mesh/gossip", "/v1/tailnet", "/health"):
            self.assertEqual(self.request("DELETE", path)[0], 405, path)

    def test_the_route_can_give_none_of_a_statements_codes(self):
        self.assertEqual(REMOVAL_CODES & (STATEMENT_CODES - ENTRY_CODES), set())
        self.assertIn("key_serial_not_higher", (REMOVAL_CODES & ENTRY_CODES) - STATEMENT_CODES)   # and an entry's


if __name__ == "__main__":
    unittest.main()
