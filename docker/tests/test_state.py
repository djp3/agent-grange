"""The Store (R10.1), held to docs/requirements.md: the list of granges and the one rule for what is newer,
incarnation correction, key entries, statements and when they expire, the gossip messages a Store makes and
takes, groups, the board with its cursor, and the views of the mesh.

Each test names the requirement it checks and asserts what that requirement says. The numbers here are the
requirements' own, written out, and not read from the code.
"""
from __future__ import annotations

import threading
import time
import unittest
from contextlib import contextmanager
from dataclasses import replace
from unittest import mock

from grange import keys
from grange.clock import FakeClock
from grange.model import INT_LIMIT, GossipMessage, GrangeEntry, json_size, parse_gossip
from grange.state import GRANGE, KEY, LOCAL, STATEMENT, Refusal

from helpers import GROUP, agent, board, lead_rows, listed, make_store, push, repair
from keysupport import EXAMPLE, Lead, Reader, Signer, needs_openssl

PROTO = 5                         # 5.3
READ_ONLY = keys.READ_ONLY_AGENT  # R4.24: the kind of a read-only agent's key entry
EXPIRE_SECONDS = 60               # section 7
FORGET_SECONDS = 600              # section 7
HOURS_72_MS = 259_200_000         # R4.20: 259,200 seconds
MEBIBYTE = 1 << 20                # R5.17
PER_MESSAGE = 200                 # R5.17: key entries, and statements, in one message
SOURCE = "100.64.0.9:7789"        # the address a message came from
FIVE_MINUTES_MS = 300_000


def message(granges=None, entries=(), statements=(), group=GROUP, sender="erin", digest=None,
            read_only_digest=None) -> GossipMessage:
    """A gossip message as it reaches a Store: a push, or a repair when it has a digest. A repair has both
    digests (R5.10), so with a digest of lead agents the one of read-only agents is there too, empty unless it
    is given. An entry in `granges` is written (incarnation, counter) or (incarnation, counter, leaving)."""
    if digest is not None and read_only_digest is None:
        read_only_digest = {}
    return GossipMessage(proto=PROTO, group=group, sender=sender, digest=digest, read_only_digest=read_only_digest,
                         granges={gid: GrangeEntry(*entry) for gid, entry in (granges or {}).items()},
                         key_entries=tuple(entries), statements=tuple(statements))


def tell(store, granges: dict, source: str = SOURCE, group: str = GROUP) -> None:
    """A push that carries entries in `granges` and nothing else."""
    store.take_push(message(granges, group=group), source=source)


def held(store, gid: str, group: str = GROUP):
    """(incarnation, counter) of the entry a Store has for a grange in the list it sends, or None."""
    entry = store.repair_request(group).granges.get(gid)
    return None if entry is None else entry.version()


def kinds(store) -> list:
    return [event.kind for event in store.events]


def everything(store) -> dict:
    """All that a Store shows of what it knows, so that two moments can be compared."""
    out = {"board": store.picture(), "events": len(store.events)}
    for group in store.cfg.group_names:
        request = store.repair_request(group)
        out[group] = {"mesh": store.mesh_view(group), "request": request.to_json(),
                      "keys": {lead: store.key_entry(group, lead) for lead in request.digest},
                      "read_only_keys": {reader: store.key_entry(group, reader, READ_ONLY)
                                         for reader in request.read_only_digest},
                      "statements": {lead: store.statement(group, lead) for lead in request.digest}}
    return out


def two_agents() -> list:
    """The two agents of the statement in 4.5."""
    return [agent("acme-web-pr-98 fix tests", "busy", "alice"), agent("acme-web-pr-102 review", "waiting", "alice")]


class StoreCase(unittest.TestCase):
    maxDiff = None

    def refused(self, status: int, fn, *args, **kwargs) -> Refusal:
        """`fn` is refused with `status`. Returns the refusal."""
        with self.assertRaises(Refusal) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.status, status, caught.exception.message)
        return caught.exception

    @contextmanager
    def unchanged(self, *stores):
        """Nothing any of the Stores shows is different afterwards, and none of them has an event more."""
        before = [everything(store) for store in stores]
        yield
        self.assertEqual([everything(store) for store in stores], before)


# ------------------------------------------------------------------------------------------------ granges (4.2)

class OwnEntryTest(StoreCase):
    """4.2: all a grange says of itself."""

    def setUp(self):
        self.clock = FakeClock(wall=2_000_000.0)
        self.s = make_store("djp3", self.clock)

    def test_a_grange_starts_with_its_clock_in_milliseconds_and_counter_1(self):
        """4.2, R4.9, R6.17, R5.8: the incarnation is the local clock in milliseconds at start, the counter
        starts at 1, the entry does not say leaving, and the cursor starts from 1."""
        self.assertEqual(self.s.own_entry(), GrangeEntry(2_000_000_000, 1, False))
        self.assertEqual(self.s.cursor, 1)

    def test_a_new_start_chooses_a_new_incarnation(self):
        """R6.17: on start a new incarnation is chosen, and the counter is back at 1."""
        self.s.bump()
        self.clock.advance(17)
        again = make_store("djp3", self.clock)
        self.assertEqual(again.own_entry(), GrangeEntry(2_000_017_000, 1, False))

    def test_a_heartbeat_raises_the_counter_and_nothing_else(self):
        """R6.2, R4.9, R5.6: the counter goes up by one; nothing is pushed and the cursor stays."""
        self.s.bump()
        self.s.bump()
        self.assertEqual(self.s.own_entry(), GrangeEntry(2_000_000_000, 3, False))
        self.assertEqual((self.s.events, self.s.cursor), ([], 1))

    def test_leaving_raises_the_counter_once_more(self):
        """4.2, R6.16: the last entry says leaving, with the counter raised once for it."""
        self.s.bump()
        self.assertEqual(self.s.leave(), GrangeEntry(2_000_000_000, 3, True))
        self.assertEqual(self.s.own_entry(), GrangeEntry(2_000_000_000, 3, True))
        self.assertEqual(self.s.cursor, 1)

    def test_the_list_a_grange_sends_has_its_own_entry_and_never_lists_it_among_the_others(self):
        """R5.10: the whole `granges`, its own entry included."""
        tell(self.s, {"alice": (100, 5)})
        self.assertEqual(self.s.repair_request(GROUP).granges,
                         {"djp3": GrangeEntry(2_000_000_000, 1, False), "alice": GrangeEntry(100, 5, False)})
        self.assertEqual(listed(self.s), {"alice"})


class GrangesTest(StoreCase):
    """R4.5: one rule for what is newer, the greater (incarnation, counter)."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def test_an_entry_makes_a_grange_known(self):
        """R4.5: an entry for a grange not heard of is taken."""
        tell(self.s, {"alice": (100, 5)})
        self.assertEqual(listed(self.s), {"alice"})
        self.assertEqual(held(self.s, "alice"), (100, 5))
        self.assertEqual(self.s.seen_age(GROUP, "alice"), 0.0)

    def test_a_later_counter_takes_the_place_of_the_one_held(self):
        """R4.5: the same incarnation with a greater counter is newer, and keeps the grange alive."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(20)
        tell(self.s, {"alice": (100, 7)})
        self.assertEqual(held(self.s, "alice"), (100, 7))
        self.assertEqual(self.s.seen_age(GROUP, "alice"), 0.0)

    def test_a_later_incarnation_takes_its_place_whatever_its_counter(self):
        """R4.5, R6.7: a restart arrives with a greater incarnation and replaces the old entry at once."""
        tell(self.s, {"alice": (100, 66)})
        self.clock.advance(5)
        tell(self.s, {"alice": (200, 1)})
        self.assertEqual(held(self.s, "alice"), (200, 1))
        self.assertEqual(self.s.seen_age(GROUP, "alice"), 0.0)

    def test_an_older_entry_is_ignored(self):
        """R4.5: a lower counter, and an older incarnation with any counter, change nothing."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(20)
        with self.unchanged(self.s):
            tell(self.s, {"alice": (100, 4)})
            tell(self.s, {"alice": (99, 999)})
        self.assertEqual(held(self.s, "alice"), (100, 5))
        self.assertEqual(self.s.seen_age(GROUP, "alice"), 20.0)

    def test_an_equal_entry_is_the_same_entry(self):
        """R4.9: equal (incarnation, counter) is the same entry, so it is not a newer one."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(20)
        with self.unchanged(self.s):
            tell(self.s, {"alice": (100, 5)})
        self.assertEqual(self.s.seen_age(GROUP, "alice"), 20.0)

    def test_an_entry_that_says_leaving_removes_the_grange_at_once(self):
        """R4.5, R6.5: a newer entry that says leaving is taken, and the grange is out of the list."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)})
        tell(self.s, {"alice": (100, 6, True)})
        self.assertEqual(listed(self.s), {"bob"})
        self.assertIsNone(held(self.s, "alice"))
        self.assertEqual(self.s.remembered(GROUP, "alice"), (100, 6))

    def test_a_leaving_entry_that_is_not_newer_removes_nothing(self):
        """R6.5: one that R4.5 ignores, from an older incarnation or with the counter held, removes nothing."""
        tell(self.s, {"alice": (200, 2)})
        with self.unchanged(self.s):
            tell(self.s, {"alice": (100, 70, True)})
            tell(self.s, {"alice": (200, 2, True)})
        self.assertEqual(listed(self.s), {"alice"})

    def test_a_leaving_entry_for_a_grange_not_heard_of_lists_nothing(self):
        """R6.5, R6.6: it is taken and the grange removed in one, so a lagging copy does not list it after."""
        tell(self.s, {"bob": (100, 3, True)})
        self.assertEqual(listed(self.s), set())
        tell(self.s, {"bob": (100, 2)})
        self.assertEqual(listed(self.s), set())

    def test_entries_in_one_message_are_each_merged(self):
        """R4.5: the rule is applied to each grange of the list by itself."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)})
        tell(self.s, {"alice": (100, 4), "bob": (300, 10), "carol": (7, 1)})
        self.assertEqual((held(self.s, "alice"), held(self.s, "bob"), held(self.s, "carol")),
                         ((100, 5), (300, 10), (7, 1)))

    def test_at_most_1000_granges_are_held_the_own_one_included(self):
        """R5.17: further ids are ignored and counted, and the list a grange sends always fits."""
        tell(self.s, {f"g{i:03d}": (100, 1) for i in range(999)})
        self.assertEqual((len(self.s.repair_request(GROUP).granges), self.s.overflow()), (1000, 0))
        tell(self.s, {"one-too-many": (100, 1)})
        self.assertNotIn("one-too-many", listed(self.s))
        self.assertEqual((len(self.s.repair_request(GROUP).granges), self.s.overflow()), (1000, 1))
        tell(self.s, {"g000": (100, 2)})                       # one that is held still moves
        self.assertEqual(held(self.s, "g000"), (100, 2))


class PushedOnTest(StoreCase):
    """R6.12: which entries in `granges` a grange pushes on, once, to all neighbours but the one it came from."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def pushed_on(self) -> list:
        self.assertEqual(set(kinds(self.s)) - {GRANGE}, set())
        return [(e.group, e.grange, e.entry, e.source) for e in self.s.events]

    def test_an_entry_that_makes_a_grange_known_is_pushed_on(self):
        """R6.12: with where it came from, so that it is not sent back there."""
        tell(self.s, {"alice": (100, 5)}, source="100.64.0.6:7789")
        self.assertEqual(self.pushed_on(), [(GROUP, "alice", GrangeEntry(100, 5, False), "100.64.0.6:7789")])

    def test_a_later_counter_alone_is_a_heartbeat_and_is_not_pushed_on(self):
        """R6.12, R6.2: the heartbeat is never forwarded."""
        tell(self.s, {"alice": (100, 5)})
        tell(self.s, {"alice": (100, 6)})
        tell(self.s, {"alice": (100, 60)})
        self.assertEqual(len(self.pushed_on()), 1)

    def test_a_later_incarnation_is_pushed_on(self):
        """R6.12."""
        tell(self.s, {"alice": (100, 5)})
        tell(self.s, {"alice": (200, 1)}, source="100.64.0.7:7789")
        self.assertEqual(self.pushed_on()[1:], [(GROUP, "alice", GrangeEntry(200, 1, False), "100.64.0.7:7789")])

    def test_an_entry_that_says_leaving_is_pushed_on(self):
        """R6.12."""
        tell(self.s, {"alice": (100, 5)})
        tell(self.s, {"alice": (100, 6, True)})
        self.assertEqual(self.pushed_on()[1:], [(GROUP, "alice", GrangeEntry(100, 6, True), SOURCE)])

    def test_an_entry_that_brings_back_a_removed_grange_is_pushed_on(self):
        """R6.12, R6.6."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.assertEqual(self.s.expire(), ["alice"])
        tell(self.s, {"alice": (100, 6)}, source="100.64.0.7:7789")
        self.assertEqual(self.pushed_on()[1:], [(GROUP, "alice", GrangeEntry(100, 6, False), "100.64.0.7:7789")])

    def test_an_entry_that_is_ignored_is_not_pushed_on(self):
        """R6.12 names what is taken; an older or equal entry is not taken (R4.5)."""
        tell(self.s, {"alice": (100, 5)})
        tell(self.s, {"alice": (100, 5)})
        tell(self.s, {"alice": (100, 4)})
        tell(self.s, {"alice": (99, 9, True)})
        self.assertEqual(len(self.pushed_on()), 1)

    def test_nothing_a_grange_says_of_itself_or_learns_of_another_moves_the_cursor(self):
        """R5.6: made known, kept alive, restarted, leaving, expired, brought back, and the own heartbeat,
        correction and leaving: the cursor stays where it started."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)})
        tell(self.s, {"alice": (100, 6)})
        tell(self.s, {"alice": (200, 1)})
        tell(self.s, {"bob": (300, 10, True)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.assertEqual(self.s.expire(), ["alice"])
        tell(self.s, {"alice": (200, 2)})
        self.s.bump()
        tell(self.s, {"djp3": (self.s.incarnation + 5, 1)})
        self.assertEqual(self.s.corrections, 1)
        self.s.leave()
        self.assertEqual(self.s.cursor, 1)


class ExpiryAndForgetTest(StoreCase):
    """R6.4 to R6.7: expiry, the flapping guard, and a restart."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)
        tell(self.s, {"alice": (100, 5)})

    def test_a_grange_is_removed_when_its_seen_age_exceeds_expire_seconds(self):
        """R6.4: at 60 seconds it is still listed, past them it is removed."""
        self.clock.advance(EXPIRE_SECONDS)
        self.assertEqual(self.s.expire(), [])
        self.assertEqual(listed(self.s), {"alice"})
        self.clock.advance(1)
        self.assertEqual(self.s.expire(), ["alice"])
        self.assertEqual(listed(self.s), set())

    def test_a_later_counter_puts_expiry_off(self):
        """R6.4: the seen age is the time since a newer entry was last taken."""
        self.clock.advance(50)
        tell(self.s, {"alice": (100, 6)})
        self.clock.advance(50)
        self.assertEqual(self.s.expire(), [])

    def test_the_same_entry_again_does_not_put_expiry_off(self):
        """R6.4, R4.9: an equal entry is not a newer one."""
        self.clock.advance(50)
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(11)
        self.assertEqual(self.s.expire(), ["alice"])

    def test_the_version_of_a_removed_grange_is_remembered(self):
        """R6.6: the (incarnation, counter) of a removed grange is remembered."""
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        self.assertEqual(self.s.remembered(GROUP, "alice"), (100, 5))

    def test_a_lagging_copy_cannot_bring_a_removed_grange_back(self):
        """R6.6: an entry is taken again only if it is greater than the one remembered."""
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        with self.unchanged(self.s):
            tell(self.s, {"alice": (100, 5)})
            tell(self.s, {"alice": (100, 4)})
            tell(self.s, {"alice": (99, 1000)})
        self.assertEqual(listed(self.s), set())

    def test_a_relayed_entry_with_a_later_counter_readmits(self):
        """R6.6: whichever peer first receives a copy with a later counter readmits, not only direct contact."""
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        tell(self.s, {"alice": (100, 6)}, source="100.64.0.7:7789")       # carol's address, not alice's
        self.assertEqual(listed(self.s), {"alice"})
        self.assertEqual(held(self.s, "alice"), (100, 6))
        self.assertIsNone(self.s.remembered(GROUP, "alice"))

    def test_a_greater_incarnation_is_taken_whatever_its_counter(self):
        """R6.6, R6.7, R5.24: after a removal too, a new life of the grange is taken with counter 1."""
        tell(self.s, {"alice": (100, 62, True)})
        self.assertEqual(self.s.remembered(GROUP, "alice"), (100, 62))
        tell(self.s, {"alice": (200, 1)})
        self.assertEqual(held(self.s, "alice"), (200, 1))

    def test_a_grange_that_left_is_guarded_like_one_that_expired(self):
        """R6.5, R6.6: a lagging copy from before it left does not list it again."""
        tell(self.s, {"alice": (100, 6, True)})
        with self.unchanged(self.s):
            tell(self.s, {"alice": (100, 5)})
            tell(self.s, {"alice": (100, 6)})
        self.assertEqual(listed(self.s), set())

    def test_the_version_is_forgotten_after_forget_seconds(self):
        """R6.6: remembered for 600 seconds. After that the first copy is taken as new, whatever its counter."""
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        self.clock.advance(FORGET_SECONDS - 1)
        self.s.expire()
        self.assertEqual(self.s.remembered(GROUP, "alice"), (100, 5))
        tell(self.s, {"alice": (100, 5)})
        self.assertEqual(listed(self.s), set())
        self.clock.advance(2)
        self.s.expire()
        self.assertIsNone(self.s.remembered(GROUP, "alice"))
        tell(self.s, {"alice": (100, 1)})
        self.assertEqual(held(self.s, "alice"), (100, 1))

    def test_a_version_past_forget_seconds_bars_nothing_even_before_it_is_cleared_away(self):
        """R6.6: the guard holds for FORGET_SECONDS, whenever the Store next tidies up."""
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        self.clock.advance(FORGET_SECONDS + 1)
        tell(self.s, {"alice": (100, 1)})
        self.assertEqual(held(self.s, "alice"), (100, 1))

    def test_leaving_entries_for_ids_never_listed_are_remembered_only_while_there_is_room(self):
        """R6.6, R5.17: at most 1000 removed granges are remembered in a group. Beyond that a `leaving`
        entry for an id that was never in the list is passed over, counted, and not pushed on, so ids a
        device made up cannot fill a grange's memory."""
        fresh = make_store("djp3", self.clock)
        tell(fresh, {f"made-up-{i}": (1, 1, True) for i in range(1000)})
        self.assertEqual(len(fresh.mesh_view(GROUP)["forgotten"]), 1000)
        self.assertEqual((len(fresh.events), fresh.overflow()), (1000, 0))          # each pushed on once (R6.12)
        tell(fresh, {f"more-{i}": (1, 1, True) for i in range(1000)})
        tell(fresh, {f"and-more-{i}": (1, 1, True) for i in range(1000)})
        self.assertEqual(len(fresh.mesh_view(GROUP)["forgotten"]), 1000)
        self.assertEqual((len(fresh.events), fresh.overflow()), (1000, 2000))       # none pushed on, all counted
        self.assertEqual(listed(fresh), set())
        with self.subTest("one already remembered is not counted again"):
            tell(fresh, {"made-up-7": (1, 2, True)})
            self.assertEqual(fresh.overflow(), 2000)
        with self.subTest("there is room again when the notes have been forgotten"):
            self.clock.advance(FORGET_SECONDS + 1)
            fresh.expire()
            tell(fresh, {"carol": (5, 1, True)})
            self.assertEqual([f["id"] for f in fresh.mesh_view(GROUP)["forgotten"]], ["carol"])

    def test_a_grange_that_was_listed_is_always_remembered_even_when_the_notes_are_full(self):
        """R6.6: one that was in the list is remembered when it leaves or expires, in place of the one
        remembered longest, so a lagging copy still cannot bring it back."""
        tell(self.s, {"bob": (300, 9)})
        self.clock.advance(1)
        tell(self.s, {"alice": (100, 6), "bob": (300, 10)})
        tell(self.s, {f"made-up-{i}": (1, 1, True) for i in range(1000)})
        self.assertEqual(len(self.s.mesh_view(GROUP)["forgotten"]), 1000)
        with self.subTest("one that leaves"):
            tell(self.s, {"alice": (100, 7, True)})
            notes = {f["id"]: f["why"] for f in self.s.mesh_view(GROUP)["forgotten"]}
            self.assertEqual((len(notes), notes.get("alice")), (1000, "left"))
            tell(self.s, {"alice": (100, 6)})
            self.assertEqual(listed(self.s), {"bob"})
        with self.subTest("one that expires"):
            self.clock.advance(EXPIRE_SECONDS + 1)
            self.s.expire()
            notes = {f["id"]: f["why"] for f in self.s.mesh_view(GROUP)["forgotten"]}
            self.assertEqual((len(notes), notes.get("bob"), notes.get("alice")), (1000, "expired", "left"))
            tell(self.s, {"bob": (300, 10)})
            self.assertEqual(listed(self.s), set())
        self.assertEqual(self.s.overflow(), 0)

    def test_each_grange_expires_by_its_own_seen_age(self):
        """R6.4."""
        self.clock.advance(30)
        tell(self.s, {"bob": (300, 9)})
        self.clock.advance(31)
        self.assertEqual(self.s.expire(), ["alice"])
        self.assertEqual(listed(self.s), {"bob"})


class CorrectionTest(StoreCase):
    """R4.8: incarnation correction, and the damping of two granges with one id."""

    def setUp(self):
        self.clock = FakeClock(wall=2_000_000.0)
        self.s = make_store("djp3", self.clock)
        self.own = 2_000_000_000

    def test_a_greater_entry_for_its_own_id_makes_it_adopt_the_incarnation_seen_plus_1(self):
        """R4.8: max(now_ms, seen + 1) when the incarnation seen is ahead of the clock; the counter restarts
        at 1, and the grange pushes its entry (R6.11)."""
        for _ in range(4):
            self.s.bump()
        seen = self.own + 3_600_000                     # an earlier life, started with the clock an hour ahead
        tell(self.s, {"djp3": (seen, 4)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(seen + 1, 1, False))
        self.assertEqual((self.s.corrections, self.s.duplicate_id), (1, False))
        self.assertEqual(kinds(self.s), [LOCAL])
        self.assertEqual(self.s.events[0].entry, GrangeEntry(seen + 1, 1, False))

    def test_an_entry_with_the_greatest_incarnation_there_is_cannot_be_outranked_and_is_not_adopted(self):
        """R4.8: one more than the greatest incarnation a message may carry is a number every grange
        refuses, so adopting it would have every message this grange sends refused until it was started
        again. It keeps its own, corrects nothing, pushes nothing, and says so in its log."""
        greatest = INT_LIMIT - 1
        for _ in range(4):
            self.s.bump()
        before = self.s.own_entry()
        tell(self.s, {"djp3": (greatest, 1)})
        self.assertEqual(self.s.own_entry(), before)
        self.assertEqual((self.s.corrections, self.s.duplicate_id), (0, False))
        self.assertEqual(kinds(self.s), [])
        self.assertEqual(len([line for line in self.s.log if "cannot be outranked" in line]), 1)
        with self.subTest("said at most once in FORGET_SECONDS, however often it comes"):
            for _ in range(5):
                self.clock.advance(1)
                tell(self.s, {"djp3": (greatest, 1)})
            self.assertEqual(len([line for line in self.s.log if "cannot be outranked" in line]), 1)
            self.clock.advance(601)
            tell(self.s, {"djp3": (greatest, 1)})
            self.assertEqual(len([line for line in self.s.log if "cannot be outranked" in line]), 2)
            self.assertEqual((self.s.own_entry().incarnation, self.s.corrections), (before.incarnation, 0))

    def test_after_such_an_entry_another_grange_still_takes_what_this_one_sends(self):
        """R4.8: its messages stay well formed. The message it sends next is parsed by the reader every
        grange uses (R9.10) and taken; with the number adopted it would be refused with 400."""
        tell(self.s, {"djp3": (INT_LIMIT - 1, 1)})
        other = make_store("alice", self.clock)
        for msg in self.s.push_messages(GROUP, {"djp3": self.s.own_entry()}, (), ()):
            other.take_push(parse_gossip(msg.to_json()), source="djp3")
        self.assertEqual(held(other, "djp3"), (self.own, 1))

    def test_the_incarnation_just_below_the_greatest_is_still_outranked(self):
        """R4.8: seen + 1 is adopted for as long as it is a number a message may carry."""
        tell(self.s, {"djp3": (INT_LIMIT - 2, 1)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(INT_LIMIT - 1, 1, False))
        self.assertEqual(self.s.corrections, 1)
        other = make_store("alice", self.clock)
        for msg in self.s.push_messages(GROUP, {"djp3": self.s.own_entry()}, (), ()):
            other.take_push(parse_gossip(msg.to_json()), source="djp3")
        self.assertEqual(held(other, "djp3"), (INT_LIMIT - 1, 1))

    def test_it_adopts_its_clock_reading_when_that_is_later(self):
        """R4.8: max(now_ms, seen + 1) when the clock has moved past the incarnation seen."""
        self.clock.advance(10)
        tell(self.s, {"djp3": (self.own + 1, 1)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(2_000_010_000, 1, False))

    def test_its_own_incarnation_with_a_greater_counter_triggers_too(self):
        """R4.8: the trigger is an (incarnation, counter) strictly greater than its own."""
        tell(self.s, {"djp3": (self.own, 5)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(self.own + 1, 1, False))
        self.assertEqual(self.s.corrections, 1)

    def test_an_equal_entry_is_its_echo_and_a_lower_one_is_lag(self):
        """R4.8: neither triggers."""
        self.s.bump()
        with self.unchanged(self.s):
            tell(self.s, {"djp3": (self.own, 2)})
            tell(self.s, {"djp3": (self.own, 1)})
            tell(self.s, {"djp3": (self.own - 5, 50)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(self.own, 2, False))
        self.assertEqual((self.s.corrections, self.s.events), (0, []))

    def test_an_entry_for_its_own_id_never_lists_it_as_another_grange(self):
        """4.2: its own id is its own entry, whoever sends one."""
        tell(self.s, {"djp3": (self.own - 5, 50)})
        tell(self.s, {"djp3": (self.own + 5, 50)})
        self.assertEqual(listed(self.s), set())

    def test_one_exchange_heals_a_restart_after_a_backward_clock_step(self):
        """R4.8: within one repair exchange, as long as some peer still holds the old entry."""
        alice = make_store("alice", self.clock)
        old = self.own + 3_600_000
        tell(alice, {"djp3": (old, 4)})
        repair(self.s, alice)
        self.assertEqual(self.s.own_entry(), GrangeEntry(old + 1, 1, False))
        self.assertEqual(held(alice, "djp3"), (old, 4))             # the new entry in the request was ignored
        push(self.s, alice)                                         # the push of R6.11
        self.assertEqual(held(alice, "djp3"), (old + 1, 1))
        repair(self.s, alice)                                       # the echo in the answer triggers nothing
        self.assertEqual((self.s.corrections, self.s.duplicate_id), (1, False))

    def test_a_second_trigger_within_forget_seconds_means_a_duplicate_id(self):
        """R4.8 damping: it logs the address the entry arrived from, sets `duplicate_id`, and does not
        correct."""
        tell(self.s, {"djp3": (self.own + 10, 1)})
        corrected = self.s.own_entry()
        self.clock.advance(FORGET_SECONDS - 1)
        tell(self.s, {"djp3": (corrected.incarnation + 10, 1)}, source="100.64.0.6:7789")
        self.assertTrue(self.s.duplicate_id)
        self.assertTrue(self.s.health()["duplicate_id"])
        self.assertEqual(self.s.own_entry(), corrected)
        self.assertEqual((self.s.corrections, kinds(self.s)), (1, [LOCAL]))
        self.assertTrue(any("100.64.0.6:7789" in line for line in self.s.log), self.s.log)
        view = self.s.mesh_view(GROUP)
        self.assertEqual((view["duplicate_id"], view["duplicate_source"]), (True, "100.64.0.6:7789"))

    def test_it_does_not_correct_again_while_the_flag_is_set(self):
        """R4.8 damping."""
        tell(self.s, {"djp3": (self.own + 10, 1)})
        tell(self.s, {"djp3": (self.own + 100, 1)})
        corrected = self.s.own_entry()
        for step in range(5):
            self.clock.advance(100)
            tell(self.s, {"djp3": (self.own + 1_000_000 * (step + 1), 1)})
        self.assertEqual((self.s.own_entry(), self.s.corrections), (corrected, 1))
        self.assertTrue(self.s.duplicate_id)

    def test_a_trigger_more_than_forget_seconds_after_a_correction_corrects_again(self):
        """R4.8: only a second trigger within FORGET_SECONDS of a correction means a duplicate."""
        tell(self.s, {"djp3": (self.own + 10, 1)})
        self.clock.advance(FORGET_SECONDS + 1)
        self.s.expire()
        seen = self.s.now_ms() + 3_600_000
        tell(self.s, {"djp3": (seen, 1)})
        self.assertEqual(self.s.own_entry(), GrangeEntry(seen + 1, 1, False))
        self.assertEqual((self.s.corrections, self.s.duplicate_id), (2, False))

    def test_the_flag_clears_after_forget_seconds_with_no_further_greater_entry(self):
        """R4.8 damping: a further greater entry starts the wait again."""
        tell(self.s, {"djp3": (self.own + 10, 1)})
        tell(self.s, {"djp3": (self.own + 20, 1)})
        self.assertTrue(self.s.duplicate_id)
        self.clock.advance(300)
        tell(self.s, {"djp3": (self.own + 20, 1)})                  # still there: the flag stays
        self.clock.advance(FORGET_SECONDS - 1)
        self.s.expire()
        self.assertTrue(self.s.duplicate_id)
        self.clock.advance(2)
        self.s.expire()
        self.assertFalse(self.s.duplicate_id)
        self.assertFalse(self.s.health()["duplicate_id"])
        self.assertIsNone(self.s.mesh_view(GROUP)["duplicate_source"])
        self.assertEqual(self.s.corrections, 1)

    def test_two_stores_sharing_an_id_settle_after_a_bounded_number_of_corrections(self):
        """R4.8: two in the common case, one each, with the one holding the greater incarnation listed by the
        mesh and the other flagged."""
        don = self.s
        self.clock.advance(30)
        bob = make_store("djp3", self.clock)                        # a copied .env: a greater incarnation
        alice = make_store("alice", self.clock)
        for _ in range(40):                                         # two minutes through a shared peer
            self.clock.advance(3)
            don.bump(), bob.bump()
            repair(don, alice, GROUP, "100.64.0.5:7789", "100.64.0.6:7789")
            repair(bob, alice, GROUP, "100.64.0.8:7789", "100.64.0.6:7789")
        self.assertEqual((don.corrections, bob.corrections), (1, 1))
        self.assertGreater(bob.incarnation, don.incarnation)
        self.assertEqual((don.duplicate_id, bob.duplicate_id), (True, False))
        self.assertEqual(held(alice, "djp3")[0], bob.incarnation)
        self.assertTrue(any("100.64.0.6:7789" in line for line in don.log), don.log)    # a relay, as it may be


# ------------------------------------------------------------------------------------------- key entries (4.4)

@needs_openssl
class KeyEntryTest(StoreCase):
    """4.4, R4.14, R5.29 to R5.31: the key entry a grange remembers for a lead agent. A read-only agent's is
    remembered by the same rules in a list of its own (R4.24), and has its tests in test_read_only_agents.py;
    the ones here are of the two kinds side by side."""

    def setUp(self):
        self.don = Signer()                                 # the super user of `default`
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")

    def soon(self) -> int:
        return self.s.now_ms() + FIVE_MINUTES_MS

    # --------------------------------------------------------------------------------------- put, R5.29
    def test_the_first_entry_is_remembered_and_pushed_and_no_board_changes(self):
        """R5.30, R6.23, R5.33: 204, the entry remembered and pushed to all neighbours; a lead agent with a
        key and no statement is on no board, so the cursor stays."""
        self.s.put_key(self.lead.entry)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)
        (event,) = self.s.events
        self.assertEqual((event.kind, event.group, event.key_entry, event.source),
                         (KEY, GROUP, self.lead.entry, None))
        self.assertEqual((board(self.s), self.s.cursor), ({}, 1))

    def test_an_entry_for_a_group_not_carried_is_refused_with_409(self):
        """R5.39, R5.46: a grange takes nothing for a group it does not carry. A call for such a group is
        refused with 401 before the entry is looked at, so this is the Store's own word, for whatever else
        asks it."""
        entry = Signer().entry("alice-web", group="staging")
        with self.unchanged(self.s):
            self.refused(409, self.s.put_key, entry)

    def test_an_entry_for_a_group_with_no_super_user_key_is_refused_with_409(self):
        """R4.12, R5.46: the group is carried, with no key to verify against. A call for such a group is
        refused with 401 first; this is the Store's own word."""
        keyless = make_store("bob", self.clock)
        with self.unchanged(keyless):
            self.refused(409, keyless.put_key, self.lead.entry)

    def test_an_entry_the_super_user_did_not_sign_is_refused_with_403(self):
        """R5.29, R4.12."""
        with self.unchanged(self.s):
            self.refused(403, self.s.put_key, Signer().entry("alice-web"))
        self.assertIsNone(self.s.key_entry(GROUP, "alice-web"))

    def test_an_entry_changed_after_it_was_signed_is_refused_with_403(self):
        """R4.12, R4.10: another lead agent, another serial, or another key, and it no longer verifies."""
        entry = self.lead.entry
        for changed in (replace(entry, agent_id="bob-docs"), replace(entry, key_serial=2),
                        replace(entry, public_key=Signer().public)):
            with self.unchanged(self.s):
                self.refused(403, self.s.put_key, changed)

    def test_a_lower_serial_is_refused_with_409(self):
        """R5.29, R4.14."""
        first = self.lead.entry
        self.s.put_key(self.lead.new_key())
        with self.unchanged(self.s):
            self.refused(409, self.s.put_key, first)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web").key_serial, 2)

    def test_the_checks_come_in_the_order_of_r5_29(self):
        """R5.29: the signature, then the serial; and before either, whether this grange carries the group
        at all, which a call is asked first of all (R5.46)."""
        self.s.put_key(Lead(self.don, "alice-web", key_serial=2).entry)
        with self.unchanged(self.s):
            # another group, and not signed by anyone this grange knows: the group is asked first
            self.refused(409, self.s.put_key, Signer().entry("alice-web", group="staging"))
            # not signed by the super user, and a lower serial: the signature is asked first
            self.refused(403, self.s.put_key, Signer().entry("alice-web", key_serial=1))

    def test_a_higher_serial_is_taken_pushed_and_drops_the_statement_the_older_key_signed(self):
        """R4.14, R5.30, R5.6: the cursor moves, and the lead agent is off the board until it signs with the
        new key."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        self.assertIn("alice-web", board(self.s))
        cursor, events = self.s.cursor, len(self.s.events)
        second = self.lead.new_key()
        self.s.put_key(second)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), second)
        self.assertEqual(board(self.s), {})
        self.assertIsNone(self.s.statement(GROUP, "alice-web"))
        self.assertGreater(self.s.cursor, cursor)
        (event,) = self.s.events[events:]
        self.assertEqual((event.kind, event.group, event.key_entry, event.source), (KEY, GROUP, second, None))

    def test_the_same_entry_put_again_changes_nothing_and_is_pushed_again(self):
        """R5.30, R4.14: the statement stays and the cursor stays; the push is how the super user tries once
        more."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        before, events = everything(self.s), len(self.s.events)
        self.s.put_key(self.lead.entry)
        after = everything(self.s)
        self.assertEqual(after.pop("events"), before.pop("events") + 1)
        self.assertEqual(after, before)
        (event,) = self.s.events[events:]
        self.assertEqual((event.kind, event.key_entry.key_serial, event.key_entry.public_key),
                         (KEY, 1, self.lead.entry.public_key))

    def test_the_serial_and_the_key_make_the_same_entry_whatever_the_bytes_of_its_signature(self):
        """R4.14: signed a second time, the entry has other signature bytes, and changes nothing."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        again = self.don.entry("alice-web", GROUP, self.lead.signer.public, 1)
        self.assertNotEqual(again.sig, self.lead.entry.sig)
        cursor = self.s.cursor
        self.s.put_key(again)
        self.assertEqual((self.s.cursor, set(board(self.s))), (cursor, {"alice-web"}))
        with self.unchanged(self.s):
            self.s.take_push(message(entries=[again]), SOURCE)

    def test_another_key_with_the_serial_remembered_is_taken_when_it_is_put(self):
        """R4.14, R5.29: an entry that is put is taken when its serial is not lower. One with the serial
        remembered and another key takes the place of the one remembered; the statement held is dropped as it
        is for a higher serial, since the key now remembered did not sign it; and the serials of the statements
        taken under the first key are forgotten, so (1, 1) under the second key is then taken."""
        first_key, second_key = self.lead.signer, Signer()
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=15))
        cursor = self.s.cursor
        other = self.don.entry("alice-web", GROUP, second_key.public, 1)
        self.s.put_key(other)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), other)
        self.assertEqual(board(self.s), {})
        self.assertGreater(self.s.cursor, cursor)
        self.assertEqual(self.s.repair_request(GROUP).digest, {"alice-web": (1, 0)})
        self.assertEqual(lead_rows(self.s.mesh_view(GROUP)["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None}])
        late = first_key.statement("alice-web", 16, self.soon(), two_agents(), key_serial=1)
        with self.unchanged(self.s):                                # the first key no longer checks here
            self.refused(403, self.s.put_statement, late)
        self.s.put_statement(second_key.statement("alice-web", 1, self.soon(), two_agents(), key_serial=1))
        shown = board(self.s)["alice-web"]
        self.assertEqual((shown["key_serial"], shown["statement_serial"], shown["key"]), (1, 1, other.to_json()))

    def test_two_keys_with_one_serial_shut_a_grange_out_until_an_entry_with_a_higher_serial(self):
        """R4.14, R5.41: the other granges keep the first key, since gossip carries an entry on only for a
        higher serial, and refuse what the second signs, repair answers included. An entry with a higher
        serial is the way out, and every grange takes it."""
        other = make_store("alice", self.clock, superuser_key=self.don.public)
        for store in (self.s, other):
            store.put_key(self.lead.entry)
        second_key = Signer()
        same_serial = self.don.entry("alice-web", GROUP, second_key.public, 1)
        self.s.put_key(same_serial)
        with self.unchanged(other):                                 # by gossip such an entry is passed over
            other.take_push(message(entries=[same_serial]), SOURCE)
        self.assertEqual(other.key_entry(GROUP, "alice-web"), self.lead.entry)
        signed = second_key.statement("alice-web", 1, self.soon(), two_agents(), key_serial=1)
        self.s.put_statement(signed)
        (pushed,) = self.s.push_messages(GROUP, None, (), [signed])
        answer = self.s.answer_repair(other.repair_request(GROUP), "100.64.0.6:7789")
        self.assertEqual(answer.statements, (signed,))
        with self.unchanged(other):
            self.assertEqual(self.refused(403, other.take_push, pushed, SOURCE).counter, "statement")
            self.assertEqual(self.refused(403, other.take_repair_response, answer, SOURCE).counter, "statement")

        higher = self.don.entry("alice-web", GROUP, second_key.public, 2)       # the way out
        self.s.put_key(higher)
        repair(other, self.s)
        self.assertEqual(other.key_entry(GROUP, "alice-web"), higher)
        signed = second_key.statement("alice-web", 1, self.soon(), two_agents(), key_serial=2)
        self.s.put_statement(signed)
        for msg in self.s.push_messages(GROUP, None, (), [signed]):
            other.take_push(msg, SOURCE)
        self.assertEqual(board(other)["alice-web"], board(self.s)["alice-web"])
        self.assertEqual(board(other)["alice-web"]["key_serial"], 2)

    def test_a_refusal_leaves_the_entry_remembered_as_it_was(self):
        """R5.29: a refusal changes nothing."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        with self.unchanged(self.s):
            self.refused(403, self.s.put_key, Signer().entry("alice-web", key_serial=2))
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)

    # ------------------------------------------------------------------------------------ gossip, R4.14
    def test_an_entry_from_gossip_is_taken_when_none_is_remembered(self):
        """R4.14, R6.23: the first for a lead agent is taken and pushed on, but not back where it came from."""
        self.s.take_push(message(entries=[self.lead.entry]), "100.64.0.6:7789")
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)
        (event,) = self.s.events
        self.assertEqual((event.kind, event.group, event.key_entry, event.source),
                         (KEY, GROUP, self.lead.entry, "100.64.0.6:7789"))
        self.assertEqual(self.s.cursor, 1)

    def test_an_entry_from_gossip_with_a_higher_serial_is_taken_and_drops_the_statement(self):
        """R4.14, R6.23, R5.6."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        cursor, events = self.s.cursor, len(self.s.events)
        second = self.lead.new_key()
        self.s.take_push(message(entries=[second]), "100.64.0.6:7789")
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), second)
        self.assertEqual(board(self.s), {})
        self.assertGreater(self.s.cursor, cursor)
        (event,) = self.s.events[events:]
        self.assertEqual((event.kind, event.key_entry, event.source), (KEY, second, "100.64.0.6:7789"))

    def test_an_older_entry_from_gossip_is_passed_over(self):
        """R4.14, R5.41: no refusal, and nothing changes."""
        first = self.lead.entry
        self.s.put_key(self.lead.new_key())
        with self.unchanged(self.s):
            self.s.take_push(message(entries=[first]), SOURCE)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web").key_serial, 2)

    def test_the_entry_remembered_coming_again_by_gossip_changes_nothing_and_is_not_pushed_on(self):
        """R4.14, R6.23: only a higher serial, or the first, is pushed on."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents()))
        with self.unchanged(self.s):
            self.s.take_push(message(entries=[self.lead.entry]), SOURCE)

    def test_another_key_with_the_serial_remembered_is_passed_over_from_gossip(self):
        """R4.14: one that comes by gossip is taken when the serial is higher, or when none is remembered."""
        self.s.put_key(self.lead.entry)
        other = self.don.entry("alice-web", key_serial=1)
        with self.unchanged(self.s):
            self.s.take_push(message(entries=[other]), SOURCE)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)

    def test_after_a_new_key_a_statement_of_the_old_key_is_not_taken_and_one_of_the_new_key_is(self):
        """R4.14, R4.19, R5.1: the higher key serial is the newer, whatever the statement serial."""
        old = self.lead.signer
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=15))
        self.s.put_key(self.lead.new_key())
        late = old.statement("alice-web", 16, self.soon(), two_agents(), key_serial=1)
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_statement, late)
            self.s.take_push(message(statements=[late]), SOURCE)
        self.assertIn("2", refusal.message)                         # the serial it remembers (R5.1)
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=1))
        shown = board(self.s)["alice-web"]
        self.assertEqual((shown["key_serial"], shown["statement_serial"]), (2, 1))

    def test_a_grange_that_has_just_started_takes_whichever_entry_reaches_it_first(self):
        """R4.14, R5.31, R9.17: it remembers nothing, so it takes the older entry, and then the newer."""
        first = self.lead.entry
        second = self.lead.new_key()
        self.s.put_key(second)
        fresh = make_store("erin", self.clock, superuser_key=self.don.public)
        self.assertEqual(fresh.repair_request(GROUP).digest, {})
        fresh.take_push(message(entries=[first]), SOURCE)
        self.assertEqual(fresh.key_entry(GROUP, "alice-web"), first)
        repair(fresh, self.s)
        self.assertEqual(fresh.key_entry(GROUP, "alice-web"), second)
        with self.unchanged(fresh):
            fresh.take_push(message(entries=[first]), SOURCE)

    # ----------------------------------------------------------------- the two kinds of entry, R4.24
    def test_a_read_only_agents_entry_is_remembered_by_the_same_rules_in_a_list_of_its_own(self):
        """R4.14, R4.24, R5.29, R5.30: put, it is remembered and pushed as a lead agent's is, apart from the
        lead agents' entries; a higher serial takes its place, and a lower one is refused with 409."""
        reader = Reader(self.don, "alice-frolic")
        first = reader.entry
        self.s.put_key(self.lead.entry)
        self.s.put_key(first)
        self.assertEqual(self.s.key_entry(GROUP, "alice-frolic", READ_ONLY), first)
        self.assertIsNone(self.s.key_entry(GROUP, "alice-frolic"))                 # no lead agent of that id
        self.assertIsNone(self.s.key_entry(GROUP, "alice-web", READ_ONLY))         # and no read-only agent of this
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)
        event = self.s.events[-1]
        self.assertEqual((event.kind, event.group, event.key_entry, event.source), (KEY, GROUP, first, None))
        second = reader.new_key()
        self.s.put_key(second)
        self.assertEqual(self.s.key_entry(GROUP, "alice-frolic", READ_ONLY), second)
        self.assertEqual(self.s.events[-1].key_entry, second)
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_key, first)
        self.assertEqual((refusal.reason, refusal.detail), ("key_serial_lower", {"key_serial_remembered": 2}))
        request = self.s.repair_request(GROUP)
        self.assertEqual((request.digest, request.read_only_digest), ({"alice-web": (1, 0)}, {"alice-frolic": 2}))

    def test_an_entry_is_held_against_what_is_remembered_for_its_own_kind(self):
        """R5.29, R4.24: an id means one thing among lead agents and another among read-only agents, each with
        its own serials. With the lead agent `alice-web` at serial 3, a read-only agent's entry for the id
        `alice-web` with serial 1 is the first of its kind and is taken; and a lead agent's entry with serial
        2 is refused as lower, whatever the read-only agent's serial is."""
        lead = Lead(self.don, "alice-web", key_serial=3)
        self.s.put_key(lead.entry)
        self.s.put_statement(lead.statement(self.soon(), two_agents()))
        cursor = self.s.cursor
        reader = Reader(self.don, "alice-web")
        self.s.put_key(reader.entry)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.s.key_entry(GROUP, "alice-web", READ_ONLY)),
                         (lead.entry, reader.entry))
        self.assertEqual((self.s.cursor, set(board(self.s))), (cursor, {"alice-web"}))     # nothing was dropped
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_key, self.don.entry("alice-web", key_serial=2))
            self.assertEqual((refusal.reason, refusal.detail), ("key_serial_lower", {"key_serial_remembered": 3}))
            # a lead agent's entry is not a read-only agent's with another name on it: it does not verify
            self.refused(403, self.s.put_key, replace(lead.entry, kind=READ_ONLY))
            self.refused(403, self.s.put_key, replace(reader.entry, kind=keys.LEAD_AGENT))
        self.s.put_key(self.don.read_only_entry("alice-web", key_serial=2))        # 2 is higher among read-only agents
        self.assertEqual((self.s.key_entry(GROUP, "alice-web").key_serial,
                          self.s.key_entry(GROUP, "alice-web", READ_ONLY).key_serial), (3, 2))
        self.assertEqual((self.s.cursor, set(board(self.s))), (cursor, {"alice-web"}))

    def remember_1000(self) -> list:
        """1001 lead agents with an entry each, of which the Store is told the first 1000."""
        leads = [Lead(self.don, f"lead-{i:04d}") for i in range(1001)]
        for start in range(0, 1000, PER_MESSAGE):
            self.s.take_push(message(entries=[lead.entry for lead in leads[start:start + PER_MESSAGE]]), SOURCE)
        self.assertEqual((len(self.s.repair_request(GROUP).digest), self.s.overflow()), (1000, 0))
        return leads

    def test_an_entry_for_one_lead_agent_more_than_1000_is_passed_over_and_counted_from_gossip(self):
        """R5.17: key entries are remembered for at most 1000 lead agents; a further id is ignored and
        counted, with no refusal, and a statement of it is passed over like any whose entry is not here."""
        last = self.remember_1000()[1000]
        self.s.take_push(message(entries=[last.entry], statements=[last.statement(self.soon(), two_agents())]),
                         SOURCE)
        self.assertIsNone(self.s.key_entry(GROUP, last.id))
        self.assertEqual((len(self.s.repair_request(GROUP).digest), self.s.overflow()), (1000, 1))
        self.assertEqual(board(self.s), {})
        self.assertEqual(self.s.health()["overflow_ids"], 1)

    def test_an_entry_for_one_lead_agent_more_than_1000_is_refused_with_409_when_it_is_put(self):
        """R5.29, R5.17, R5.42: the last check. An entry for a lead agent not yet remembered, when the group
        already remembers 1000, is refused with 409, as `too_many_lead_agents` with `lead_agents_remembered`,
        and the id is counted like any beyond the cap. A lead agent that is remembered is not one more, so a
        new key for it is taken."""
        leads = self.remember_1000()
        last = leads[1000]
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_key, last.entry)
        self.assertEqual((refusal.reason, refusal.detail), ("too_many_lead_agents", {"lead_agents_remembered": 1000}))
        self.assertEqual(refusal.body(), {"error": refusal.message, "refusal_reason": "too_many_lead_agents",
                                          "lead_agents_remembered": 1000})
        self.assertIsNone(self.s.key_entry(GROUP, last.id))
        self.assertEqual((len(self.s.repair_request(GROUP).digest), self.s.overflow()), (1000, 1))
        with self.unchanged(self.s):                                # the signature is asked before the cap
            self.refused(403, self.s.put_key, Signer().entry(last.id))
        self.assertEqual(self.s.overflow(), 1)
        newer = leads[0].new_key()
        self.s.put_key(newer)
        self.assertEqual(self.s.key_entry(GROUP, leads[0].id), newer)
        self.assertEqual((len(self.s.repair_request(GROUP).digest), self.s.overflow()), (1000, 1))

    def test_1000_lead_agents_leave_the_room_for_read_only_agents_as_it_was(self):
        """R5.17, R4.24: key entries are remembered for at most 1000 lead agents and for at most 1000
        read-only agents, so a read-only agent is not one lead agent more: with 1000 lead agents remembered
        its entry is taken, put or from gossip, and nothing is counted."""
        self.remember_1000()
        put, told = Reader(self.don, "alice-frolic"), Reader(self.don, "alice-grange-viz")
        self.s.put_key(put.entry)
        self.s.take_push(message(entries=[told.entry]), SOURCE)
        self.assertEqual((self.s.key_entry(GROUP, put.id, READ_ONLY), self.s.key_entry(GROUP, told.id, READ_ONLY)),
                         (put.entry, told.entry))
        request = self.s.repair_request(GROUP)
        self.assertEqual((len(request.digest), request.read_only_digest, self.s.overflow()),
                         (1000, {"alice-frolic": 1, "alice-grange-viz": 1}, 0))


# -------------------------------------------------------------------------------------------- statements (4.5)

@needs_openssl
class PutStatementTest(StoreCase):
    """R5.1: what is taken through PUT /v1/statement, and the order of the checks."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("alice", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web", key_serial=7)
        self.s.put_key(self.lead.entry)
        self.now = self.s.now_ms()
        self.soon = self.now + FIVE_MINUTES_MS

    def signed(self, serial=1, expires_at=None, agents=None, signer=None, **fields):
        """A statement of alice-web. `fields` are those it names, whatever key signs it."""
        named = dict(lead_agent="alice-web", group=GROUP, key_serial=7)
        named.update(fields)
        return (signer or self.lead.signer).statement(
            named["lead_agent"], serial, self.soon if expires_at is None else expires_at,
            two_agents() if agents is None else agents, named["group"], named["key_serial"])

    def test_a_verified_statement_that_is_newer_and_in_time_is_taken(self):
        """R5.1, R5.3: 204, and the grange holds it."""
        stmt = self.signed(serial=12)
        self.s.put_statement(stmt)
        self.assertEqual(self.s.statement(GROUP, "alice-web"), stmt)
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 12)

    def test_a_group_not_carried_is_refused_with_409(self):
        """R4.18, R5.39, R5.46: a grange takes no statement for a group it does not carry. A call for such a
        group is refused with 401 before the statement is looked at, so this is the Store's own word, for
        whatever else asks it."""
        with self.unchanged(self.s):
            self.refused(409, self.s.put_statement, self.signed(group="staging"))

    def test_a_group_with_no_super_user_key_is_refused_with_409(self):
        """R4.12, R5.46: the group is carried, with no super user key for it, so nothing in it is verified.
        A call for such a group is refused with 401 first; this is the Store's own word."""
        keyless = make_store("bob", self.clock)
        with self.unchanged(keyless):
            self.refused(409, keyless.put_statement, self.signed())

    def test_no_entry_for_the_lead_agent_is_refused_with_409_and_says_none_is_remembered(self):
        """R5.1: so that the lead agent knows the entry has to be put first."""
        stranger = Lead(self.don, "bob-docs")                       # signed by the super user, never put here
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_statement, stranger.statement(self.soon, two_agents()))
        self.assertRegex(refusal.message, r"(?i)\bno(ne)?\b")

    def test_another_key_serial_is_refused_with_409_and_says_which_serial_is_remembered(self):
        """R5.1: whether the statement names an older key or one this grange has not got yet."""
        for key_serial in (6, 8):
            with self.unchanged(self.s):
                refusal = self.refused(409, self.s.put_statement, self.signed(key_serial=key_serial))
            self.assertIn("7", refusal.message)

    def test_a_signature_of_another_key_is_refused_with_403(self):
        """R5.1, R4.17."""
        with self.unchanged(self.s):
            self.refused(403, self.s.put_statement, self.signed(signer=Signer()))

    def test_a_statement_changed_after_it_was_signed_is_refused_with_403(self):
        """R4.17, R4.15: another state, another account, another serial, another time, an agent left out, or
        the agents in another order."""
        stmt = self.signed(serial=12)
        first, second = stmt.agents
        for changed in (replace(stmt, agents=(replace(first, state="idle"), second)),
                        replace(stmt, agents=(replace(first, github_account="bob"), second)),
                        replace(stmt, statement_serial=13),
                        replace(stmt, expires_at=stmt.expires_at + 1),
                        replace(stmt, agents=(first,)),
                        replace(stmt, agents=(second, first))):
            with self.unchanged(self.s):
                self.refused(403, self.s.put_statement, changed)

    def test_a_statement_signed_for_another_lead_agent_is_refused_with_403(self):
        """R4.17: the lead agent is in the signed text, so a statement cannot be moved to another."""
        other = Lead(self.don, "bob-docs", key_serial=7)
        self.s.put_key(other.entry)
        stmt = other.statement(self.soon, two_agents())
        with self.unchanged(self.s):
            self.refused(403, self.s.put_statement, replace(stmt, lead_agent="alice-web"))

    def test_an_expired_statement_is_refused_with_409_that_gives_both_times(self):
        """R5.1, R4.20, R4.21: the statement's time and this grange's clock. One that expires at this very
        moment has expired."""
        for expires_at in (self.now, self.now - 1, self.now - FIVE_MINUTES_MS):
            with self.unchanged(self.s):
                refusal = self.refused(409, self.s.put_statement, self.signed(expires_at=expires_at))
            self.assertIn(str(expires_at), refusal.message)
            self.assertIn(str(self.now), refusal.message)

    def test_a_statement_that_expires_in_a_millisecond_is_taken(self):
        """R4.20: it is held while the clock reads earlier than `expires_at`."""
        self.s.put_statement(self.signed(expires_at=self.now + 1))
        self.assertIn("alice-web", board(self.s))

    def test_more_than_72_hours_ahead_is_refused_with_409_that_gives_both_times(self):
        """R5.1, R4.20."""
        expires_at = self.now + HOURS_72_MS + 1
        with self.unchanged(self.s):
            refusal = self.refused(409, self.s.put_statement, self.signed(expires_at=expires_at))
        self.assertIn(str(expires_at), refusal.message)
        self.assertIn(str(self.now), refusal.message)

    def test_exactly_72_hours_ahead_is_taken(self):
        """R4.20: not taken is one that expires more than 72 hours ahead."""
        self.s.put_statement(self.signed(expires_at=self.now + HOURS_72_MS))
        self.assertEqual(board(self.s)["alice-web"]["expires_at"], self.now + HOURS_72_MS)

    def test_a_statement_that_is_not_newer_is_refused_with_409_that_gives_the_serials_on_both_sides(self):
        """R5.1, R4.19: an older one, and the same one again."""
        self.s.put_statement(self.signed(serial=419))
        for serial in (412, 419):
            with self.unchanged(self.s):
                refusal = self.refused(409, self.s.put_statement, self.signed(serial=serial))
            self.assertIn("419", refusal.message)
            self.assertIn(str(serial), refusal.message)

    def test_the_checks_come_in_the_order_of_r5_1(self):
        """R5.1: the entry, the signature, the time, and then whether it is newer; and before any of them,
        whether this grange carries the group at all, which a call is asked first of all (R5.46)."""
        self.s.put_statement(self.signed(serial=419))
        forger, late = Signer(), self.now - FIVE_MINUTES_MS
        with self.unchanged(self.s):
            # every fault at once, in a group this grange does not carry: the group
            self.refused(409, self.s.put_statement,
                         self.signed(serial=412, expires_at=late, signer=forger, group="staging", key_serial=6))
            # another key serial, a signature that does not check, expired, and not newer: the entry
            refusal = self.refused(409, self.s.put_statement,
                                   self.signed(serial=412, expires_at=late, signer=forger, key_serial=6))
            self.assertNotIn(str(self.now), refusal.message)
            self.assertNotIn("419", refusal.message)
            # a signature that does not check, expired, and not newer: the signature
            self.refused(403, self.s.put_statement, self.signed(serial=412, expires_at=late, signer=forger))
            # expired, and not newer: the time
            refusal = self.refused(409, self.s.put_statement, self.signed(serial=412, expires_at=late))
            self.assertIn(str(self.now), refusal.message)
            # too far ahead, and not newer: the time
            far = self.now + HOURS_72_MS + 1
            refusal = self.refused(409, self.s.put_statement, self.signed(serial=412, expires_at=far))
            self.assertIn(str(far), refusal.message)
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 419)

    def test_which_grange_a_statement_is_put_to_does_not_matter(self):
        """R5.1, R3.12: any grange that remembers the entry takes it."""
        desk = make_store("alice-desk", self.clock, superuser_key=self.don.public)
        desk.put_key(self.lead.entry)
        self.s.put_statement(self.signed(serial=14))
        desk.put_statement(self.signed(serial=15))
        self.assertEqual(board(desk)["alice-web"]["statement_serial"], 15)


@needs_openssl
class RefusalCodeTest(StoreCase):
    """R5.42: what a refused put says: the words, a code, and each number as a field of its own. The cap on
    lead agents, `too_many_lead_agents`, is with the other tests of that cap, in KeyEntryTest, and the cap on
    read-only agents, `too_many_read_only_agents`, in test_read_only_agents.py.

    Two of the codes here, `group_not_carried` and `group_without_superuser_key`, are in the first table of
    R5.42 and not in the third: a call is refused with 401 for them, before what it carries is looked at
    (R5.46). No call reaches the Store with either, and what the Store itself says of them is tested here."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("alice", self.clock, groups=((GROUP, self.don.public), ("staging", "")))
        self.lead = Lead(self.don, "alice-web", key_serial=7)
        self.s.put_key(self.lead.entry)
        self.now = self.s.now_ms()
        self.soon = self.now + FIVE_MINUTES_MS
        self.s.put_statement(self.signed(serial=419))

    def signed(self, serial=420, expires_at=None, signer=None, lead_agent="alice-web", group=GROUP, key_serial=7):
        """A statement of alice-web that names what is given, whatever key signs it."""
        return (signer or self.lead.signer).statement(lead_agent, serial, self.soon if expires_at is None else
                                                      expires_at, two_agents(), group, key_serial)

    def says(self, refusal: Refusal, reason: str, **fields) -> None:
        """The refusal has this code, these fields beside it and no others, and words for a person; and the
        object it is answered with is made of exactly those."""
        self.assertEqual((refusal.reason, refusal.detail), (reason, fields))
        self.assertIsInstance(refusal.message, str)
        self.assertTrue(refusal.message)
        self.assertEqual(refusal.body(), {"error": refusal.message, "refusal_reason": reason, **fields})
        self.assertIsNone(refusal.counter)                          # the counts of R5.14 are of gossip messages

    # ------------------------------------------------------------------------------- PUT /v1/statement
    def names_no_group_but(self, refusal: Refusal, asked: str) -> None:
        """R5.42: a refusal names no group but the one it was asked about. Up to release 1.3.0 this one
        had `groups`, the names of the groups this grange carries."""
        self.assertNotIn("groups", refusal.body())
        for carried in self.s.cfg.group_names:
            if carried != asked:
                self.assertNotIn(carried, repr(refusal.body()))

    def test_a_statement_for_a_group_not_carried_names_no_group_this_grange_carries(self):
        """R5.42: `group_not_carried`, and no field beside it."""
        refusal = self.refused(409, self.s.put_statement, self.signed(group="lab"))
        self.says(refusal, "group_not_carried")
        self.names_no_group_but(refusal, "lab")

    def test_a_statement_for_a_group_with_no_super_user_key(self):
        """R5.42: `group_without_superuser_key`, and no field beside it."""
        self.says(self.refused(409, self.s.put_statement, self.signed(group="staging")),
                  "group_without_superuser_key")

    def test_a_statement_of_a_lead_agent_with_no_key_entry(self):
        """R5.42: 409, `no_key_entry`, and no field beside it."""
        self.says(self.refused(409, self.s.put_statement, self.signed(lead_agent="bob-docs")), "no_key_entry")

    def test_a_statement_that_names_another_key_serial_is_told_the_one_remembered(self):
        """R5.42: 409, `key_serial_mismatch`, with `key_serial_remembered`."""
        for key_serial in (6, 8):
            self.says(self.refused(409, self.s.put_statement, self.signed(key_serial=key_serial)),
                      "key_serial_mismatch", key_serial_remembered=7)

    def test_a_statement_whose_signature_does_not_check(self):
        """R5.42: 403, `signature_invalid`, and no field beside it."""
        self.says(self.refused(403, self.s.put_statement, self.signed(signer=Signer())), "signature_invalid")

    def test_an_expired_statement_is_told_both_times(self):
        """R5.42: 409, `expired`, with `expires_at`, the statement's own, and `grange_clock`, this grange's
        clock when it refused, in the same milliseconds."""
        for expires_at in (self.now, self.now - FIVE_MINUTES_MS):
            self.says(self.refused(409, self.s.put_statement, self.signed(expires_at=expires_at)),
                      "expired", expires_at=expires_at, grange_clock=self.s.now_ms())
        self.clock.advance(7)                                       # the clock is read at the refusal
        self.says(self.refused(409, self.s.put_statement, self.signed(expires_at=self.now)),
                  "expired", expires_at=self.now, grange_clock=self.now + 7_000)

    def test_a_statement_that_expires_too_far_ahead_is_told_both_times(self):
        """R5.42: 409, `expires_too_far_ahead`, with `expires_at` and `grange_clock`."""
        expires_at = self.now + HOURS_72_MS + 1
        self.says(self.refused(409, self.s.put_statement, self.signed(expires_at=expires_at)),
                  "expires_too_far_ahead", expires_at=expires_at, grange_clock=self.s.now_ms())

    def test_a_statement_that_is_not_newer_is_told_the_serials_of_the_newest_taken(self):
        """R5.42: 409, `not_newer`, with `key_serial_taken` and `statement_serial_taken`, for an older one
        and for the same one again."""
        for serial in (412, 419):
            self.says(self.refused(409, self.s.put_statement, self.signed(serial=serial)),
                      "not_newer", key_serial_taken=7, statement_serial_taken=419)

    def test_the_serials_taken_are_told_after_the_statement_has_expired_too(self):
        """R5.42, R4.19: the serials are those of the newest taken, whether or not it is still held."""
        self.clock.advance(301)
        self.s.expire()
        self.assertEqual(board(self.s), {})
        again = self.signed(serial=419, expires_at=self.s.now_ms() + FIVE_MINUTES_MS)
        self.says(self.refused(409, self.s.put_statement, again),
                  "not_newer", key_serial_taken=7, statement_serial_taken=419)

    def test_a_refused_statement_names_the_first_check_that_failed(self):
        """R5.42, R5.1: the checks come in the order of R5.1, after the two of the group (R5.46)."""
        forger, late, far = Signer(), self.now - FIVE_MINUTES_MS, self.now + HOURS_72_MS + 1

        def reason(**fields) -> str:
            with self.assertRaises(Refusal) as caught:
                self.s.put_statement(self.signed(serial=412, **fields))
            return caught.exception.reason

        self.assertEqual(reason(group="lab", key_serial=6, signer=forger, expires_at=late), "group_not_carried")
        self.assertEqual(reason(group="staging", key_serial=6, signer=forger, expires_at=late),
                         "group_without_superuser_key")
        self.assertEqual(reason(lead_agent="bob-docs", signer=forger, expires_at=late), "no_key_entry")
        self.assertEqual(reason(key_serial=6, signer=forger, expires_at=late), "key_serial_mismatch")
        self.assertEqual(reason(signer=forger, expires_at=late), "signature_invalid")
        self.assertEqual(reason(expires_at=late), "expired")
        self.assertEqual(reason(expires_at=far), "expires_too_far_ahead")
        self.assertEqual(reason(), "not_newer")

    def test_the_example_of_r5_42(self):
        """R5.42, example: the lead agent signs statement 14 when the grange has taken 15, and is answered 409
        with the object the text gives, so it signs 16 without asking anything. One whose clock is ten minutes
        slow is answered `expired` with both times, and can say by how much the two clocks differ."""
        grange = make_store("alice", self.clock, superuser_key=self.don.public)
        lead = Lead(self.don, "alice-web")
        grange.put_key(lead.entry)
        grange.put_statement(lead.statement(self.soon, two_agents(), serial=15))
        refusal = self.refused(409, grange.put_statement, lead.statement(self.soon, two_agents(), serial=14))
        self.assertEqual(refusal.body(), {
            "error": "the statement has key serial 1 and statement serial 14; the newest this grange has taken "
                     "for alice-web has 1 and 15",
            "refusal_reason": "not_newer", "key_serial_taken": 1, "statement_serial_taken": 15})
        following = refusal.detail["statement_serial_taken"] + 1
        grange.put_statement(lead.statement(self.soon, two_agents(), serial=following))
        self.assertEqual(board(grange)["alice-web"]["statement_serial"], 16)

        slow_by = 600_000                                           # the lead agent's clock, ten minutes slow
        signed_at = grange.now_ms() - slow_by
        refusal = self.refused(409, grange.put_statement, lead.statement(signed_at + FIVE_MINUTES_MS, two_agents()))
        self.assertEqual(refusal.reason, "expired")
        self.assertEqual(refusal.detail["grange_clock"] - (refusal.detail["expires_at"] - FIVE_MINUTES_MS), slow_by)

    # ------------------------------------------------------------------------------------- PUT /v1/key
    def test_a_key_entry_for_a_group_not_carried_names_no_group_this_grange_carries(self):
        """R5.42: `group_not_carried`, and no field beside it, for an entry of either kind."""
        for entry in (self.don.entry("alice-web", group="lab"), self.don.read_only_entry("alice-frolic", group="lab")):
            refusal = self.refused(409, self.s.put_key, entry)
            self.says(refusal, "group_not_carried")
            self.names_no_group_but(refusal, "lab")

    def test_a_key_entry_for_a_group_with_no_super_user_key(self):
        """R5.42: `group_without_superuser_key`, and no field beside it."""
        self.says(self.refused(409, self.s.put_key, self.don.entry("alice-web", group="staging")),
                  "group_without_superuser_key")

    def test_a_key_entry_the_super_user_did_not_sign(self):
        """R5.42: 403, `signature_invalid`, and no field beside it."""
        self.says(self.refused(403, self.s.put_key, Signer().entry("alice-web", key_serial=8)), "signature_invalid")

    def test_a_key_entry_with_a_lower_serial_is_told_the_one_remembered(self):
        """R5.42: 409, `key_serial_lower`, with `key_serial_remembered`."""
        self.says(self.refused(409, self.s.put_key, self.don.entry("alice-web", key_serial=6)),
                  "key_serial_lower", key_serial_remembered=7)

    def test_a_refused_key_entry_names_the_first_check_that_failed(self):
        """R5.42, R5.29: the checks come in the order of R5.29, after the two of the group (R5.46)."""
        forger = Signer()
        for status, reason, entry in (
                (409, "group_not_carried", forger.entry("alice-web", group="lab", key_serial=6)),
                (409, "group_without_superuser_key", forger.entry("alice-web", group="staging", key_serial=6)),
                (403, "signature_invalid", forger.entry("alice-web", key_serial=6)),
                (409, "key_serial_lower", self.don.entry("alice-web", key_serial=6))):
            with self.unchanged(self.s):
                self.assertEqual(self.refused(status, self.s.put_key, entry).reason, reason)

    # ------------------------------------------------------------------------------------------ gossip
    def test_a_refused_gossip_message_has_no_code(self):
        """R5.42, R5.41: the codes are for the two puts. A gossip message refused for a key entry or for a
        statement is counted (R5.14), and has neither a code nor fields."""
        forged_entry = Signer().entry("bob-docs")
        forged_statement = self.signed(signer=Signer())
        for msg, counter in ((message(entries=[forged_entry]), "key"),
                             (message(statements=[forged_statement]), "statement")):
            for take in (self.s.take_push, self.s.answer_repair, self.s.take_repair_response):
                refusal = self.refused(403, take, msg, SOURCE)
                self.assertEqual((refusal.counter, refusal.reason, refusal.detail), (counter, None, {}))
                self.assertEqual(refusal.body(), {"error": refusal.message})


@needs_openssl
class ChangeAndRefreshTest(StoreCase):
    """R5.3: a change moves the cursor and is pushed; a refresh does neither."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("alice", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")
        self.s.put_key(self.lead.entry)
        self.soon = self.s.now_ms() + FIVE_MINUTES_MS

    def put(self, agents, expires_at=None) -> tuple:
        """The lead agent's next statement, put. Returns (whether the cursor moved, the events it gave, the
        statement)."""
        stmt = self.lead.statement(self.soon if expires_at is None else expires_at, agents)
        cursor, events = self.s.cursor, len(self.s.events)
        self.s.put_statement(stmt)
        self.assertGreaterEqual(self.s.cursor, cursor)
        return self.s.cursor > cursor, self.s.events[events:], stmt

    def test_the_first_statement_of_a_lead_agent_is_a_change(self):
        """R5.3, R5.6, R6.23: the cursor moves and the statement is pushed to all neighbours."""
        moved, events, stmt = self.put(two_agents())
        self.assertTrue(moved)
        (event,) = events
        self.assertEqual((event.kind, event.group, event.statement, event.source), (STATEMENT, GROUP, stmt, None))

    def test_the_same_agents_are_a_refresh(self):
        """R5.3: the cursor does not move and nothing is pushed, and the new statement is the one held."""
        self.put(two_agents())
        moved, events, stmt = self.put(two_agents(), expires_at=self.soon + 100_000)
        self.assertEqual((moved, events), (False, []))
        shown = board(self.s)["alice-web"]
        self.assertEqual((shown["statement_serial"], shown["expires_at"]), (2, self.soon + 100_000))
        self.assertEqual(self.s.statement(GROUP, "alice-web"), stmt)

    def test_the_same_agents_in_another_order_are_a_refresh(self):
        """R5.3: the same agents the same number of times, in any order. The statement held is the new one,
        so the board has its order."""
        first, second = two_agents()
        self.put([first, second])
        moved, events, _ = self.put([second, first])
        self.assertEqual((moved, events), (False, []))
        self.assertEqual(board(self.s)["alice-web"]["agents"], [second.to_json(), first.to_json()])

    def test_different_agents_are_a_change(self):
        """R5.3: a state that changed, an agent more, and an agent fewer."""
        first, second = two_agents()
        self.put([first, second])
        for agents in ([replace(first, state="idle"), second], [replace(first, state="idle"), second, first],
                       [second]):
            moved, events, stmt = self.put(agents)
            self.assertTrue(moved)
            self.assertEqual([(e.kind, e.statement) for e in events], [(STATEMENT, stmt)])

    def test_the_same_agent_a_different_number_of_times_is_a_change(self):
        """R5.3, R4.2: agents are a list, and two sessions with one name are two entries."""
        twin = agent("acme-web-pr-98 fix tests")
        self.assertTrue(self.put([twin, twin])[0])
        self.assertEqual(len(board(self.s)["alice-web"]["agents"]), 2)
        self.assertFalse(self.put([twin, twin])[0])
        self.assertTrue(self.put([twin])[0])

    def test_a_statement_taken_replaces_the_whole_list(self):
        """R4.19: an agent disappears when its lead agent stops listing it."""
        first, second = two_agents()
        self.put([first, second])
        self.put([second])
        self.assertEqual(board(self.s)["alice-web"]["agents"], [second.to_json()])

    def test_an_empty_list_shows_the_lead_agent_with_no_agents(self):
        """R4.20: a lead agent that is stopping signs an empty list, and shows with no agents."""
        self.put(two_agents())
        self.assertTrue(self.put([])[0])
        self.assertEqual(board(self.s)["alice-web"]["agents"], [])
        self.assertFalse(self.put([])[0])

    def test_a_state_never_seen_is_passed_through(self):
        """R4.1: grange must not reject a value it has not seen."""
        self.put([agent("acme-web-pr-98", "contemplating", "alice")])
        self.assertEqual(board(self.s)["alice-web"]["agents"][0]["state"], "contemplating")

    def test_a_statement_from_gossip_is_a_change_or_a_refresh_by_the_same_test(self):
        """R5.3, R6.23: a change is pushed on, but not back where it came from; a refresh is not."""
        first = self.lead.statement(self.soon, two_agents())
        self.s.take_push(message(statements=[first]), "100.64.0.7:7789")
        self.assertGreater(self.s.cursor, 1)
        (event,) = self.s.events[1:]
        self.assertEqual((event.kind, event.group, event.statement, event.source),
                         (STATEMENT, GROUP, first, "100.64.0.7:7789"))
        refresh = self.lead.statement(self.soon + 100_000, list(reversed(two_agents())))
        cursor, events = self.s.cursor, len(self.s.events)
        self.s.take_push(message(statements=[refresh]), "100.64.0.7:7789")
        self.assertEqual((self.s.cursor, len(self.s.events)), (cursor, events))
        self.assertEqual(self.s.statement(GROUP, "alice-web"), refresh)
        change = self.lead.statement(self.soon, two_agents()[:1])
        self.s.take_push(message(statements=[change]), "100.64.0.7:7789")
        self.assertGreater(self.s.cursor, cursor)
        self.assertEqual(self.s.events[-1].statement, change)

    def test_the_first_statement_after_one_expired_is_a_change(self):
        """R5.3: it is the first this grange holds of the lead agent."""
        self.put(two_agents(), expires_at=self.s.now_ms() + 10_000)
        self.clock.advance(10)
        self.s.expire()
        self.assertEqual(board(self.s), {})
        moved, events, _ = self.put(two_agents(), expires_at=self.s.now_ms() + FIVE_MINUTES_MS)
        self.assertTrue(moved)
        self.assertEqual(len(events), 1)

    def test_a_statement_put_once_the_one_held_has_expired_is_a_change_before_the_ticker_has_run_too(self):
        """R5.3, R4.20: a grange holds a statement while its clock reads earlier than `expires_at`. One put at
        or after that time is the first it holds of the lead agent, so it is a change and is pushed, whether
        or not the expired one has been cleared away yet."""
        self.put(two_agents(), expires_at=self.s.now_ms() + 10_000)
        self.clock.advance(10)                                      # its time has come; nothing has run since
        moved, events, stmt = self.put(two_agents(), expires_at=self.s.now_ms() + FIVE_MINUTES_MS)
        self.assertTrue(moved)
        self.assertEqual([(e.kind, e.statement) for e in events], [(STATEMENT, stmt)])

    def test_a_statement_from_gossip_once_the_one_held_has_expired_is_a_change_before_the_ticker_has_run_too(self):
        """R5.3, R4.20: by the same test for one that comes by gossip, so it is pushed on."""
        self.put(two_agents(), expires_at=self.s.now_ms() + 10_000)
        self.clock.advance(10)
        stmt = self.lead.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents())
        cursor, events = self.s.cursor, len(self.s.events)
        self.s.take_push(message(statements=[stmt]), SOURCE)
        self.assertGreater(self.s.cursor, cursor)
        self.assertEqual([(e.kind, e.statement, e.source) for e in self.s.events[events:]],
                         [(STATEMENT, stmt, SOURCE)])


@needs_openssl
class NewerStatementTest(StoreCase):
    """R4.19: the newer statement, and the serials a grange keeps."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("alice", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")
        self.s.put_key(self.lead.entry)

    def soon(self) -> int:
        return self.s.now_ms() + FIVE_MINUTES_MS

    def test_the_higher_statement_serial_is_the_newer(self):
        """R4.19: one more than the last is enough, and a gap is as good."""
        for serial in (12, 13, 40):
            self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=serial))
            self.assertEqual(board(self.s)["alice-web"]["statement_serial"], serial)
        self.refused(409, self.s.put_statement, self.lead.statement(self.soon(), two_agents(), serial=39))

    def test_the_higher_key_serial_is_the_newer_whatever_the_statement_serial(self):
        """R4.19."""
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=15))
        self.s.put_key(self.lead.new_key())
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=1))
        shown = board(self.s)["alice-web"]
        self.assertEqual((shown["key_serial"], shown["statement_serial"]), (2, 1))

    def test_a_grange_holds_at_most_one_statement_of_a_lead_agent(self):
        """R4.19."""
        for serial in (1, 2, 3):
            self.s.put_statement(self.lead.statement(self.soon(), [agent(f"acme-web-pr-{serial}")], serial=serial))
        (group,) = self.s.picture()["groups"]
        self.assertEqual([(lead["lead_agent"], lead["statement_serial"]) for lead in group["lead_agents"]],
                         [("alice-web", 3)])

    def test_the_serials_of_the_newest_taken_are_kept_after_it_has_expired(self):
        """R4.19: so an older or an equal one is not taken afterwards, put or from gossip, and the next is."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + 60_000, two_agents(), serial=5))
        self.clock.advance(61)
        self.s.expire()
        self.assertEqual(board(self.s), {})
        self.assertEqual(self.s.repair_request(GROUP).digest, {"alice-web": (1, 5)})
        for serial in (4, 5):
            again = self.lead.statement(self.soon(), two_agents(), serial=serial)
            with self.unchanged(self.s):
                refusal = self.refused(409, self.s.put_statement, again)
                self.s.take_push(message(statements=[again]), SOURCE)
            self.assertIn("5", refusal.message)
        cursor = self.s.cursor
        self.s.put_statement(self.lead.statement(self.soon(), two_agents(), serial=6))
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 6)
        self.assertGreater(self.s.cursor, cursor)

    def test_a_grange_that_has_just_started_takes_whichever_statement_reaches_it_first(self):
        """R4.19: it has taken nothing; repair then brings it the newest (R5.40)."""
        older = self.lead.statement(self.soon(), two_agents(), serial=3)
        newest = self.lead.statement(self.soon(), two_agents()[:1], serial=5)
        self.s.put_statement(newest)
        fresh = make_store("erin", self.clock, superuser_key=self.don.public)
        fresh.take_push(message(entries=[self.lead.entry], statements=[older]), SOURCE)
        self.assertEqual(board(fresh)["alice-web"]["statement_serial"], 3)
        repair(fresh, self.s)
        self.assertEqual(board(fresh)["alice-web"]["statement_serial"], 5)
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 5)


@needs_openssl
class StatementExpiryTest(StoreCase):
    """R4.20, R4.21: a statement stands until the time signed into it, by this grange's clock."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("alice", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")
        self.s.put_key(self.lead.entry)

    def test_a_statement_is_dropped_when_the_clock_reaches_expires_at(self):
        """R4.20, R5.6: held while the clock reads earlier than `expires_at`; at that time the tick drops
        it, and the cursor moves."""
        expires_at = self.s.now_ms() + 60_000
        self.s.put_statement(self.lead.statement(expires_at, two_agents()))
        self.clock.advance(59)
        cursor = self.s.cursor
        self.s.expire()
        self.assertEqual((set(board(self.s)), self.s.cursor), ({"alice-web"}, cursor))
        self.assertEqual(self.s.statement(GROUP, "alice-web").expires_at, expires_at)
        self.clock.advance(1)
        self.assertEqual(self.s.now_ms(), expires_at)
        self.s.expire()
        self.assertEqual(board(self.s), {})
        self.assertIsNone(self.s.statement(GROUP, "alice-web"))
        self.assertGreater(self.s.cursor, cursor)

    def test_no_view_shows_a_statement_from_its_time_on(self):
        """R4.20, R5.5, R5.20, R5.36: no view shows a statement from that time on, whatever has or has not run
        since: not the board, not `/v1/mesh`, not `/v1/mesh/gossip`. The drop itself, and with it the cursor,
        comes with the grange's next tick."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + 60_000, two_agents(), serial=12))
        self.clock.advance(60)                                      # the moment itself; nothing has run since
        cursor = self.s.cursor
        self.assertEqual(board(self.s), {})
        self.assertIsNone(self.s.statement(GROUP, "alice-web"))
        self.assertEqual(lead_rows(self.s.mesh_view(GROUP)["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": None, "agents": None}])
        view = self.s.gossip_view(GROUP, "alice-web")
        self.assertEqual((view.key_entries, view.statements), ((self.lead.entry,), ()))
        self.assertEqual(self.s.cursor, cursor)                     # looking drops nothing
        self.s.expire()                                             # the tick
        self.assertGreater(self.s.cursor, cursor)

    def test_the_drop_and_the_cursor_come_with_the_next_thing_taken_when_that_is_before_the_tick(self):
        """R4.20: the drop itself, and with it the cursor, comes with the grange's next tick or the next thing
        it takes. Here the next thing is a push that brings a grange's entry and no statement."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + 60_000, two_agents()))
        self.clock.advance(60)
        cursor = self.s.cursor
        tell(self.s, {"bob": (100, 5)})
        self.assertGreater(self.s.cursor, cursor)
        cursor = self.s.cursor
        self.s.expire()                                             # and the tick finds nothing left to drop
        self.assertEqual(self.s.cursor, cursor)

    def test_a_key_entry_put_is_a_next_thing_taken_and_brings_the_drop_and_the_cursor_too(self):
        """R4.20: the drop itself, and with it the cursor, comes with the grange's next tick or the next thing
        it takes. Here the next thing is a key entry put for another lead agent, which by itself moves no
        cursor (R5.6)."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + 60_000, two_agents()))
        self.clock.advance(60)                                      # its time has come; no tick since
        cursor = self.s.cursor
        other = Lead(self.don, "bob-docs")
        self.s.put_key(other.entry)
        self.assertGreater(self.s.cursor, cursor)
        self.assertEqual((self.s.key_entry(GROUP, "bob-docs"), board(self.s)), (other.entry, {}))
        cursor = self.s.cursor
        self.s.expire()                                             # and the tick finds nothing left to drop
        self.assertEqual(self.s.cursor, cursor)

    def test_expiry_goes_by_the_wall_clock_alone(self):
        """R4.20, R6.22: a machine that slept with its stopwatch stopped drops what expired meanwhile."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents()))
        self.clock.set_wall(self.clock.wall() + 2700)               # 45 minutes asleep; monotonic stood still
        self.s.expire()
        self.assertEqual(board(self.s), {})

    def test_a_statement_that_has_expired_is_not_sent_again(self):
        """R4.20, R5.40: an answer carries none that has expired by the answerer's own clock."""
        self.s.put_statement(self.lead.statement(self.s.now_ms() + 60_000, two_agents()))
        fresh = make_store("erin", self.clock, superuser_key=self.don.public)
        self.clock.advance(60)                                      # its time has come; nothing has tidied up yet
        answer = self.s.answer_repair(fresh.repair_request(GROUP))
        self.assertEqual((len(answer.key_entries), answer.statements), (1, ()))
        self.s.expire()
        answer = self.s.answer_repair(fresh.repair_request(GROUP))
        self.assertEqual((len(answer.key_entries), answer.statements), (1, ()))

    def test_a_statement_that_has_expired_is_not_taken_from_gossip(self):
        """R4.20, R5.41: passed over, with no refusal."""
        late = self.lead.statement(self.s.now_ms(), two_agents())
        with self.unchanged(self.s):
            self.s.take_push(message(statements=[late]), SOURCE)

    def test_the_72_hours_hold_for_gossip_too(self):
        """R4.20, R5.41: one more than 72 hours ahead is passed over; one exactly 72 hours ahead is taken."""
        too_far = self.lead.statement(self.s.now_ms() + HOURS_72_MS + 1, two_agents(), serial=9)
        with self.unchanged(self.s):
            self.s.take_push(message(statements=[too_far]), SOURCE)
        at_most = self.lead.statement(self.s.now_ms() + HOURS_72_MS, two_agents(), serial=1)
        self.s.take_push(message(statements=[at_most]), SOURCE)
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 1)

    def test_a_slow_clock_shows_a_statement_that_much_longer(self):
        """R4.21: a clock that is off moves an expiry by as much, on that machine alone."""
        slow_clock = FakeClock(wall=self.clock.wall() - 20)
        slow = make_store("bob", slow_clock, superuser_key=self.don.public)
        stmt = self.lead.statement(self.s.now_ms() + 60_000, two_agents())
        self.s.put_statement(stmt)
        slow.take_push(message(entries=[self.lead.entry], statements=[stmt]), SOURCE)
        dropped = {}
        for second in range(1, 100):
            self.clock.advance(1), slow_clock.advance(1)
            for store in (self.s, slow):
                store.expire()
                if not board(store):
                    dropped.setdefault(store.grange_id, second)
        self.assertEqual(dropped, {"alice": 60, "bob": 80})

    def test_a_grange_that_expires_from_the_list_takes_no_statement_with_it(self):
        """R6.4: a board lists lead agents, and a statement stands until it expires, whichever granges are
        up."""
        tell(self.s, {"bob": (100, 5)})
        self.s.put_statement(self.lead.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents()))
        shown, cursor = board(self.s), self.s.cursor
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.assertEqual(self.s.expire(), ["bob"])
        self.assertEqual((board(self.s), self.s.cursor), (shown, cursor))


# ---------------------------------------------------------------------------------------- gossip messages (5.3)

@needs_openssl
class RefusedAndPassedOverTest(StoreCase):
    """R5.41: what in a gossip message refuses the whole of it, and what is passed over."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("bob", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")
        self.other = Lead(self.don, "bob-docs")
        self.soon = self.s.now_ms() + FIVE_MINUTES_MS

    def test_a_statement_is_taken_with_the_entry_that_checks_it_in_one_message(self):
        """R5.41: `granges` is merged first, then the key entries, then the statements."""
        stmt = self.lead.statement(self.soon, two_agents(), serial=12)
        self.s.take_push(message({"alice": (100, 5)}, [self.lead.entry], [stmt]), SOURCE)
        self.assertEqual(listed(self.s), {"alice"})
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)
        self.assertEqual(board(self.s)["alice-web"]["statement_serial"], 12)
        self.assertEqual(sorted(kinds(self.s)), sorted([GRANGE, KEY, STATEMENT]))

    def test_a_statement_under_a_new_key_is_taken_with_that_key_in_one_message(self):
        """R5.41, R4.14: the entry drops the old statement, and the statement after it is taken."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon, two_agents(), serial=15))
        second = self.lead.new_key()
        self.s.take_push(message(entries=[second], statements=[self.lead.statement(self.soon, two_agents())]), SOURCE)
        shown = board(self.s)["alice-web"]
        self.assertEqual((shown["key_serial"], shown["statement_serial"], shown["key"]), (2, 1, second.to_json()))

    def test_statements_are_taken_each_in_its_order(self):
        """R5.41: of two of one lead agent in one message, the newer is the one held, whichever comes first."""
        one = self.lead.statement(self.soon, two_agents(), serial=1)
        two = self.lead.statement(self.soon, two_agents()[:1], serial=2)
        for statements in ([two, one], [one, two]):
            store = make_store("carol", self.clock, superuser_key=self.don.public)
            store.take_push(message(entries=[self.lead.entry], statements=statements), SOURCE)
            self.assertEqual(board(store)["alice-web"]["statement_serial"], 2)

    def test_a_key_entry_the_super_user_did_not_sign_refuses_the_whole_message(self):
        """R5.41: 403, counted as `rejected.key`, and nothing in it is merged: not the granges, not the
        entry that is good, not the statement that checks."""
        forged = Signer().entry("alice-web")
        good = self.other.statement(self.soon, two_agents())
        for entries in ([self.other.entry, forged], [forged, self.other.entry]):
            with self.unchanged(self.s):
                refusal = self.refused(403, self.s.take_push, message({"alice": (100, 5)}, entries, [good]), SOURCE)
            self.assertEqual(refusal.counter, "key")
        self.assertEqual(listed(self.s), set())
        self.assertIsNone(self.s.key_entry(GROUP, "bob-docs"))

    def test_a_key_entry_that_is_not_newer_is_passed_over_before_its_signature_is_checked(self):
        """R5.41: an entry that is not newer, with a lower serial than the entry remembered or with the serial
        remembered, is passed over, and whatever is passed over is passed over before its signature is
        checked. So one with a signature that does not check is no fault and costs a grange nothing, while
        one with a higher serial is checked, and refuses the message."""
        self.s.put_key(Lead(self.don, "alice-web", key_serial=2).entry)
        forger = Signer()
        with mock.patch.object(keys, "verify", wraps=keys.verify) as verify:
            for serial in (1, 2):
                with self.unchanged(self.s):
                    try:
                        self.s.take_push(message(entries=[forger.entry("alice-web", key_serial=serial)]), SOURCE)
                    except Refusal as refusal:
                        self.fail(f"serial {serial} is not newer, and the message was refused with "
                                  f"{refusal.status}: {refusal.message}")
            self.assertEqual(verify.call_count, 0)
        with self.unchanged(self.s):
            refusal = self.refused(403, self.s.take_push, message(entries=[forger.entry("alice-web", key_serial=3)]),
                                   SOURCE)
        self.assertEqual(refusal.counter, "key")

    def test_a_key_entry_in_a_group_with_no_super_user_key_refuses_the_message(self):
        """R4.12, R5.41: a grange with no super user key for a group verifies nothing in it."""
        keyless = make_store("carol", self.clock)
        with self.unchanged(keyless):
            refusal = self.refused(403, keyless.take_push, message({"alice": (100, 5)}, [self.lead.entry]), SOURCE)
        self.assertEqual(refusal.counter, "key")
        with self.unchanged(keyless):
            reader = Reader(self.don, "alice-frolic")
            self.assertEqual(self.refused(403, keyless.take_push, message(entries=[reader.entry]), SOURCE).counter,
                             "key")

    def test_a_read_only_agents_entry_is_taken_from_a_message_beside_a_lead_agents(self):
        """R5.41, R4.24: a key entry in a message is a lead agent's or a read-only agent's, and each is taken
        in its order with the rest of the message. The read-only agent's is on no board and moves no
        cursor: the cursor is where the same message without it leaves it."""
        reader = Reader(self.don, "alice-frolic")
        stmt = self.lead.statement(self.soon, two_agents(), serial=12)
        without = make_store("bob", self.clock, superuser_key=self.don.public)
        without.take_push(message({"alice": (100, 5)}, [self.lead.entry], [stmt]), SOURCE)
        self.s.take_push(message({"alice": (100, 5)}, [reader.entry, self.lead.entry], [stmt]), SOURCE)
        self.assertEqual(listed(self.s), {"alice"})
        self.assertEqual(self.s.key_entry(GROUP, "alice-frolic", READ_ONLY), reader.entry)
        self.assertEqual(self.s.key_entry(GROUP, "alice-web"), self.lead.entry)
        self.assertEqual(sorted(board(self.s)), ["alice-web"])
        self.assertEqual((self.s.cursor, self.s.picture()), (without.cursor, without.picture()))
        self.assertEqual(sorted(kinds(self.s)), sorted([GRANGE, KEY, KEY, STATEMENT]))
        self.assertEqual([e.key_entry for e in self.s.events if e.kind == KEY], [reader.entry, self.lead.entry])

    def test_a_read_only_agents_entry_the_super_user_did_not_sign_refuses_the_whole_message(self):
        """R5.41, R4.24: 403, counted as `rejected.key`, and nothing in it is merged. A lead agent's entry sent
        as a read-only agent's, and the other way round, is such an entry: its signature is over the other
        text (R4.12)."""
        reader = Reader(self.don, "alice-frolic")
        good = self.other.statement(self.soon, two_agents())
        for bad in (Signer().read_only_entry("alice-frolic"), replace(self.lead.entry, kind=READ_ONLY),
                    replace(reader.entry, kind=keys.LEAD_AGENT), replace(reader.entry, agent_id="alice-grange-viz"),
                    replace(reader.entry, key_serial=2)):
            for entries in ([self.other.entry, bad], [bad, self.other.entry]):
                with self.unchanged(self.s):
                    refusal = self.refused(403, self.s.take_push, message({"alice": (100, 5)}, entries, [good]),
                                           SOURCE)
                self.assertEqual(refusal.counter, "key")
            with self.unchanged(self.s):
                self.assertEqual(self.refused(403, self.s.answer_repair, message(entries=[bad], digest={}),
                                              SOURCE).counter, "key")
                self.assertEqual(self.refused(403, self.s.take_repair_response, message(entries=[bad], digest={}),
                                              SOURCE).counter, "key")
        self.assertEqual(listed(self.s), set())
        self.assertIsNone(self.s.key_entry(GROUP, "bob-docs"))
        self.assertEqual(self.s.repair_request(GROUP).read_only_digest, {})

    def test_each_kind_of_entry_is_held_against_what_is_remembered_for_its_own_kind(self):
        """R5.41, R4.24: with the lead agent `alice-web` at serial 3 and a read-only agent of the same id at
        serial 1, a lead agent's entry with serial 2 or 3 is not newer and is passed over before its signature
        is checked, though the read-only agent's serial is lower; and a read-only agent's entry with serial 2
        is newer among its own kind, so it is checked, and one the super user did not sign refuses the
        message, though the lead agent's serial is higher."""
        lead = Lead(self.don, "alice-web", key_serial=3)
        reader = Reader(self.don, "alice-web")
        self.s.take_push(message(entries=[lead.entry, reader.entry]), SOURCE)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.s.key_entry(GROUP, "alice-web", READ_ONLY)),
                         (lead.entry, reader.entry))
        forger = Signer()
        with mock.patch.object(keys, "verify", wraps=keys.verify) as verify:
            for stale in (forger.entry("alice-web", key_serial=2), forger.entry("alice-web", key_serial=3),
                          forger.read_only_entry("alice-web", key_serial=1)):
                with self.unchanged(self.s):
                    try:
                        self.s.take_push(message(entries=[stale]), SOURCE)
                    except Refusal as refusal:
                        self.fail(f"an entry that is not newer among its own kind was refused with "
                                  f"{refusal.status}: {refusal.message}")
            self.assertEqual(verify.call_count, 0)
            with self.unchanged(self.s):
                refusal = self.refused(403, self.s.take_push,
                                       message(entries=[forger.read_only_entry("alice-web", key_serial=2)]), SOURCE)
            self.assertEqual((refusal.counter, verify.call_count), ("key", 1))
        newer = self.don.read_only_entry("alice-web", key_serial=2)                # and one the super user signed
        self.s.take_push(message(entries=[newer]), SOURCE)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.s.key_entry(GROUP, "alice-web", READ_ONLY)),
                         (lead.entry, newer))

    def test_a_statement_is_checked_against_a_lead_agents_entry_and_never_a_read_only_agents(self):
        """R4.24, R4.17, R5.41: a read-only agent signs calls and nothing else. A statement signed with its key
        under its id has no lead agent's entry to be checked against, so it is passed over like any whose
        entry is not here; and with a lead agent of the same id remembered it is checked against that lead
        agent's key, fails, and refuses the message."""
        reader = Reader(self.don, "alice-frolic")
        self.s.put_key(reader.entry)
        stmt = reader.statement(self.soon, two_agents())
        with self.unchanged(self.s):
            self.s.take_push(message(statements=[stmt]), SOURCE)
            self.s.take_push(message(entries=[reader.entry], statements=[stmt]), SOURCE)
            self.assertEqual(self.refused(409, self.s.put_statement, stmt).reason, "no_key_entry")
        namesake = Lead(self.don, "alice-frolic")
        self.s.put_key(namesake.entry)
        with self.unchanged(self.s):
            self.assertEqual(self.refused(403, self.s.take_push, message(statements=[stmt]), SOURCE).counter,
                             "statement")
            self.assertEqual(self.refused(403, self.s.put_statement, stmt).reason, "signature_invalid")
        self.assertEqual(board(self.s), {})

    def test_a_statement_whose_signature_does_not_check_refuses_the_whole_message(self):
        """R5.41: 403, counted as `rejected.statement`, and nothing in it is merged."""
        self.s.put_key(self.lead.entry)
        forged = Signer().statement("alice-web", 16, self.soon, [agent("acme-web-pr-98", account="erin")])
        good = self.other.statement(self.soon, two_agents())
        for statements in ([good, forged], [forged, good]):
            msg = message({"alice": (100, 5)}, [self.other.entry], statements)
            with self.unchanged(self.s):
                refusal = self.refused(403, self.s.take_push, msg, SOURCE)
            self.assertEqual(refusal.counter, "statement")
        self.assertEqual(listed(self.s), set())
        self.assertIsNone(self.s.key_entry(GROUP, "bob-docs"))
        self.assertEqual(board(self.s), {})

    def test_a_forged_statement_is_refused_when_its_entry_comes_in_the_same_message(self):
        """R5.41: the entry is the one this grange would remember by the time the statement is taken."""
        forged = Signer().statement("alice-web", 1, self.soon, two_agents())
        with self.unchanged(self.s):
            refusal = self.refused(403, self.s.take_push, message(entries=[self.lead.entry], statements=[forged]),
                                   SOURCE)
        self.assertEqual(refusal.counter, "statement")

    def test_a_statement_changed_on_the_way_refuses_the_message(self):
        """R5.41, R4.17."""
        self.s.put_key(self.lead.entry)
        stmt = self.lead.statement(self.soon, two_agents())
        changed = replace(stmt, agents=stmt.agents[:1])
        with self.unchanged(self.s):
            self.assertEqual(self.refused(403, self.s.take_push, message(statements=[changed]), SOURCE).counter,
                             "statement")

    def test_a_repair_request_and_a_repair_answer_are_refused_the_same_way(self):
        """R5.41, R5.10: a repair answer with such a fault is not used, and nothing in it is merged."""
        self.s.put_key(self.lead.entry)
        forged = Signer().statement("alice-web", 16, self.soon, two_agents())
        faulty = message({"alice": (100, 5)}, [self.other.entry], [forged], digest={})
        with self.unchanged(self.s):
            self.assertEqual(self.refused(403, self.s.answer_repair, faulty, SOURCE).counter, "statement")
            self.assertEqual(self.refused(403, self.s.merge_repair_response, faulty, SOURCE).counter, "statement")
            self.assertEqual(self.refused(403, self.s.take_repair_response, faulty, SOURCE).counter, "statement")
        unsigned = message({"alice": (100, 5)}, [Signer().entry("bob-docs")], digest={})
        with self.unchanged(self.s):
            self.assertEqual(self.refused(403, self.s.answer_repair, unsigned, SOURCE).counter, "key")
            self.assertEqual(self.refused(403, self.s.take_repair_response, unsigned, SOURCE).counter, "key")

    def test_a_statement_that_is_not_newer_is_passed_over_before_its_signature_is_checked(self):
        """R5.41: an old serial with a signature that does not check is no fault; it costs a grange nothing."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon, two_agents(), serial=15))
        for serial in (13, 15):
            broken = Signer().statement("alice-web", serial, self.soon, [agent("acme-web-pr-98", account="erin")])
            with self.unchanged(self.s):
                self.s.take_push(message(statements=[broken]), SOURCE)
            true = self.lead.statement(self.soon, two_agents()[:1], serial=serial)
            with self.unchanged(self.s):
                self.s.take_push(message(statements=[true]), SOURCE)

    def test_whatever_is_passed_over_is_passed_over_before_its_signature_is_checked(self):
        """R5.41: a statement that is not newer, one under a lower key serial, one whose key serial has no
        entry here yet, one that has expired, and one that expires too far ahead, each with a signature that
        does not check: no refusal, nothing changes, and no signature is checked for it."""
        current = Lead(self.don, "alice-web", key_serial=2)
        self.s.put_key(current.entry)
        self.s.put_statement(current.statement(self.soon, two_agents(), serial=15))
        forger, now, its_own = Signer(), self.s.now_ms(), [agent("acme-web-pr-98", account="erin")]
        broken = [forger.statement("alice-web", 13, self.soon, its_own, key_serial=2),              # not newer
                  forger.statement("alice-web", 15, self.soon, its_own, key_serial=2),              # the same again
                  forger.statement("alice-web", 16, self.soon, its_own, key_serial=1),              # a lower key serial
                  forger.statement("alice-web", 16, self.soon, its_own, key_serial=3),              # no entry yet
                  forger.statement("bob-docs", 1, self.soon, its_own, key_serial=1),                # no entry at all
                  forger.statement("alice-web", 16, now, its_own, key_serial=2),                    # expired
                  forger.statement("alice-web", 16, now - FIVE_MINUTES_MS, its_own, key_serial=2),
                  forger.statement("alice-web", 16, now + HOURS_72_MS + 1, its_own, key_serial=2)]  # too far ahead
        with mock.patch.object(keys, "verify", wraps=keys.verify) as verify:
            for statement in broken:
                with self.unchanged(self.s):
                    self.s.take_push(message(statements=[statement]), SOURCE)
            with self.unchanged(self.s):
                self.s.take_push(message(statements=broken), SOURCE)                # and all in one message
                self.s.answer_repair(message(statements=broken, digest=self.s.repair_request(GROUP).digest), SOURCE)
            self.assertEqual(verify.call_count, 0)
            in_time = forger.statement("alice-web", 16, self.soon, its_own, key_serial=2)   # and one that is not
            with self.unchanged(self.s):                                                    # passed over: checked
                self.assertEqual(self.refused(403, self.s.take_push, message(statements=[in_time]), SOURCE).counter,
                                 "statement")
            self.assertEqual(verify.call_count, 1)

    def test_a_statement_under_a_lower_key_serial_than_the_entry_remembered_is_passed_over(self):
        """R5.41: a replaced key signed it."""
        old = self.lead.signer
        self.s.put_key(self.lead.new_key())
        late = old.statement("alice-web", 16, self.soon, two_agents(), key_serial=1)
        with self.unchanged(self.s):
            self.s.take_push(message(statements=[late]), SOURCE)

    def test_a_statement_whose_key_serial_has_no_entry_here_yet_is_passed_over(self):
        """R5.41, R4.17: it cannot be checked yet, which is not the same as failing."""
        ahead = Lead(self.don, "alice-web", key_serial=2)
        with self.unchanged(self.s):                                # no entry at all for the lead agent
            self.s.take_push(message(statements=[self.lead.statement(self.soon, two_agents())]), SOURCE)
        self.s.put_key(self.lead.entry)
        with self.unchanged(self.s):                                # serial 1 remembered, and it names serial 2
            self.s.take_push(message(statements=[ahead.statement(self.soon, two_agents())]), SOURCE)
        self.s.take_push(message(entries=[ahead.entry], statements=[ahead.statement(self.soon, two_agents())]),
                         SOURCE)                                    # and it is taken once the entry has come
        self.assertEqual(board(self.s)["alice-web"]["key_serial"], 2)

    def test_a_statement_that_has_expired_or_expires_too_far_ahead_is_passed_over(self):
        """R5.41, R4.20."""
        self.s.put_key(self.lead.entry)
        for expires_at in (self.s.now_ms(), self.s.now_ms() - 1, self.s.now_ms() + HOURS_72_MS + 1):
            with self.unchanged(self.s):
                self.s.take_push(message(statements=[self.lead.statement(expires_at, two_agents())]), SOURCE)

    def test_what_is_passed_over_does_not_stop_the_rest_of_the_message(self):
        """R5.41: no refusal, so the granges, the entries, and the other statements are taken."""
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(self.soon, two_agents(), serial=15))
        stale = self.lead.statement(self.soon, two_agents()[:1], serial=13)
        late = self.lead.statement(self.s.now_ms(), two_agents()[:1], serial=16)
        good = self.other.statement(self.soon, two_agents())
        self.s.take_push(message({"alice": (100, 5)}, [self.other.entry], [stale, late, good]), SOURCE)
        self.assertEqual(listed(self.s), {"alice"})
        shown = board(self.s)
        self.assertEqual((shown["alice-web"]["statement_serial"], shown["bob-docs"]["statement_serial"]), (15, 1))


@needs_openssl
class RepairTest(StoreCase):
    """R5.10, R5.40: the repair request, its answer, and the push that follows."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.a = make_store("alice", self.clock, superuser_key=self.don.public)     # the one that answers
        self.r = make_store("bob", self.clock, superuser_key=self.don.public)       # the one that asks
        self.soon = self.a.now_ms() + FIVE_MINUTES_MS

    def give(self, store, lead: Lead, serial=None, expires_at=None) -> None:
        """Put a lead agent's entry to a Store, and its statement with `serial` if one is given."""
        store.put_key(lead.entry)
        if serial is not None:
            store.put_statement(lead.signer.statement(lead.id, serial, expires_at or self.soon, two_agents(), GROUP,
                                                      lead.key_serial))

    def test_a_repair_request_carries_the_whole_list_and_the_two_digests_and_nothing_else(self):
        """R5.10, R5.40, R5.34: its own entry included, its `lead_agent_digest` and its
        `read_only_agent_digest`; no key entries and no statements."""
        tell(self.r, {"carol": (100, 5)})
        self.give(self.r, Lead(self.don, "alice-web"), serial=12)
        self.r.put_key(Reader(self.don, "alice-frolic").entry)
        self.r.bump()
        request = self.r.repair_request(GROUP)
        self.assertEqual((request.proto, request.group, request.sender), (PROTO, GROUP, "bob"))
        self.assertEqual(request.granges, {"bob": self.r.own_entry(), "carol": GrangeEntry(100, 5, False)})
        self.assertEqual(request.granges["bob"].counter, 2)
        self.assertEqual(request.digest, {"alice-web": (1, 12)})
        self.assertEqual(request.read_only_digest, {"alice-frolic": 1})
        self.assertEqual((request.key_entries, request.statements, request.is_repair), ((), (), True))
        self.assertRegex(request.superuser_hash, r"^sha256:[0-9a-f]{64}$")
        self.assertIsNone(make_store("carol", self.clock).repair_request(GROUP).superuser_hash)
        group = request.to_json()["group"]
        self.assertEqual((group["lead_agent_digest"], group["read_only_agent_digest"]),
                         ({"alice-web": [1, 12]}, {"alice-frolic": 1}))
        self.assertEqual(parse_gossip(request.to_json()), request)

    def test_a_grange_that_remembers_nothing_sends_both_digests_empty(self):
        """R5.10, R5.31: a repair has both digests whatever they hold; after a restart they list nobody, so
        the answer brings every entry."""
        request = self.r.repair_request(GROUP)
        self.assertEqual((request.digest, request.read_only_digest, request.is_repair), ({}, {}, True))
        group = request.to_json()["group"]
        self.assertEqual((group["lead_agent_digest"], group["read_only_agent_digest"]), ({}, {}))
        answer = self.a.answer_repair(request)
        self.assertEqual((answer.digest, answer.read_only_digest, answer.is_repair), ({}, {}, True))
        self.assertEqual(parse_gossip(answer.to_json()), answer)

    def test_the_digest_gives_for_each_entry_remembered_its_serial_and_the_newest_statement_under_it(self):
        """R5.40: [key_serial, statement_serial]; 0 when none was taken under that key, and the serial of one
        that was, whether or not it is still held."""
        lead = Lead(self.don, "alice-web")

        def digest() -> tuple:
            return self.r.repair_request(GROUP).digest["alice-web"]

        self.assertEqual(self.r.repair_request(GROUP).digest, {})
        self.give(self.r, lead)
        self.assertEqual(digest(), (1, 0))
        self.give(self.r, lead, serial=12, expires_at=self.r.now_ms() + 60_000)
        self.assertEqual(digest(), (1, 12))
        self.clock.advance(60)
        self.r.expire()
        self.assertEqual((board(self.r), digest()), ({}, (1, 12)))
        self.r.put_key(lead.new_key())
        self.assertEqual(digest(), (2, 0))
        self.give(self.r, lead, serial=1, expires_at=self.r.now_ms() + 60_000)
        self.assertEqual(digest(), (2, 1))

    def test_the_digest_of_read_only_agents_gives_for_each_entry_remembered_its_serial_alone(self):
        """R5.40, R4.24: the `key_serial` of the entry remembered, a number alone, since a read-only agent has
        no statement; that of a removal when a removal is what is remembered (R4.23). Lead agents are not in
        it, and read-only agents are not in the digest of lead agents."""
        reader = Reader(self.don, "alice-frolic")

        def digests() -> tuple:
            request = self.r.repair_request(GROUP)
            return request.digest, request.read_only_digest

        self.assertEqual(digests(), ({}, {}))
        self.r.put_key(reader.entry)
        self.assertEqual(digests(), ({}, {"alice-frolic": 1}))
        self.give(self.r, Lead(self.don, "alice-web"), serial=12)
        self.r.put_key(Reader(self.don, "alice-grange-viz").entry)
        self.assertEqual(digests(), ({"alice-web": (1, 12)}, {"alice-frolic": 1, "alice-grange-viz": 1}))
        self.r.put_key(reader.new_key())
        self.assertEqual(digests()[1], {"alice-frolic": 2, "alice-grange-viz": 1})
        self.r.remove_key(reader.removal())
        self.assertEqual(digests(), ({"alice-web": (1, 12)}, {"alice-frolic": 3, "alice-grange-viz": 1}))
        self.assertEqual(self.r.repair_request(GROUP).to_json()["group"]["read_only_agent_digest"],
                         {"alice-frolic": 3, "alice-grange-viz": 1})

    def test_an_answer_carries_exactly_the_read_only_agents_entries_the_requester_lacks(self):
        """R5.40: the answer carries the answerer's own `read_only_agent_digest`, and in `key_entries` each
        read-only agent's entry whose serial is higher than the requester's digest gives, or whose id the
        digest does not list, a removal among them (R4.23). The requester then pushes what the answer's
        digest shows the answerer to lack. No board changes and no cursor moves (R4.24)."""
        a, r = self.a, self.r
        reader = {name: Reader(self.don, name) for name in ("same", "unknown", "new-key", "ahead", "only-here",
                                                            "removed", "removed-there")}
        for store in (a, r):                                        # the same on both sides
            for name in ("same", "removed", "removed-there"):
                store.put_key(reader[name].entry)
        a.put_key(reader["unknown"].entry)                          # the requester has never heard of it
        r.put_key(reader["new-key"].entry)                          # the requester has the older key,
        a.put_key(reader["new-key"].new_key())                      # and the answerer the newer
        a.put_key(reader["ahead"].entry)                            # the answerer has the older key,
        r.put_key(reader["ahead"].new_key())                        # and the requester the newer
        r.put_key(reader["only-here"].entry)                        # the answerer has never heard of it
        gone = reader["removed"].removal()
        a.remove_key(gone)                                          # removed, and the requester has not heard
        gone_there = reader["removed-there"].removal()
        r.remove_key(gone_there)                                    # removed, and the answerer has not heard
        self.give(a, Lead(self.don, "same"), serial=3)              # a lead agent of one of these ids, on one side
        cursors = (a.cursor, r.cursor)

        answer = a.answer_repair(r.repair_request(GROUP), "100.64.0.8:7789")
        self.assertEqual(answer.read_only_digest, a.repair_request(GROUP).read_only_digest)
        self.assertEqual(answer.read_only_digest, {"same": 1, "unknown": 1, "new-key": 2, "ahead": 1, "removed": 2,
                                                   "removed-there": 1})
        self.assertEqual(answer.digest, {"same": (1, 3)})
        self.assertEqual(sorted((e.agent_id, e.key_serial, e.removed) for e in answer.key_entries if e.read_only),
                         [("new-key", 2, False), ("removed", 2, True), ("unknown", 1, False)])
        self.assertEqual([(e.lead_agent, e.key_serial) for e in answer.key_entries if not e.read_only], [("same", 1)])
        self.assertEqual([(st.lead_agent, st.statement_serial) for st in answer.statements], [("same", 3)])

        entries, statements = r.take_repair_response(answer, "100.64.0.6:7789")
        self.assertEqual(sorted((e.agent_id, e.key_serial, e.removed, e.read_only) for e in entries),
                         [("ahead", 2, False, True), ("only-here", 1, False, True), ("removed-there", 2, True, True)])
        self.assertEqual(statements, [])
        for msg in r.push_messages(GROUP, None, entries, statements):
            self.assertEqual((msg.is_repair, msg.digest, msg.read_only_digest), (False, None, None))
            a.take_push(msg, "100.64.0.8:7789")
        for name in reader:
            self.assertEqual(a.key_entry(GROUP, name, READ_ONLY), r.key_entry(GROUP, name, READ_ONLY), name)
        self.assertEqual((a.key_entry(GROUP, "removed", READ_ONLY), a.key_entry(GROUP, "removed-there", READ_ONLY)),
                         (gone, gone_there))
        self.assertEqual(a.key_entry(GROUP, "ahead", READ_ONLY).key_serial, 2)
        self.assertEqual(a.repair_request(GROUP).read_only_digest, r.repair_request(GROUP).read_only_digest)
        self.assertEqual(a.repair_request(GROUP).read_only_digest,
                         {"same": 1, "unknown": 1, "new-key": 2, "ahead": 2, "only-here": 1, "removed": 2,
                          "removed-there": 2})
        self.assertEqual((a.cursor, sorted(board(a))), (cursors[0], ["same"]))     # nothing moved on the answerer
        self.assertEqual(sorted(board(r)), ["same"])                # the requester's one change is the statement
        answer = a.answer_repair(r.repair_request(GROUP))           # and then there is nothing more to exchange
        self.assertEqual((answer.key_entries, answer.statements, r.take_repair_response(answer)), ((), (), ([], [])))

    def test_the_answerer_merges_the_list_of_the_request(self):
        """R5.10: the receiver merges the list, so a repair makes the requester known."""
        self.a.answer_repair(self.r.repair_request(GROUP), "100.64.0.8:7789")
        self.assertEqual(held(self.a, "bob"), self.r.own_entry().version())
        (event,) = self.a.events
        self.assertEqual((event.kind, event.grange, event.source), (GRANGE, "bob", "100.64.0.8:7789"))

    def test_an_answer_carries_the_whole_list_the_digest_and_exactly_what_the_requester_lacks(self):
        """R5.10, R5.40: each entry with a higher serial than the requester's digest gives, or for a lead agent
        it does not list; each statement held that is newer than it gives, or of a lead agent it does not list;
        none that has expired. Then the requester pushes what the answer's digest shows the answerer to
        lack."""
        a, r = self.a, self.r
        lead = {name: Lead(self.don, name) for name in ("same", "unknown", "new-key", "older", "newer", "ahead",
                                                        "only-here", "no-statement", "expired")}
        for store in (a, r):                                        # the same on both sides
            self.give(store, lead["same"], serial=3)
            self.give(store, lead["older"], serial=3)
            self.give(store, lead["newer"], serial=7)
        self.give(a, lead["unknown"], serial=1)                     # the requester has never heard of it
        self.give(a, lead["older"], serial=5)                       # the requester's statement is the older
        self.give(r, lead["newer"], serial=9)                       # the requester's statement is the newer
        self.give(r, lead["only-here"], serial=1)                   # the answerer has never heard of it
        self.give(a, lead["no-statement"])                          # an entry, and no statement
        self.give(a, lead["expired"], serial=1, expires_at=a.now_ms() + 10_000)
        self.give(r, lead["new-key"], serial=4)                     # the requester has the older key,
        lead["new-key"].new_key()
        self.give(a, lead["new-key"], serial=1)                     # and the answerer the newer
        self.give(a, lead["ahead"], serial=9)                       # the answerer has the older key,
        r.put_key(lead["ahead"].new_key())                          # and the requester the newer
        tell(a, {"carol": (100, 5)})
        self.clock.advance(11)                                      # the one short statement expires

        answer = a.answer_repair(r.repair_request(GROUP), "100.64.0.8:7789")
        self.assertEqual((answer.group, answer.sender, answer.is_repair), (GROUP, "alice", True))
        self.assertEqual(answer.granges, {"alice": a.own_entry(), "bob": r.own_entry(),
                                          "carol": GrangeEntry(100, 5, False)})
        self.assertEqual(answer.digest, a.repair_request(GROUP).digest)
        self.assertEqual(answer.digest, {"same": (1, 3), "unknown": (1, 1), "new-key": (2, 1), "older": (1, 5),
                                         "newer": (1, 7), "ahead": (1, 9), "no-statement": (1, 0), "expired": (1, 1)})
        self.assertEqual(sorted((e.lead_agent, e.key_serial) for e in answer.key_entries),
                         [("expired", 1), ("new-key", 2), ("no-statement", 1), ("unknown", 1)])
        self.assertEqual(sorted((s.lead_agent, s.key_serial, s.statement_serial) for s in answer.statements),
                         [("new-key", 2, 1), ("older", 1, 5), ("unknown", 1, 1)])

        entries, statements = r.take_repair_response(answer, "100.64.0.6:7789")
        self.assertEqual(sorted((e.lead_agent, e.key_serial) for e in entries), [("ahead", 2), ("only-here", 1)])
        self.assertEqual(sorted((s.lead_agent, s.statement_serial) for s in statements),
                         [("newer", 9), ("only-here", 1)])
        self.assertEqual(held(r, "alice"), a.own_entry().version())
        self.assertEqual(held(r, "carol"), (100, 5))

        for msg in r.push_messages(GROUP, None, entries, statements):
            self.assertFalse(msg.is_repair)
            a.take_push(msg, "100.64.0.8:7789")
        a.expire(), r.expire()
        self.assertEqual(a.picture()["groups"], r.picture()["groups"])
        self.assertEqual(sorted(board(a)), ["new-key", "newer", "older", "only-here", "same", "unknown"])
        for name in lead:
            self.assertEqual(a.key_entry(GROUP, name), r.key_entry(GROUP, name), name)
        self.assertEqual(a.key_entry(GROUP, "ahead").key_serial, 2)
        self.assertEqual(board(a)["newer"]["statement_serial"], 9)

    def test_two_granges_that_hold_the_same_exchange_nothing(self):
        """R5.40: nothing the requester lacks, and nothing to push after."""
        lead, reader = Lead(self.don, "alice-web"), Reader(self.don, "alice-frolic")
        for store in (self.a, self.r):
            self.give(store, lead, serial=12)
            store.put_key(reader.entry)
        answer = self.a.answer_repair(self.r.repair_request(GROUP))
        self.assertEqual((answer.key_entries, answer.statements), ((), ()))
        self.assertEqual((answer.digest, answer.read_only_digest), ({"alice-web": (1, 12)}, {"alice-frolic": 1}))
        self.assertEqual(self.r.take_repair_response(answer), ([], []))

    def test_one_exchange_leaves_both_sides_equal(self):
        """R5.10: one round trip plus at most one push."""
        alice_web, bob_docs = Lead(self.don, "alice-web"), Lead(self.don, "bob-docs")
        self.give(self.a, alice_web, serial=12)
        self.give(self.r, bob_docs, serial=40)
        self.a.put_key(Reader(self.don, "alice-frolic").entry)
        self.r.put_key(Reader(self.don, "alice-grange-viz").entry)
        repair(self.r, self.a)
        for store in (self.a, self.r):
            self.assertEqual({name: (lead["key_serial"], lead["statement_serial"])
                              for name, lead in board(store).items()}, {"alice-web": (1, 12), "bob-docs": (1, 40)})
            self.assertEqual(store.repair_request(GROUP).read_only_digest, {"alice-frolic": 1, "alice-grange-viz": 1})
        self.assertEqual(self.a.picture()["groups"], self.r.picture()["groups"])
        self.assertEqual(self.a.repair_request(GROUP).digest, self.r.repair_request(GROUP).digest)
        self.assertEqual((listed(self.a), listed(self.r)), ({"bob"}, {"alice"}))

    def test_a_refresh_crosses_by_repair(self):
        """R5.40, R5.3: a refresh is not pushed; the digest shows who lacks it, and no cursor moves for it."""
        lead = Lead(self.don, "alice-web")
        for store in (self.a, self.r):
            self.give(store, lead, serial=12)
        refresh = lead.signer.statement("alice-web", 13, self.soon + 100_000, two_agents())
        self.a.put_statement(refresh)
        cursors = (self.a.cursor, self.r.cursor)
        repair(self.r, self.a)
        self.assertEqual(self.r.statement(GROUP, "alice-web"), refresh)
        self.assertEqual((self.a.cursor, self.r.cursor), cursors)

    def test_merging_an_answer_gives_back_its_events_for_the_caller_to_dispatch(self):
        """R5.10: the requester merges the answer, and what it took is pushed on when the caller says."""
        lead = Lead(self.don, "alice-web")
        self.give(self.a, lead, serial=12)
        answer = self.a.answer_repair(self.r.repair_request(GROUP))
        followup, events = self.r.merge_repair_response(answer, "100.64.0.6:7789")
        self.assertEqual(followup, ([], []))
        self.assertEqual(board(self.r)["alice-web"]["statement_serial"], 12)
        self.assertEqual(self.r.events, [])
        self.assertEqual(sorted(event.kind for event in events), sorted([GRANGE, KEY, STATEMENT]))
        self.assertEqual({event.source for event in events}, {"100.64.0.6:7789"})
        self.r.dispatch(events)
        self.assertEqual(self.r.events, events)

    def test_a_push_carries_what_it_is_given_and_neither_digest(self):
        """R5.10: any or all of entries in `granges`, key entries of either kind, and statements; and
        neither digest, whatever the sender remembers."""
        lead, reader = Lead(self.don, "alice-web"), Reader(self.don, "alice-frolic")
        self.a.put_key(Lead(self.don, "bob-docs").entry)
        self.a.put_key(Reader(self.don, "alice-grange-viz").entry)
        stmt = lead.statement(self.soon, two_agents())
        (msg,) = self.a.push_messages(GROUP, {"alice": self.a.own_entry()}, [lead.entry, reader.entry], [stmt])
        self.assertEqual((msg.proto, msg.group, msg.sender, msg.digest, msg.read_only_digest, msg.is_repair),
                         (PROTO, GROUP, "alice", None, None, False))
        self.assertEqual((msg.granges, msg.key_entries, msg.statements),
                         ({"alice": self.a.own_entry()}, (lead.entry, reader.entry), (stmt,)))
        self.assertEqual(sorted(msg.to_json()["group"]), sorted([
            "name", "group_superuser_public_key_hash", "sending_grange", "granges", "key_entries",
            "lead_agent_statements"]))
        self.assertEqual(parse_gossip(msg.to_json()), msg)
        self.assertEqual(self.a.push_messages(GROUP), [])
        self.r.take_push(msg, "100.64.0.6:7789")
        self.assertEqual((listed(self.r), set(board(self.r))), ({"alice"}, {"alice-web"}))
        self.assertEqual(self.r.key_entry(GROUP, "alice-frolic", READ_ONLY), reader.entry)

    def test_a_push_of_the_statement_of_4_5_is_3779_bytes(self):
        """5.3: the statement of 4.5 is 3551 bytes, and the push that carries it 3779."""
        lead = Lead(self.don, "alice-web")
        stmt = lead.statement(1798034700000, two_agents(), serial=12)
        (msg,) = self.a.push_messages(GROUP, None, (), [stmt])
        self.assertEqual((json_size(stmt.to_json()), json_size(msg.to_json())), (3551, 3779))


@needs_openssl
class CapsTest(StoreCase):
    """R5.17: senders trim to the caps, and the rest follows in later messages."""

    @classmethod
    def setUpClass(cls):
        cls.don = Signer()
        cls.clock = FakeClock()                                 # no test here moves it
        cls.soon = int(cls.clock.wall() * 1000) + FIVE_MINUTES_MS
        cls.leads = [Lead(cls.don, f"lead-{i:04d}") for i in range(250)]
        cls.entries = [lead.entry for lead in cls.leads]
        cls.statements = [lead.statement(cls.soon, two_agents()[:1]) for lead in cls.leads]
        key = Signer().public                                   # one key will do for them all: none signs here
        # 300 read-only agents, with ids of twelve characters, as `alice-frolic` is
        cls.readers = [cls.don.read_only_entry(f"reader-{i:05d}", public_key=key) for i in range(300)]

    def within_the_caps(self, msg) -> None:
        self.assertLessEqual(len(msg.key_entries), PER_MESSAGE)
        self.assertLessEqual(len(msg.statements), PER_MESSAGE)
        self.assertLessEqual(json_size(msg.to_json()), MEBIBYTE)

    def test_a_push_holds_at_most_200_key_entries_and_the_rest_follow(self):
        """R5.17."""
        s = make_store("alice", self.clock, superuser_key=self.don.public)
        messages = s.push_messages(GROUP, {"alice": s.own_entry()}, self.entries, ())
        self.assertGreater(len(messages), 1)
        for msg in messages:
            self.within_the_caps(msg)
        self.assertEqual(sorted(e.lead_agent for msg in messages for e in msg.key_entries),
                         [lead.id for lead in self.leads])
        self.assertEqual([msg.granges for msg in messages if msg.granges], [{"alice": s.own_entry()}])

    def test_a_push_holds_at_most_200_statements_and_the_rest_follow(self):
        """R5.17."""
        s = make_store("alice", self.clock, superuser_key=self.don.public)
        messages = s.push_messages(GROUP, None, (), self.statements)
        self.assertGreater(len(messages), 1)
        for msg in messages:
            self.within_the_caps(msg)
        self.assertEqual(sorted(st.lead_agent for msg in messages for st in msg.statements),
                         [lead.id for lead in self.leads])

    def test_a_push_is_at_most_1_mib_and_the_rest_follow(self):
        """R5.17: 200 key entries and 200 statements are within the counts, and more than 1 MiB together."""
        s = make_store("alice", self.clock, superuser_key=self.don.public)
        entries, statements = self.entries[:PER_MESSAGE], self.statements[:PER_MESSAGE]
        self.assertGreater(sum(json_size(item.to_json()) for item in entries + statements), MEBIBYTE)
        messages = s.push_messages(GROUP, None, entries, statements)
        self.assertGreater(len(messages), 1)
        for msg in messages:
            self.within_the_caps(msg)
        self.assertEqual(sorted(e.lead_agent for msg in messages for e in msg.key_entries),
                         [lead.id for lead in self.leads[:PER_MESSAGE]])
        self.assertEqual(sorted(st.lead_agent for msg in messages for st in msg.statements),
                         [lead.id for lead in self.leads[:PER_MESSAGE]])
        receiver = make_store("bob", self.clock, superuser_key=self.don.public)
        for msg in messages:                                        # sent in their order, all of it is taken
            receiver.take_push(msg, SOURCE)
        self.assertEqual(len(board(receiver)), PER_MESSAGE)

    def test_a_repair_answer_is_trimmed_and_later_exchanges_bring_the_rest(self):
        """R5.17, R5.40: the list and the digests go whole each time; as many key entries and statements as
        fit go in this exchange, and the rest in later ones."""
        a = make_store("alice", self.clock, superuser_key=self.don.public)
        r = make_store("bob", self.clock, superuser_key=self.don.public)
        for entry, stmt in zip(self.entries, self.statements):
            a.put_key(entry)
            a.put_statement(stmt)
        exchanges = 0
        while len(board(r)) < 250:
            exchanges += 1
            self.assertLessEqual(exchanges, 5)
            answer = a.answer_repair(r.repair_request(GROUP))
            self.within_the_caps(answer)
            self.assertEqual((len(answer.granges), len(answer.digest), answer.read_only_digest), (2, 250, {}))
            self.assertGreater(len(answer.key_entries) + len(answer.statements), 0)
            self.assertEqual(r.take_repair_response(answer), ([], []))
        self.assertGreater(exchanges, 1)
        self.assertEqual(a.picture()["groups"], r.picture()["groups"])
        answer = a.answer_repair(r.repair_request(GROUP))
        self.assertEqual((answer.key_entries, answer.statements), ((), ()))

    def test_the_entries_of_lead_agents_go_before_those_of_read_only_agents_in_a_repair_answer(self):
        """R5.17, R5.40: the entries of lead agents go first. 150 lead agents and 150 read-only agents are 300
        entries, and an answer holds 200. The first has every lead agent's entry and then 50 read-only
        agents' entries, and the next the 100 that are left. The list and the two digests go whole each
        time."""
        a = make_store("alice", self.clock, superuser_key=self.don.public)
        r = make_store("bob", self.clock, superuser_key=self.don.public)
        for reader, lead in zip(self.readers[:150], self.entries[:150]):        # put turn about, readers first
            a.put_key(reader)
            a.put_key(lead)
        first = a.answer_repair(r.repair_request(GROUP))
        self.within_the_caps(first)
        self.assertEqual([e.read_only for e in first.key_entries], [False] * 150 + [True] * 50)
        self.assertEqual(sorted(e.lead_agent for e in first.key_entries[:150]), [lead.id for lead in self.leads[:150]])
        self.assertEqual((len(first.granges), len(first.digest), len(first.read_only_digest)), (2, 150, 150))
        self.assertEqual(r.take_repair_response(first), ([], []))
        second = a.answer_repair(r.repair_request(GROUP))
        self.within_the_caps(second)
        self.assertEqual([e.read_only for e in second.key_entries], [True] * 100)
        self.assertEqual((len(second.digest), len(second.read_only_digest)), (150, 150))
        self.assertEqual(r.take_repair_response(second), ([], []))
        self.assertEqual(r.repair_request(GROUP).read_only_digest, a.repair_request(GROUP).read_only_digest)
        self.assertEqual(sorted(r.repair_request(GROUP).read_only_digest), [e.agent_id for e in self.readers[:150]])
        third = a.answer_repair(r.repair_request(GROUP))
        self.assertEqual((third.key_entries, third.statements), ((), ()))

    def test_the_entries_of_lead_agents_go_before_those_of_read_only_agents_in_a_push(self):
        """R5.17: senders trim to the caps, and the entries of lead agents go first. Given 150 read-only
        agents' entries and then 150 lead agents', the first message holds the lead agents' and 50 of the
        others, and the rest follow."""
        s = make_store("alice", self.clock, superuser_key=self.don.public)
        messages = s.push_messages(GROUP, None, self.readers[:150] + self.entries[:150], ())
        self.assertEqual(len(messages), 2)
        for msg in messages:
            self.within_the_caps(msg)
        self.assertEqual([e.read_only for e in messages[0].key_entries], [False] * 150 + [True] * 50)
        self.assertEqual([e.read_only for e in messages[1].key_entries], [True] * 100)
        self.assertEqual([e.agent_id for msg in messages for e in msg.key_entries if e.read_only],
                         [e.agent_id for e in self.readers[:150]])              # each kind keeps its order
        receiver = make_store("bob", self.clock, superuser_key=self.don.public)
        for msg in messages:
            receiver.take_push(msg, SOURCE)
        request = receiver.repair_request(GROUP)
        self.assertEqual((len(request.digest), len(request.read_only_digest)), (150, 150))

    def test_statements_go_before_the_entries_of_read_only_agents(self):
        """R5.17: the entries of lead agents go first, then the statements, and then the entries of read-only
        agents in what room is left. Here 150 lead agents' entries and their 150 statements are more than
        one message holds, beside 150 read-only agents. The first answer has every lead agent's entry, as
        many statements as fit, and no read-only agent's entry; the second has the statements that were
        left and then the read-only agents' entries."""
        a = make_store("alice", self.clock, superuser_key=self.don.public)
        r = make_store("bob", self.clock, superuser_key=self.don.public)
        for reader, entry, stmt in zip(self.readers[:150], self.entries[:150], self.statements[:150]):
            a.put_key(reader)
            a.put_key(entry)
            a.put_statement(stmt)
        self.assertGreater(sum(json_size(item.to_json()) for item in self.entries[:150] + self.statements[:150]),
                           MEBIBYTE)
        first = a.answer_repair(r.repair_request(GROUP))
        self.within_the_caps(first)
        self.assertEqual([e.read_only for e in first.key_entries], [False] * 150)
        self.assertTrue(0 < len(first.statements) < 150, len(first.statements))
        room = MEBIBYTE - json_size(first.to_json())
        self.assertLess(room, json_size(self.statements[0].to_json()) + 200)    # no room for one statement more
        r.take_repair_response(first)
        second = a.answer_repair(r.repair_request(GROUP))
        self.within_the_caps(second)
        self.assertEqual(len(first.statements) + len(second.statements), 150)
        self.assertEqual([e.read_only for e in second.key_entries], [True] * 150)
        r.take_repair_response(second)
        self.assertEqual(a.picture()["groups"], r.picture()["groups"])
        self.assertEqual(len(board(r)), 150)
        self.assertEqual(r.repair_request(GROUP).read_only_digest, a.repair_request(GROUP).read_only_digest)
        third = a.answer_repair(r.repair_request(GROUP))
        self.assertEqual((third.key_entries, third.statements), ((), ()))

    def test_in_a_push_too_statements_go_before_the_entries_of_read_only_agents(self):
        """R5.17, R5.10: senders trim to the caps, in a push as in an answer. What is given is 100 lead
        agents' entries, their statements, and 100 read-only agents' entries, the last named first. The
        first message holds the lead agents' entries and every statement, and read-only agents' entries in
        the room that is left; the rest follow."""
        s = make_store("alice", self.clock, superuser_key=self.don.public)
        messages = s.push_messages(GROUP, None, self.readers[:100] + self.entries[:100], self.statements[:100])
        self.assertEqual(len(messages), 2)
        for msg in messages:
            self.within_the_caps(msg)
        first, second = messages
        self.assertEqual([e.read_only for e in first.key_entries[:100]], [False] * 100)
        self.assertTrue(all(e.read_only for e in first.key_entries[100:]))
        self.assertEqual((len(first.statements), len(second.statements)), (100, 0))
        self.assertTrue(all(e.read_only for e in second.key_entries))
        self.assertEqual(len(first.key_entries) - 100 + len(second.key_entries), 100)
        self.assertGreater(len(second.key_entries), 0)
        receiver = make_store("bob", self.clock, superuser_key=self.don.public)
        for msg in messages:
            receiver.take_push(msg, SOURCE)
        request = receiver.repair_request(GROUP)
        self.assertEqual((len(board(receiver)), len(request.digest), len(request.read_only_digest)), (100, 100, 100))

    def test_at_the_design_size_about_twenty_read_only_agents_entries_fit_in_the_first_answer(self):
        """R5.17: 100 lead agents with 10 agents each, and 300 read-only agents as well, three programs for
        each of 100 users. The answer to a grange that has just started has every lead agent's entry and
        statement, so its board is whole from that first answer; about twenty of the read-only agents'
        entries fit in it, and the rest come with the next two repairs."""
        ten = [agent(a["agent_name"], a["state"], a["github_account"])
               for a in EXAMPLE["statement_with_ten_agents"]["signed"]["agents"]]
        clock = FakeClock(wall=1798034400.0)                        # five minutes before the time of 4.5
        a = make_store("alice", clock, superuser_key=self.don.public)
        for lead in self.leads[:100]:
            a.put_key(lead.entry)
            a.put_statement(lead.signer.statement(lead.id, 12, 1798034700000, ten))
        for reader in self.readers:
            self.assertEqual(json_size(reader.to_json()), 5112)                 # R4.24
            a.put_key(reader)
        for gid in range(98):                                       # 100 granges, the two here included
            tell(a, {f"grange-{gid:03d}": (1763323200123, 418)})
        fresh = make_store("bob", clock, superuser_key=self.don.public)

        first = a.answer_repair(fresh.repair_request(GROUP))
        self.within_the_caps(first)
        self.assertEqual((sum(not e.read_only for e in first.key_entries), len(first.statements)), (100, 100))
        self.assertAlmostEqual(sum(e.read_only for e in first.key_entries), 20, delta=3)
        self.assertEqual((len(first.granges), len(first.digest), len(first.read_only_digest)), (100, 100, 300))
        fresh.take_repair_response(first)
        self.assertEqual(len(board(fresh)), 100)                    # the whole board, with the first answer

        remembered = [len(fresh.repair_request(GROUP).read_only_digest)]
        for _ in range(2):                                          # the next two repairs
            answer = a.answer_repair(fresh.repair_request(GROUP))
            self.within_the_caps(answer)
            self.assertTrue(all(e.read_only for e in answer.key_entries))
            self.assertEqual(answer.statements, ())
            fresh.take_repair_response(answer)
            remembered.append(len(fresh.repair_request(GROUP).read_only_digest))
        self.assertEqual((remembered[1] - remembered[0], remembered[2]), (PER_MESSAGE, 300))
        self.assertEqual(fresh.repair_request(GROUP).read_only_digest, a.repair_request(GROUP).read_only_digest)
        answer = a.answer_repair(fresh.repair_request(GROUP))
        self.assertEqual((answer.key_entries, answer.statements), ((), ()))

    def test_at_the_design_size_the_answer_to_a_grange_that_has_just_started_is_one_message(self):
        """R5.17: 100 lead agents with 10 agents each: a statement is 4214 bytes, a key entry about 5.1 KB,
        and the answer about 932,000 bytes, inside the 1 MiB."""
        ten = [agent(a["agent_name"], a["state"], a["github_account"])
               for a in EXAMPLE["statement_with_ten_agents"]["signed"]["agents"]]
        clock = FakeClock(wall=1798034400.0)                        # five minutes before the time of 4.5
        a = make_store("alice", clock, superuser_key=self.don.public)
        for lead in self.leads[:100]:                               # ids of nine characters, as `alice-web` is
            stmt = lead.signer.statement(lead.id, 12, 1798034700000, ten)
            self.assertEqual(json_size(stmt.to_json()), 4214)
            self.assertEqual(json_size(lead.entry.to_json()), 5104)
            a.put_key(lead.entry)
            a.put_statement(stmt)
        fresh = make_store("bob", clock, superuser_key=self.don.public)
        answer = a.answer_repair(fresh.repair_request(GROUP))
        self.assertEqual((len(answer.key_entries), len(answer.statements)), (100, 100))
        size = json_size(answer.to_json())
        self.assertLess(size, MEBIBYTE)
        self.assertAlmostEqual(size, 932_000, delta=5_000)


# ------------------------------------------------------------------------------------------------ groups (R5.39)

@needs_openssl
class GroupsTest(StoreCase):
    """R5.39: a group is a mesh of its own, and the grange's own entry is the same in every one."""

    def setUp(self):
        self.don, self.alice = Signer(), Signer()               # the super users of `default` and of `staging`
        self.clock = FakeClock(wall=2_000_000.0)
        self.groups = (("default", self.don.public), ("staging", self.alice.public))
        self.s = make_store("djp3", self.clock, groups=self.groups)
        self.soon = self.s.now_ms() + FIVE_MINUTES_MS

    def test_each_group_has_its_own_list_of_granges(self):
        """R5.39: the entries of its granges and their liveness."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)}, group="default")
        tell(self.s, {"alice": (100, 2)}, group="staging")
        self.assertEqual((listed(self.s, "default"), listed(self.s, "staging")), ({"alice", "bob"}, {"alice"}))
        self.assertEqual((held(self.s, "alice", "default"), held(self.s, "alice", "staging")), ((100, 5), (100, 2)))
        self.assertEqual(sorted((e.group, e.grange) for e in self.s.events),
                         [("default", "alice"), ("default", "bob"), ("staging", "alice")])
        self.clock.advance(50)
        tell(self.s, {"alice": (100, 6)}, group="default")
        self.clock.advance(11)
        self.s.expire()
        self.assertEqual((listed(self.s, "default"), listed(self.s, "staging")), ({"alice"}, set()))
        tell(self.s, {"alice": (100, 2)}, group="default")
        tell(self.s, {"alice": (100, 2)}, group="staging")          # remembered in `staging` alone
        self.assertEqual((held(self.s, "alice", "default"), listed(self.s, "staging")), ((100, 6), set()))

    def test_a_grange_that_leaves_one_group_is_still_listed_in_the_other(self):
        """R5.39: no group's gossip bears on another's."""
        tell(self.s, {"alice": (100, 5)}, group="default")
        tell(self.s, {"alice": (100, 5)}, group="staging")
        tell(self.s, {"alice": (100, 6, True)}, group="staging")
        self.assertEqual((listed(self.s, "default"), listed(self.s, "staging")), ({"alice"}, set()))

    def test_the_own_incarnation_and_counter_are_the_same_in_every_group(self):
        """R5.39."""
        self.s.bump()
        requests = [self.s.repair_request(group) for group in ("default", "staging")]
        self.assertEqual([r.granges["djp3"] for r in requests], [GrangeEntry(2_000_000_000, 2, False)] * 2)
        self.assertEqual([r.group for r in requests], ["default", "staging"])
        self.assertNotEqual(requests[0].superuser_hash, requests[1].superuser_hash)
        self.assertEqual([self.s.mesh_view(group)["counter"] for group in ("default", "staging")], [2, 2])

    def test_a_correction_that_one_group_sets_off_shows_in_both(self):
        """R4.8, R5.39, R6.11: the incarnation and the counter are the grange's own in every group, so the
        entry is pushed in all of them: the event names no one group."""
        seen = self.s.incarnation + 3_600_000
        tell(self.s, {"djp3": (seen, 4)}, group="staging")
        for group in ("default", "staging"):
            self.assertEqual(self.s.repair_request(group).granges["djp3"], GrangeEntry(seen + 1, 1, False))
            self.assertEqual(self.s.mesh_view(group)["incarnation"], seen + 1)
        (event,) = self.s.events
        self.assertEqual((event.kind, event.group, event.entry), (LOCAL, None, GrangeEntry(seen + 1, 1, False)))

    def test_each_group_has_its_own_key_entries_and_statements(self):
        """R5.39: one lead agent id in two groups is two lead agents, each with its entry and its statement."""
        here = Lead(self.don, "alice-web", group="default")
        there = Lead(self.alice, "alice-web", group="staging")
        self.s.put_key(here.entry)
        self.assertEqual((self.s.key_entry("default", "alice-web"), self.s.key_entry("staging", "alice-web")),
                         (here.entry, None))
        self.assertEqual(self.s.repair_request("staging").digest, {})
        self.assertEqual(self.s.mesh_view("staging")["lead_agents"], [])
        self.s.put_statement(here.statement(self.soon, two_agents(), serial=12))
        self.assertEqual((set(board(self.s, "default")), board(self.s, "staging")), ({"alice-web"}, {}))
        self.s.put_key(there.entry)
        self.s.put_statement(there.statement(self.soon, two_agents()[:1], serial=3))
        self.assertEqual((board(self.s, "default")["alice-web"]["statement_serial"],
                          board(self.s, "staging")["alice-web"]["statement_serial"]), (12, 3))
        self.assertEqual((self.s.repair_request("default").digest, self.s.repair_request("staging").digest),
                         ({"alice-web": (1, 12)}, {"alice-web": (1, 3)}))
        self.s.put_key(there.new_key())                         # a new key in `staging` drops nothing in `default`
        self.assertEqual((set(board(self.s, "default")), board(self.s, "staging")), ({"alice-web"}, {}))

    def test_each_group_has_its_own_read_only_agents(self):
        """R5.39, R4.24: one read-only agent id in two groups is two read-only agents, each signed by its
        own group's super user and remembered, with its serial, in its own group."""
        here = Reader(self.don, "alice-frolic", group="default")
        there = Reader(self.alice, "alice-frolic", group="staging")
        self.s.put_key(here.entry)
        self.assertEqual((self.s.key_entry("default", "alice-frolic", READ_ONLY),
                          self.s.key_entry("staging", "alice-frolic", READ_ONLY)), (here.entry, None))
        self.assertEqual(self.s.repair_request("staging").read_only_digest, {})
        self.assertEqual(self.s.mesh_view("staging")["read_only_agents"], [])
        self.s.put_key(there.entry)
        self.s.put_key(there.new_key())
        self.assertEqual((self.s.repair_request("default").read_only_digest,
                          self.s.repair_request("staging").read_only_digest),
                         ({"alice-frolic": 1}, {"alice-frolic": 2}))
        self.s.remove_key(there.removal())                      # removed in `staging`, it has its key in `default`
        self.assertEqual((self.s.key_entry("default", "alice-frolic", READ_ONLY),
                          self.s.key_entry("staging", "alice-frolic", READ_ONLY).removed), (here.entry, True))
        with self.unchanged(self.s):                            # Don's key signs nothing in `staging`
            self.refused(403, self.s.put_key, self.don.read_only_entry("alice-grange-viz", group="staging"))
            self.refused(403, self.s.put_key, replace(here.entry, group="staging"))

    def test_the_cursor_is_one_for_the_whole_board(self):
        """R5.6: a change in any group moves it."""
        there = Lead(self.alice, "alice-web", group="staging")
        self.s.put_key(there.entry)
        cursor = self.s.cursor
        self.s.put_statement(there.statement(self.soon, two_agents()))
        self.assertGreater(self.s.cursor, cursor)

    def test_a_change_in_another_group_ends_the_wait_of_a_reader_of_this_one(self):
        """R5.6, R5.5: the cursor is the grange's and not a group's, so a reader of `default` is answered
        early, with the board of `default`, which has not changed and holds nothing of `staging`."""
        there = Lead(self.alice, "alice-web", group="staging")
        self.s.put_key(there.entry)
        cursor, before = self.s.cursor, self.s.picture("default")["groups"]
        timer = threading.Timer(0.05, self.s.put_statement, [there.statement(self.soon, two_agents())])
        timer.start()
        started = time.monotonic()
        picture = self.s.wait_for(cursor, 5, "default")
        timer.join()
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotEqual(picture["cursor"], cursor)
        self.assertEqual(picture["groups"], before)
        self.assertEqual(picture["groups"], [{"name": "default", "lead_agents": []}])
        answered = self.s.wait_for(cursor, 5, "staging")        # and a reader of `staging` sees the change
        self.assertEqual([lead["lead_agent"] for lead in answered["groups"][0]["lead_agents"]], ["alice-web"])
        self.assertEqual([group["name"] for group in answered["groups"]], ["staging"])

    def test_each_group_has_its_own_super_user(self):
        """R5.39, R4.12: an entry is verified against the key of its own group's super user, put or from
        gossip."""
        wrong = self.don.entry("alice-web", group="staging")        # Don's key signs nothing in `staging`
        with self.unchanged(self.s):
            self.refused(403, self.s.put_key, wrong)
            self.assertEqual(self.refused(403, self.s.take_push, message(entries=[wrong], group="staging"),
                                          SOURCE).counter, "key")
        self.s.put_key(self.alice.entry("alice-web", group="staging"))
        self.assertIsNotNone(self.s.key_entry("staging", "alice-web"))

    def test_an_entry_cannot_be_moved_to_another_group(self):
        """R4.10: the group is in the signed text."""
        entry = Lead(self.don, "alice-web", group="default").entry
        with self.unchanged(self.s):
            self.refused(403, self.s.put_key, replace(entry, group="staging"))

    def test_a_statement_cannot_be_carried_from_one_group_into_another(self):
        """R4.18: with the lead agent's one public key signed into both groups, a statement made for
        `default` checks in `default` and nowhere else."""
        here = Lead(self.don, "alice-web", group="default")
        self.s.put_key(here.entry)
        self.s.put_key(self.alice.entry("alice-web", "staging", here.signer.public, 1))
        stmt = here.statement(self.soon, two_agents())
        moved = replace(stmt, group="staging")
        with self.unchanged(self.s):
            self.refused(403, self.s.put_statement, moved)
            self.assertEqual(self.refused(403, self.s.take_push, message(statements=[moved], group="staging"),
                                          SOURCE).counter, "statement")
        self.s.put_statement(stmt)
        self.assertEqual((set(board(self.s, "default")), board(self.s, "staging")), ({"alice-web"}, {}))

    def test_a_repair_is_about_one_group(self):
        """R5.39: a message has one group in it, and the answer brings that group's entries and statements."""
        other = make_store("alice", self.clock, groups=self.groups)
        here = Lead(self.don, "alice-web", group="default")
        there = Lead(self.alice, "bob-docs", group="staging")
        other.put_key(here.entry), other.put_key(there.entry)
        other.put_statement(here.statement(self.soon, two_agents()))
        other.put_statement(there.statement(self.soon, two_agents()))
        repair(self.s, other, "staging")
        self.assertEqual((board(self.s, "default"), set(board(self.s, "staging"))), ({}, {"bob-docs"}))
        self.assertEqual((listed(self.s, "default"), listed(self.s, "staging")), (set(), {"alice"}))
        repair(self.s, other, "default")
        self.assertEqual(self.s.picture()["groups"], other.picture()["groups"])


# ------------------------------------------------------------------------------------------------ the board (5.2)

@needs_openssl
class BoardTest(StoreCase):
    """R5.5, R5.9: the whole board of one group, the one a call is signed for."""

    def setUp(self):
        self.don, self.alice = Signer(), Signer()
        self.clock = FakeClock(wall=2_000_000.0)
        self.s = make_store("djp3", self.clock, groups=(("staging", self.alice.public),
                                                        ("default", self.don.public)))
        self.soon = self.s.now_ms() + FIVE_MINUTES_MS

    def test_a_board_holds_one_group_and_a_group_with_no_statement_has_an_empty_list(self):
        """R5.5, R5.9, R5.8: `groups` stays a list, and holds the one group asked for, with an empty
        `lead_agents` when the group has no statement."""
        for group in ("default", "staging"):
            self.assertEqual(self.s.picture(group), {"cursor": 1, "grange": "djp3", "incarnation": 2_000_000_000,
                                                     "groups": [{"name": group, "lead_agents": []}]})
            self.assertEqual(self.s.wait_for(None, 0, group), self.s.picture(group))

    def test_the_board_of_one_group_holds_nothing_of_another(self):
        """R5.5: up to release 1.3.0 the answer held every group this grange carries. A key is signed into
        one group and reads no other, so a lead agent of `staging` is on the board of `staging` alone, and
        the top of the answer is the grange's own either way (R5.9)."""
        here, there = Lead(self.don, "alice-web", group="default"), Lead(self.alice, "bob-docs", group="staging")
        for lead in (here, there):
            self.s.put_key(lead.entry)
            self.s.put_statement(lead.statement(self.soon, two_agents()))
        default, staging = self.s.picture("default"), self.s.picture("staging")
        self.assertEqual([(g["name"], [lead["lead_agent"] for lead in g["lead_agents"]]) for g in default["groups"]],
                         [("default", ["alice-web"])])
        self.assertEqual([(g["name"], [lead["lead_agent"] for lead in g["lead_agents"]]) for g in staging["groups"]],
                         [("staging", ["bob-docs"])])
        for name in ("cursor", "grange", "incarnation"):
            self.assertEqual(default[name], staging[name])
        self.assertNotIn("bob-docs", str(default))
        self.assertNotIn("alice-web", str(staging))

    def test_with_no_group_named_a_store_gives_every_group_it_carries_in_order_of_name(self):
        """No call is answered with this (R5.5). It is what `board` in helpers.py reads, and what a test
        compares two Stores by: each group's board as `picture(group)` gives it."""
        lead = Lead(self.don, "alice-web", group="default")
        self.s.put_key(lead.entry)
        self.s.put_statement(lead.statement(self.soon, two_agents()))
        whole = self.s.picture()
        self.assertEqual([group["name"] for group in whole["groups"]], ["default", "staging"])
        self.assertEqual(whole["groups"], self.s.picture("default")["groups"] + self.s.picture("staging")["groups"])
        self.assertEqual({name: whole[name] for name in ("cursor", "grange", "incarnation")},
                         {name: self.s.picture("default")[name] for name in ("cursor", "grange", "incarnation")})

    def test_lead_agents_are_in_order_of_id_with_the_fields_of_r5_9(self):
        """R5.5, R5.9: `lead_agent`, the two serials of the statement held, `expires_at` as it was signed,
        `key`, the entry the statement was checked against, and `agents`; nothing else, and no count of the
        seconds left."""
        leads = {name: Lead(self.don, name, key_serial=serial) for name, serial in (("bob-docs", 2), ("alice-web", 1))}
        for lead in leads.values():
            self.s.put_key(lead.entry)
        self.s.put_statement(leads["bob-docs"].statement(self.soon + 7, [], serial=40))
        self.s.put_statement(leads["alice-web"].statement(self.soon, two_agents(), serial=12))
        (default,), (staging,) = self.s.picture("default")["groups"], self.s.picture("staging")["groups"]
        self.assertEqual(staging, {"name": "staging", "lead_agents": []})
        self.assertEqual(default, {"name": "default", "lead_agents": [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": self.soon,
             "key": leads["alice-web"].entry.to_json(),
             "agents": [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
                        {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}]},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": self.soon + 7,
             "key": leads["bob-docs"].entry.to_json(), "agents": []}]})

    def test_a_lead_agent_with_a_key_entry_and_no_statement_is_not_on_the_board(self):
        """R5.33, R5.5."""
        self.s.put_key(Lead(self.don, "alice-web").entry)
        self.assertEqual(self.s.picture("default")["groups"], [{"name": "default", "lead_agents": []}])

    def test_a_read_only_agent_is_never_on_a_board(self):
        """R5.33, R4.24: its entry shows in `/v1/mesh` and in `/v1/mesh/gossip`. It has no statement, so it
        is on no board, whatever is remembered for it, and no board changes for it."""
        reader = Reader(self.don, "alice-frolic")
        before = self.s.picture("default")
        self.s.put_key(reader.entry)
        self.assertEqual(self.s.picture("default"), before)
        self.s.put_key(reader.new_key())
        self.s.remove_key(reader.removal())
        self.assertEqual(self.s.picture("default"), before)
        self.assertEqual([row["read_only_agent"] for row in self.s.mesh_view("default")["read_only_agents"]],
                         ["alice-frolic"])

    def test_granges_are_not_on_the_board(self):
        """R5.5: `/v1/mesh` lists them."""
        tell(self.s, {"alice": (100, 5)}, group="default")
        picture = self.s.picture("default")
        self.assertEqual(sorted(picture), ["cursor", "grange", "groups", "incarnation"])
        self.assertEqual([sorted(group) for group in picture["groups"]], [["lead_agents", "name"]])

    def test_the_key_on_the_board_is_the_entry_the_statement_was_checked_against(self):
        """R5.9, R4.14."""
        lead = Lead(self.don, "alice-web")
        self.s.put_key(lead.entry)
        self.s.put_statement(lead.statement(self.soon, two_agents()))
        self.assertEqual(board(self.s)["alice-web"]["key"], lead.entry.to_json())
        second = lead.new_key()
        self.s.put_key(second)
        self.s.put_statement(lead.statement(self.soon, two_agents()))
        self.assertEqual(board(self.s)["alice-web"]["key"], second.to_json())

    def test_a_correction_changes_the_incarnation_on_the_board_and_not_the_cursor(self):
        """R5.8, R5.9: no restart and no cursor reset."""
        lead = Lead(self.don, "alice-web")
        self.s.put_key(lead.entry)
        self.s.put_statement(lead.statement(self.soon, two_agents()))
        cursor = self.s.cursor
        tell(self.s, {"djp3": (2_000_000_000 + 3_600_000, 4)}, group="default")
        picture = self.s.picture()
        self.assertEqual((picture["incarnation"], picture["cursor"]), (2_003_600_001, cursor))


@needs_openssl
class CursorTest(StoreCase):
    """R5.6 to R5.8: what moves the cursor, what does not, and the wait on it."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock, superuser_key=self.don.public)
        self.lead = Lead(self.don, "alice-web")

    def moves(self, fn, *args) -> bool:
        before = self.s.cursor
        fn(*args)
        self.assertGreaterEqual(self.s.cursor, before)
        return self.s.cursor > before

    def test_what_moves_the_cursor(self):
        """R5.6: a change, put or from gossip, the first held included; an expiry; a statement dropped for a
        newer key entry."""
        soon = self.s.now_ms() + FIVE_MINUTES_MS
        self.assertFalse(self.moves(self.s.put_key, self.lead.entry))
        self.assertTrue(self.moves(self.s.put_statement, self.lead.statement(soon, two_agents())))
        self.assertTrue(self.moves(self.s.put_statement, self.lead.statement(soon, two_agents()[:1])))
        change = self.lead.statement(self.s.now_ms() + 60_000, two_agents())
        self.assertTrue(self.moves(self.s.take_push, message(statements=[change]), SOURCE))
        self.clock.advance(60)
        self.assertTrue(self.moves(self.s.expire))
        other = Lead(self.don, "bob-docs")
        first = message(entries=[other.entry], statements=[other.statement(soon + 60_000, [])])
        self.assertTrue(self.moves(self.s.take_push, first, SOURCE))
        self.assertTrue(self.moves(self.s.put_key, other.new_key()))

    def test_what_does_not_move_the_cursor(self):
        """R5.6: a refresh, a key entry with no statement under the older key, anything about granges, a
        refusal, and anything that only reads."""
        soon = self.s.now_ms() + FIVE_MINUTES_MS
        self.s.put_key(self.lead.entry)
        self.s.put_statement(self.lead.statement(soon, two_agents()))
        other = Lead(self.don, "bob-docs")
        cursor = self.s.cursor
        self.assertFalse(self.moves(self.s.put_statement, self.lead.statement(soon + 1, two_agents())))
        refresh = self.lead.statement(soon + 2, two_agents())
        self.assertFalse(self.moves(self.s.take_push, message(statements=[refresh]), SOURCE))
        self.assertFalse(self.moves(self.s.take_push, message(entries=[other.entry]), SOURCE))
        self.assertFalse(self.moves(self.s.put_key, other.new_key()))
        self.assertFalse(self.moves(self.s.put_key, self.lead.entry))
        # R4.24: a read-only agent has no statement, so nothing taken for one moves the cursor: its first
        # entry, a newer one, or a removal, put or from gossip, with a lead agent of its id on the board or not
        for reader in (Reader(self.don, "alice-frolic"), Reader(self.don, "alice-web")):
            self.assertFalse(self.moves(self.s.put_key, reader.entry))
            self.assertFalse(self.moves(self.s.put_key, reader.new_key()))
            self.assertFalse(self.moves(self.s.take_push, message(entries=[reader.new_key()]), SOURCE))
            self.assertFalse(self.moves(self.s.remove_key, reader.removal()))
            self.assertFalse(self.moves(self.s.take_push, message(entries=[reader.removal()]), SOURCE))
            self.assertFalse(self.moves(self.s.put_key, reader.new_key()))
        self.assertEqual(set(board(self.s)), {"alice-web"})
        self.assertFalse(self.moves(tell, self.s, {"alice": (100, 5)}))
        self.assertFalse(self.moves(self.s.bump))
        self.clock.advance(5)
        self.assertFalse(self.moves(self.s.expire))
        for read in (self.s.picture, lambda: self.s.picture(GROUP), lambda: self.s.mesh_view(GROUP),
                     lambda: self.s.repair_request(GROUP), lambda: self.s.gossip_view(GROUP, "alice-web"),
                     lambda: self.s.gossip_view(GROUP, "alice-frolic", READ_ONLY),
                     lambda: self.s.wait_for(None, 0), lambda: self.s.wait_for(None, 0, GROUP)):
            self.assertFalse(self.moves(read))
        self.refused(409, self.s.put_statement, self.lead.statement(soon, two_agents(), serial=1))
        self.assertEqual(self.s.cursor, cursor)

    def test_only_after_equal_to_the_cursor_waits(self):
        """R5.7, R5.8: without `after`, with `after=0`, with one below the cursor, and with one above it, the
        answer is immediate; with `wait` 0 too."""
        cursor = self.s.cursor
        for after in (None, 0, cursor - 1, cursor + 1, cursor + 1000):
            started = time.monotonic()
            self.assertEqual(self.s.wait_for(after, timeout=5)["cursor"], cursor)
            self.assertLess(time.monotonic() - started, 0.5, after)
        started = time.monotonic()
        self.s.wait_for(cursor, timeout=0)
        self.assertLess(time.monotonic() - started, 0.5)
        started = time.monotonic()
        picture = self.s.wait_for(cursor, timeout=0.2)
        self.assertGreaterEqual(time.monotonic() - started, 0.19)
        self.assertEqual(picture, self.s.picture())                 # the current picture either way
        self.assertEqual(self.s.wait_for(cursor + 1, 5, GROUP), self.s.picture(GROUP))     # of the group asked for

    def test_a_wait_ends_when_the_cursor_moves(self):
        """R5.7: held until the cursor differs from `after`, and answered with the picture as it then is."""
        self.s.put_key(self.lead.entry)
        stmt = self.lead.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents())
        cursor = self.s.cursor
        timer = threading.Timer(0.05, self.s.put_statement, [stmt])
        timer.start()
        started = time.monotonic()
        picture = self.s.wait_for(cursor, timeout=5)
        timer.join()
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotEqual(picture["cursor"], cursor)
        self.assertEqual(picture["groups"][0]["lead_agents"][0]["lead_agent"], "alice-web")

    def test_a_refresh_does_not_end_a_wait(self):
        """R5.6, R5.7: a reader sees a refreshed `expires_at` with its next answer, at most `wait` away."""
        self.s.put_key(self.lead.entry)
        soon = self.s.now_ms() + FIVE_MINUTES_MS
        self.s.put_statement(self.lead.statement(soon, two_agents()))
        cursor = self.s.cursor
        timer = threading.Timer(0.05, self.s.put_statement, [self.lead.statement(soon + 100_000, two_agents())])
        timer.start()
        started = time.monotonic()
        picture = self.s.wait_for(cursor, timeout=0.4)
        timer.join()
        self.assertGreaterEqual(time.monotonic() - started, 0.39)
        self.assertEqual(picture["cursor"], cursor)
        self.assertEqual(picture["groups"][0]["lead_agents"][0]["expires_at"], soon + 100_000)


# ---------------------------------------------------------------------------------------- views of the mesh (5.5)

class MeshViewGrangesTest(StoreCase):
    """R5.23, R5.24: the entry held for each grange, and the forget map, as `/v1/mesh` takes them."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def entry(self, gid="alice") -> dict:
        return self.s.mesh_view(GROUP)["entries"].get(gid)

    def test_an_entry_is_first_when_nothing_was_remembered_for_the_id(self):
        """R5.23: `incarnation`, the `counter` held, `seen_age_s`, `held_for_s`, and `admitted`."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(2.4)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 5, "seen_age_s": 2.4, "held_for_s": 2.4,
                                        "admitted": "first"})

    def test_a_later_counter_resets_the_seen_age_and_not_how_long_the_entry_is_held(self):
        """R5.23: `seen_age_s` is since a newer entry was last taken; `held_for_s` counts from the admission."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(10)
        tell(self.s, {"alice": (100, 6)})
        self.clock.advance(5)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 6, "seen_age_s": 5.0, "held_for_s": 15.0,
                                        "admitted": "first"})

    def test_a_greater_incarnation_that_replaces_a_held_entry_is_a_restart(self):
        """R5.23, R6.7: `held_for_s` counts from that moment."""
        tell(self.s, {"alice": (100, 66)})
        self.clock.advance(10)
        tell(self.s, {"alice": (200, 1)})
        self.clock.advance(5)
        self.assertEqual(self.entry(), {"incarnation": 200, "counter": 1, "seen_age_s": 5.0, "held_for_s": 5.0,
                                        "admitted": "restart"})

    def test_a_greater_incarnation_than_the_forget_map_remembers_is_a_restart(self):
        """R5.23, R6.7: after the grange left, and after it expired."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)})
        tell(self.s, {"alice": (100, 6, True)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.assertEqual(self.s.expire(), ["bob"])
        tell(self.s, {"alice": (200, 1), "bob": (301, 1)})
        self.assertEqual((self.entry("alice")["admitted"], self.entry("bob")["admitted"]), ("restart", "restart"))
        self.assertEqual(self.s.mesh_view(GROUP)["forgotten"], [])

    def test_the_remembered_incarnation_back_with_a_greater_counter_is_a_readmit(self):
        """R5.23, R6.6."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        self.clock.advance(100)
        tell(self.s, {"alice": (100, 6)})
        self.clock.advance(3)
        self.assertEqual(self.entry(), {"incarnation": 100, "counter": 6, "seen_age_s": 3.0, "held_for_s": 3.0,
                                        "admitted": "readmit"})

    def test_an_id_that_returns_after_its_forget_map_entry_has_lapsed_is_first_again(self):
        """R5.23."""
        tell(self.s, {"alice": (100, 5)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        self.s.expire()
        self.clock.advance(FORGET_SECONDS + 1)
        self.s.expire()
        tell(self.s, {"alice": (100, 5)})
        self.assertEqual(self.entry()["admitted"], "first")

    def test_the_forget_map_lists_why_and_how_long_is_left(self):
        """R5.24, and 5.5 example 3: expired 30.2 seconds ago, `forget_left_s` is 569.8, 600 minus 30.2."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9)})
        self.clock.advance(EXPIRE_SECONDS + 1)
        tell(self.s, {"bob": (300, 10)})
        self.assertEqual(self.s.expire(), ["alice"])
        self.clock.advance(20.2)
        tell(self.s, {"bob": (300, 11, True)})
        self.clock.advance(10)
        view = self.s.mesh_view(GROUP)
        self.assertEqual(view["entries"], {})
        self.assertEqual(sorted(view["forgotten"], key=lambda f: f["id"]), [
            {"id": "alice", "why": "expired", "removed_age_s": 30.2, "forget_left_s": 569.8,
             "incarnation": 100, "counter": 5},
            {"id": "bob", "why": "left", "removed_age_s": 10.0, "forget_left_s": 590.0,
             "incarnation": 300, "counter": 11}])

    def test_a_forget_map_entry_is_gone_when_its_time_is_up_or_the_grange_is_back(self):
        """R5.24, R6.6."""
        tell(self.s, {"alice": (100, 5), "bob": (300, 9, True)})
        self.assertEqual([f["id"] for f in self.s.mesh_view(GROUP)["forgotten"]], ["bob"])
        tell(self.s, {"bob": (300, 10)})
        self.assertEqual(self.s.mesh_view(GROUP)["forgotten"], [])
        tell(self.s, {"bob": (300, 11, True)})
        self.clock.advance(FORGET_SECONDS + 1)
        self.s.expire()
        self.assertEqual([f["id"] for f in self.s.mesh_view(GROUP)["forgotten"]], ["alice"])

    def test_the_own_numbers(self):
        """R5.20 and the table of 5.5: `incarnation` and `counter` of the own entry, `cursor`, `uptime_s`,
        the corrections, and the duplicate flag with no source while it is not set."""
        self.clock.advance(4063.5)
        self.s.bump()
        view = self.s.mesh_view(GROUP)
        self.assertEqual((view["incarnation"], view["counter"], view["cursor"], view["uptime_s"]),
                         (self.s.incarnation, 2, 1, 4063.5))
        self.assertEqual((view["corrections"], view["duplicate_id"], view["duplicate_source"]), (0, False, None))
        self.assertEqual((view["long_polls"], view["statements_put"], view["last_put_age_s"]), (0, 0, None))
        tell(self.s, {"djp3": (self.s.incarnation + 5, 1)})
        self.assertEqual(self.s.mesh_view(GROUP)["corrections"], 1)


@needs_openssl
class MeshViewLeadAgentsTest(StoreCase):
    """R5.20, and the table of 5.5: the lead agents a key entry is remembered for."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock, superuser_key=self.don.public)
        self.alice_web, self.bob_docs = Lead(self.don, "alice-web"), Lead(self.don, "bob-docs", key_serial=2)

    def test_lead_agents_are_listed_in_order_of_id_with_a_count_of_agents_only(self):
        """R5.20: `statement_serial` 0 and both nulls when no statement was taken; the serial kept and both
        nulls once the statement has expired, as `bob-docs` is in the example of 5.5."""
        self.s.put_key(self.bob_docs.entry)
        self.s.put_key(self.alice_web.entry)
        self.assertEqual(lead_rows(self.s.mesh_view(GROUP)["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0, "expires_at": None, "agents": None},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 0, "expires_at": None, "agents": None}])
        soon = self.s.now_ms() + FIVE_MINUTES_MS
        self.s.put_statement(self.alice_web.statement(soon, two_agents(), serial=12))
        self.s.put_statement(self.bob_docs.statement(self.s.now_ms() + 60_000, two_agents()[:1], serial=40))
        self.clock.advance(60)
        self.s.expire()
        self.assertEqual(lead_rows(self.s.mesh_view(GROUP)["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12, "expires_at": soon, "agents": 2},
            {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40, "expires_at": None, "agents": None}])

    def test_read_only_agents_are_listed_apart_from_lead_agents(self):
        """5.5 table, R4.24: `lead_agents` has one row for each lead agent and `read_only_agents` one for each
        read-only agent, in order of id, so an id that is both is in both, each with its own serial. A
        read-only agent's row has `read_only_agent`, `key_serial`, and `public_key_hash`, and nothing about
        a statement."""
        self.assertEqual(self.s.mesh_view(GROUP)["read_only_agents"], [])
        self.s.put_key(self.alice_web.entry)
        before = self.s.mesh_view(GROUP)["lead_agents"]
        viz, frolic = Reader(self.don, "alice-grange-viz"), Reader(self.don, "alice-frolic")
        namesake = Reader(self.don, "alice-web", key_serial=4)
        for reader in (viz, namesake, frolic):
            self.s.put_key(reader.entry)
        view = self.s.mesh_view(GROUP)
        self.assertEqual(view["lead_agents"], before)
        self.assertEqual(view["read_only_agents"], [
            {"read_only_agent": "alice-frolic", "key_serial": 1, "public_key_hash": frolic.entry.public_key_hash()},
            {"read_only_agent": "alice-grange-viz", "key_serial": 1, "public_key_hash": viz.entry.public_key_hash()},
            {"read_only_agent": "alice-web", "key_serial": 4, "public_key_hash": namesake.entry.public_key_hash()}])
        self.assertEqual(view["read_only_agents"][0]["public_key_hash"], keys.key_hash(frolic.signer.public))
        self.assertRegex(view["read_only_agents"][0]["public_key_hash"], r"^sha256:[0-9a-f]{64}$")

    def test_a_new_key_starts_the_statement_serial_from_0(self):
        """5.5 table: the newest statement taken under that key."""
        self.s.put_key(self.alice_web.entry)
        self.s.put_statement(self.alice_web.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents(), serial=12))
        self.s.put_key(self.alice_web.new_key())
        self.assertEqual(lead_rows(self.s.mesh_view(GROUP)["lead_agents"]), [
            {"lead_agent": "alice-web", "key_serial": 2, "statement_serial": 0, "expires_at": None, "agents": None}])

    def test_a_request_held_open_on_the_cursor_is_counted_while_it_waits(self):
        """5.5 table: `long_polls` is the requests held open on `/v1/agents` at this moment."""
        self.s.put_key(self.alice_web.entry)
        waiter = threading.Thread(target=self.s.wait_for, args=(self.s.cursor, 10))
        waiter.start()
        deadline = time.monotonic() + 5
        while self.s.mesh_view(GROUP)["long_polls"] != 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        while_waiting = self.s.mesh_view(GROUP)["long_polls"]
        self.s.wait_for(self.s.cursor + 1, 10)                      # one answered at once is not held open
        self.s.put_statement(self.alice_web.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents()))
        waiter.join(10)                                             # the cursor moved, and the wait is over
        self.assertEqual((while_waiting, self.s.mesh_view(GROUP)["long_polls"]), (1, 0))

    def test_statements_put_counts_those_taken_through_the_put_and_no_others(self):
        """5.5 table: `statements_put` since start, and `last_put_age_s` since the last of them."""
        self.s.put_key(self.alice_web.entry)
        soon = self.s.now_ms() + FIVE_MINUTES_MS
        self.s.put_statement(self.alice_web.statement(soon, two_agents()))
        self.s.put_statement(self.alice_web.statement(soon, two_agents()))                 # a refresh is taken too
        self.clock.advance(7.2)
        self.refused(409, self.s.put_statement, self.alice_web.statement(soon, two_agents(), serial=1))
        self.s.take_push(message(statements=[self.alice_web.statement(soon, two_agents(), serial=9)]), SOURCE)
        view = self.s.mesh_view(GROUP)
        self.assertEqual((view["statements_put"], view["last_put_age_s"]), (2, 7.2))


@needs_openssl
class GossipViewTest(StoreCase):
    """R5.36: what a grange holds of one lead agent, or of one read-only agent, as gossip carries it."""

    def setUp(self):
        self.don = Signer()
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock, superuser_key=self.don.public)
        self.alice_web, self.bob_docs = Lead(self.don, "alice-web"), Lead(self.don, "bob-docs", key_serial=2)
        self.frolic = Reader(self.don, "alice-frolic", key_serial=3)
        self.s.put_key(self.alice_web.entry)
        self.s.put_key(self.bob_docs.entry)
        self.s.put_key(self.frolic.entry)
        self.stmt = self.alice_web.statement(self.s.now_ms() + FIVE_MINUTES_MS, two_agents(), serial=12)
        self.s.put_statement(self.stmt)
        self.s.put_statement(self.bob_docs.statement(self.s.now_ms() + 60_000, two_agents()[:1], serial=40))
        self.clock.advance(60)
        self.s.expire()                                         # the statement of `bob-docs` has expired
        tell(self.s, {"alice": (100, 535), "bob": (90, 541)})

    def test_the_entry_and_the_statement_whole_beside_the_whole_list_and_the_whole_digests(self):
        """R5.36: one gossip message in the schema of 5.3, as this grange would send it: `granges` its whole
        list, and `lead_agent_digest` and `read_only_agent_digest` its whole digests, as in a repair."""
        view, request = self.s.gossip_view(GROUP, "alice-web"), self.s.repair_request(GROUP)
        self.assertEqual((view.proto, view.group, view.sender, view.superuser_hash),
                         (PROTO, GROUP, "djp3", request.superuser_hash))
        self.assertEqual(view.granges, {"djp3": self.s.own_entry(), "alice": GrangeEntry(100, 535, False),
                                        "bob": GrangeEntry(90, 541, False)})
        self.assertEqual(view.digest, {"alice-web": (1, 12), "bob-docs": (2, 40)})
        self.assertEqual(view.read_only_digest, {"alice-frolic": 3})
        self.assertEqual((view.digest, view.read_only_digest), (request.digest, request.read_only_digest))
        self.assertEqual((view.key_entries, view.statements), ((self.alice_web.entry,), (self.stmt,)))
        body = view.to_json()
        self.assertEqual(sorted(body), ["group", "proto"])
        self.assertEqual(sorted(body["group"]), sorted([
            "name", "group_superuser_public_key_hash", "sending_grange", "granges", "lead_agent_digest",
            "read_only_agent_digest", "key_entries", "lead_agent_statements"]))
        self.assertEqual(body["group"]["read_only_agent_digest"], {"alice-frolic": 3})
        self.assertEqual(body["group"]["lead_agent_statements"], [self.stmt.to_json()])
        self.assertEqual(body["group"]["key_entries"], [self.alice_web.entry.to_json()])
        self.assertEqual(parse_gossip(body), view)                  # the fields a message has, and no others

    def test_the_entry_of_a_read_only_agent_whole_and_no_statement(self):
        """R5.36: with `read_only_agent=<id>`, `key_entries` holds the entry this grange remembers for that
        read-only agent, and `lead_agent_statements` is empty, since a read-only agent has no statement. The
        list and the two digests are whole all the same."""
        whole = self.s.gossip_view(GROUP, "alice-web")
        view = self.s.gossip_view(GROUP, "alice-frolic", READ_ONLY)
        self.assertEqual((view.key_entries, view.statements), ((self.frolic.entry,), ()))
        self.assertEqual((view.granges, view.digest, view.read_only_digest),
                         (whole.granges, whole.digest, whole.read_only_digest))
        group = view.to_json()["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([self.frolic.entry.to_json()], []))
        self.assertEqual(group["key_entries"][0]["signed"]["read_only_agent"], "alice-frolic")

    def test_an_id_is_asked_for_among_lead_agents_or_among_read_only_agents(self):
        """R5.36, R4.24: an id means one thing among lead agents and another among read-only agents. Asked
        for as a lead agent, `alice-frolic` has no entry here, and neither has `alice-web` asked for as a
        read-only agent; and when both kinds have the id, each answer holds its own."""
        for view in (self.s.gossip_view(GROUP, "alice-frolic"), self.s.gossip_view(GROUP, "alice-web", READ_ONLY)):
            self.assertEqual((view.key_entries, view.statements), ((), ()))
        namesake = Reader(self.don, "alice-web", key_serial=9)
        self.s.put_key(namesake.entry)
        lead, reader = self.s.gossip_view(GROUP, "alice-web"), self.s.gossip_view(GROUP, "alice-web", READ_ONLY)
        self.assertEqual((lead.key_entries, lead.statements), ((self.alice_web.entry,), (self.stmt,)))
        self.assertEqual((reader.key_entries, reader.statements), ((namesake.entry,), ()))
        self.assertEqual((reader.digest["alice-web"], reader.read_only_digest["alice-web"]), ((1, 12), 9))

    def test_an_entry_and_no_statement_when_the_last_has_expired_or_none_has_come(self):
        """R5.36: `lead_agent_statements` is empty, and the list of granges and the digests are whole."""
        whole = self.s.gossip_view(GROUP, "alice-web")
        view = self.s.gossip_view(GROUP, "bob-docs")
        self.assertEqual((view.key_entries, view.statements), ((self.bob_docs.entry,), ()))
        self.assertEqual((view.granges, view.digest, view.read_only_digest),
                         (whole.granges, whole.digest, whole.read_only_digest))
        carol = Lead(self.don, "carol")
        self.s.put_key(carol.entry)
        view = self.s.gossip_view(GROUP, "carol")
        self.assertEqual((view.key_entries, view.statements), ((carol.entry,), ()))
        self.assertEqual(view.digest["carol"], (1, 0))

    def test_both_lists_empty_when_no_entry_is_remembered_for_the_id(self):
        """R5.36."""
        whole = self.s.gossip_view(GROUP, "alice-web")
        for view in (self.s.gossip_view(GROUP, "carol"), self.s.gossip_view(GROUP, "carol", READ_ONLY)):
            self.assertEqual((view.key_entries, view.statements), ((), ()))
            self.assertEqual((view.granges, view.digest, view.read_only_digest),
                             (whole.granges, whole.digest, whole.read_only_digest))

    def test_asking_changes_nothing(self):
        """R5.36: nothing is merged, no counter and no cursor moves, and nothing is kept."""
        with self.unchanged(self.s):
            for agent_id in ("alice-web", "bob-docs", "carol", "alice-frolic"):
                self.s.gossip_view(GROUP, agent_id)
                self.s.gossip_view(GROUP, agent_id, READ_ONLY)
        view = self.s.gossip_view(GROUP, "carol")
        self.assertEqual((view.digest, view.read_only_digest),
                         ({"alice-web": (1, 12), "bob-docs": (2, 40)}, {"alice-frolic": 3}))


if __name__ == "__main__":
    unittest.main()
