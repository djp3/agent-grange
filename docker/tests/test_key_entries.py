"""A key entry put to any grange, remembered, and carried by gossip to the
grange it is for (R4.14, R5.29 to R5.31, R5.37, R5.38, R6.23)."""
import unittest
from dataclasses import replace

from grange.api_gossip import GossipApp, parse_reply
from grange.clock import FakeClock
from grange.config import Config
from grange.gossip import Core, Result
from grange.model import GossipMessage, KeyEntry, Record, ValidationError, encode_json, parse_gossip
from grange.state import ACCEPTED, ENTRY, LOCAL, OlderKey, Store
from grange.stats import Stats

from helpers import board, make_store
from keysupport import Signer, needs_openssl
from test_mesh import Discovery, Transport
from test_model import message_json

ALICE, BOB, CAROL = "100.64.0.6:7789", "100.64.0.2:7789", "100.64.0.7:7789"


def entry(gid="alice", serial=1, tag="a") -> KeyEntry:
    """An entry nobody signed. The Store does not check signatures; the routes do."""
    return KeyEntry(group="default", grange=gid, key_serial=serial, public_key=f"public-key-{tag}", sig="sig")


def body(gid="alice", inc=100, counter=1, rev=1, key=None) -> Record:
    return Record(grange=gid, incarnation=inc, counter=counter, rev=rev, farm_age_s=1.0, farm_stale=False,
                  leaving=False, agents=(), key=key)


def push(sender="eve", records=(), entries=()) -> GossipMessage:
    return GossipMessage(proto=2, group="default", sender=sender, digest=None, records=list(records),
                         key_entries=tuple(entries))


def remembered(store: Store) -> list:
    return [(e["grange"], e["key_serial"], e["in_record"]) for e in store.mesh_view()["key_entries"]]


class PutToAnyGrangeTest(unittest.TestCase):
    """R5.29, R5.30, R4.14: in the Store, where the route leaves a verified entry."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def test_an_entry_for_another_grange_is_remembered_and_changes_nothing_of_ours(self):
        first = entry()
        rev, cursor = self.s.rev, self.s.cursor
        self.assertTrue(self.s.set_key(first))
        self.assertEqual((self.s.rev, self.s.cursor, self.s.key, self.s.own_body().key), (rev, cursor, None, None))
        self.assertEqual([(e.kind, e.entry, e.source, e.record) for e in self.s.events], [(ENTRY, first, None, None)])
        self.assertEqual(remembered(self.s), [("alice", 1, False)])
        self.assertNotIn("alice", board(self.s))                 # nothing on the board until her record comes

    def test_an_older_one_and_a_newer_one(self):
        self.s.set_key(entry(serial=2, tag="b"))
        with self.assertRaises(OlderKey) as cm:
            self.s.set_key(entry(serial=1))
        self.assertEqual(str(cm.exception), "the key entry for alice has serial 1; this grange has taken serial 2")
        self.assertEqual(len(self.s.events), 1)
        newer = entry(serial=3, tag="c")
        self.assertTrue(self.s.set_key(newer))
        self.assertEqual(([e.entry for e in self.s.events][-1], remembered(self.s)), (newer, [("alice", 3, False)]))

    def test_the_same_one_put_again_is_handed_on_again_until_its_grange_shows_it(self):
        """R5.30, R6.23: the super user trying once more, after a hand-on that was lost."""
        held = entry(serial=2, tag="b")
        self.s.set_key(held)
        self.assertFalse(self.s.set_key(held))                   # nothing here changes
        self.assertEqual([(e.kind, e.entry) for e in self.s.events], [(ENTRY, held), (ENTRY, held)])
        self.s.apply_body(body(key=held))                        # her record shows it now
        handed_on = len([e for e in self.s.events if e.kind == ENTRY])
        self.assertFalse(self.s.set_key(held))
        self.assertEqual(len([e for e in self.s.events if e.kind == ENTRY]), handed_on)
        self.assertEqual(self.s.pending(), [])

    def test_of_two_with_one_serial_the_one_put_last_is_remembered_and_is_not_handed_on(self):
        """R4.14. Handing it on would pass the pair back and forth between granges."""
        self.s.set_key(entry(serial=2, tag="b"))
        twin = entry(serial=2, tag="c")
        self.assertTrue(self.s.set_key(twin))
        self.assertEqual(len(self.s.events), 1)
        self.assertEqual(self.s.push_messages([], to="alice")[0].key_entries, (twin,))

    def test_its_own_entry_is_a_content_change_as_before(self):
        mine = entry("djp3", 1)
        self.assertTrue(self.s.set_key(mine))
        self.assertEqual((self.s.rev, self.s.own_body().key, remembered(self.s)), (2, mine, [("djp3", 1, True)]))
        self.assertEqual([e.kind for e in self.s.events], [LOCAL])

    def test_each_id_has_its_own_serial(self):
        self.s.set_key(entry("alice", 5))
        self.assertTrue(self.s.set_key(entry("bob", 1)))
        self.assertTrue(self.s.set_key(entry("djp3", 1)))
        self.assertEqual(remembered(self.s), [("alice", 5, False), ("bob", 1, False), ("djp3", 1, True)])


class BesideTheRecordsTest(unittest.TestCase):
    """R5.37: what a grange does with the entries of a message, after its records."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def test_another_granges_entry_is_remembered_when_it_is_newer_or_the_first(self):
        first, second = entry(serial=1), entry(serial=2, tag="b")
        self.s.take_push(push(entries=[first]), source=BOB)
        self.assertEqual([(e.kind, e.entry, e.source) for e in self.s.events], [(ENTRY, first, BOB)])
        self.s.take_push(push(entries=[second]), source=CAROL)
        self.assertEqual(([e.entry for e in self.s.events], remembered(self.s)),
                         ([first, second], [("alice", 2, False)]))

    def test_an_older_one_the_same_one_and_one_with_the_same_serial_are_passed_over(self):
        """No fault, no count, nothing handed on."""
        held = entry(serial=2, tag="b")
        self.s.set_key(held)
        for late in (entry(serial=1), held, entry(serial=2, tag="c")):
            self.assertEqual(self.s.take_push(push(entries=[late]), source=BOB), [])
        self.assertEqual(len(self.s.events), 1)
        self.assertEqual(self.s.push_messages([], to="alice")[0].key_entries, (held,))

    def test_its_own_entry_is_taken_under_the_rules_of_the_route(self):
        mine = entry("djp3", 2, tag="b")
        cursor = self.s.cursor
        self.s.take_push(push(entries=[mine]), source=BOB)
        self.assertEqual((self.s.key, self.s.rev, self.s.own_body().key), (mine, 2, mine))
        self.assertNotEqual(self.s.cursor, cursor)
        self.assertEqual([(e.kind, e.record.key) for e in self.s.events], [(LOCAL, mine)])
        for other in (mine, entry("djp3", 1)):                       # the same, and an older one: nothing
            self.s.take_push(push(entries=[other]), source=BOB)
        self.assertEqual((self.s.key, self.s.rev, len(self.s.events)), (mine, 2, 1))
        twin = entry("djp3", 2, tag="c")                              # an equal serial is not lower (R5.29)
        self.s.take_push(push(entries=[twin]), source=BOB)
        self.assertEqual((self.s.key, self.s.rev), (twin, 3))

    def test_a_grange_that_is_leaving_takes_none_for_itself(self):
        self.s.leave()
        rev = self.s.rev
        self.s.take_push(push(entries=[entry("djp3", 1)]), source=BOB)
        self.assertEqual((self.s.key, self.s.rev), (None, rev))

    def test_the_records_come_first(self):
        """An entry in a record and a newer one beside it, in one message."""
        in_record, beside = entry(serial=2, tag="b"), entry(serial=3, tag="c")
        outcomes = self.s.take_push(push(records=[body(key=in_record)], entries=[beside]), source=BOB)
        self.assertEqual((outcomes, remembered(self.s)), ([ACCEPTED], [("alice", 3, False)]))
        self.assertEqual(board(self.s)["alice"]["key"], in_record.to_json())

    def test_a_repair_request_and_a_repair_response_carry_them_too(self):
        bob = make_store("bob", self.clock)
        for_bob, for_alice = entry("bob", 1), entry(serial=4, tag="d")
        self.s.set_key(for_bob)
        bob.set_key(for_alice)
        request = self.s.repair_request(to="bob")
        self.assertEqual(request.key_entries, (for_bob,))
        reply = bob.answer_repair(request, source="djp3")
        self.assertEqual(bob.key, for_bob)                              # bob took his own from the request
        self.assertEqual(reply.key_entries, ())                         # and has none to give djp3 for itself
        reply.key_entries = (for_alice,)
        self.s.take_repair_response(reply, source="bob")
        self.assertEqual(remembered(self.s), [("alice", 4, False), ("bob", 1, True)])


class WhatAMessageCarriesTest(unittest.TestCase):
    """R5.38: the entry remembered for the grange a message goes to, while
    nothing shows that it holds it."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)
        self.entry = entry(serial=2, tag="b")

    def carried(self, to="alice"):
        return (self.s.push_messages([], to=to), self.s.repair_request(to=to).key_entries)

    def test_when_no_record_is_held_for_it(self):
        self.s.set_key(self.entry)
        (message,), request = self.carried()
        self.assertEqual((message.key_entries, message.records, request), ((self.entry,), [], (self.entry,)))

    def test_when_its_record_carries_none_or_an_older_one(self):
        self.s.set_key(self.entry)
        self.s.apply_body(body())
        self.assertEqual(self.carried()[1], (self.entry,))
        fresh = make_store("djp3", self.clock)
        fresh.apply_body(body(key=entry(serial=1)))
        fresh.set_key(self.entry)
        self.assertEqual(fresh.repair_request(to="alice").key_entries, (self.entry,))

    def test_not_when_its_record_carries_it(self):
        self.s.apply_body(body(key=self.entry))
        self.assertEqual(self.carried(), ([], ()))
        self.assertEqual(remembered(self.s), [("alice", 2, True)])

    def test_when_its_repair_request_shows_it_has_restarted(self):
        """Its record here still carries the entry, and its request gives it a later incarnation."""
        self.s.apply_body(body(key=self.entry))
        alice = make_store("alice", self.clock)
        self.assertGreater(alice.incarnation, 100)
        reply = self.s.answer_repair(alice.repair_request(), source=ALICE)
        self.assertEqual(reply.key_entries, (self.entry,))
        same_life = replace(alice.repair_request(), digest={"alice": alice.digest()["alice"]._replace(incarnation=100)})
        self.assertEqual(self.s.answer_repair(same_life, source=ALICE).key_entries, ())

    def test_nothing_for_itself_for_a_stranger_or_for_nobody(self):
        self.s.set_key(self.entry)
        self.s.set_key(entry("djp3", 1))
        for to in ("djp3", "zed", None):
            self.assertEqual(self.carried(to), ([], ()), to)

    def test_it_goes_first_beside_whatever_else_is_pushed(self):
        self.s.set_key(self.entry)
        other = entry("bob", 1)
        (message,) = self.s.push_messages([self.s.own_body()], to="alice", entries=[other, self.entry])
        self.assertEqual((message.key_entries, [r.grange for r in message.records]), ((self.entry, other), ["djp3"]))

    def test_every_message_of_a_push_that_is_split_carries_it(self):
        """R5.38: 250 bodies are two messages, and the grange they go to is owed its entry in each."""
        self.s.set_key(self.entry)
        other = [entry(f"g{i:02d}", 1) for i in range(20)]
        bodies = [body(gid=f"h{i:03d}") for i in range(250)]
        messages = self.s.push_messages(bodies, to="alice", entries=other)
        self.assertEqual([len(m.records) for m in messages], [200, 50])
        self.assertEqual([m.key_entries[0] for m in messages], [self.entry, self.entry])
        self.assertEqual([len(m.key_entries) for m in messages], [16, 6])
        self.assertEqual([e for m in messages for e in m.key_entries[1:]], other)

    def test_more_entries_than_one_message_may_hold_go_in_several(self):
        many = [entry(f"g{i:02d}", 1) for i in range(40)]
        messages = self.s.push_messages([self.s.own_body()], entries=many)
        self.assertEqual([len(m.key_entries) for m in messages], [16, 16, 8])
        self.assertEqual([len(m.records) for m in messages], [1, 0, 0])
        self.assertEqual([e for m in messages for e in m.key_entries], many)


class OfferedAndShownTest(unittest.TestCase):
    """R4.14, R5.35: an entry that has only been offered does not count against
    its grange's record, which goes on carrying the older one until that grange
    has taken the new one."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)
        self.first, self.second = entry(serial=1), entry(serial=2, tag="b")
        self.s.apply_body(body(key=self.first))                  # alice's record shows her first key

    def test_her_record_with_the_older_entry_is_still_taken_while_the_newer_is_on_its_way(self):
        self.s.take_push(push(entries=[self.second]), source=BOB)
        self.assertEqual(remembered(self.s), [("alice", 2, False)])
        changed = body(rev=2, counter=2, key=self.first)         # her agents changed before the new key reached her
        self.assertIsNone(self.s.older_key([changed]))
        self.assertEqual(self.s.apply_body(changed), ACCEPTED)
        self.assertEqual((board(self.s)["alice"]["key"], remembered(self.s)),
                         (self.first.to_json(), [("alice", 2, False)]))
        self.assertEqual((self.s.pending(), self.s.repair_request(to="alice").key_entries), (["alice"], (self.second,)))

    def test_once_her_record_has_shown_the_newer_one_the_older_is_refused(self):
        self.s.take_push(push(entries=[self.second]), source=BOB)
        self.assertEqual(self.s.apply_body(body(rev=2, counter=2, key=self.second)), ACCEPTED)
        self.assertEqual((remembered(self.s), self.s.pending()), ([("alice", 2, True)], []))
        with self.assertRaises(OlderKey) as cm:
            self.s.take_push(push(records=[body(rev=3, counter=3, key=self.first)]), source=BOB)
        self.assertEqual((cm.exception.serial, cm.exception.taken), (1, 2))

    def test_the_same_holds_for_one_put_here(self):
        self.s.set_key(self.second)
        self.assertEqual(self.s.apply_body(body(rev=2, counter=2, key=self.first)), ACCEPTED)
        with self.assertRaises(OlderKey):                         # though it is not put back here
            self.s.set_key(self.first)

    def test_a_grange_with_her_older_record_can_still_answer_one_that_knows_of_the_newer(self):
        """Both remember the newer entry. One holds her record with the older
        one, and the other holds none. The answer is used whole, and brings
        the asker its own entry with it."""
        bob = make_store("bob", self.clock)
        for_bob = entry("bob", 1)
        for store in (self.s, bob):
            store.take_push(push(entries=[self.second]), source=CAROL)
        self.s.set_key(for_bob)
        reply = self.s.answer_repair(bob.repair_request(), source=BOB)
        self.assertEqual(([r.grange for r in reply.records], reply.key_entries), (["djp3", "alice"], (for_bob,)))
        bob.take_repair_response(reply, source="djp3")
        self.assertEqual((bob.key, board(bob)["alice"]["key"]), (for_bob, self.first.to_json()))
        self.assertEqual(remembered(bob), [("alice", 2, False), ("bob", 1, True)])


class ARestartHealsItselfTest(unittest.TestCase):
    """R5.31, and the two cases of R5.35."""

    def setUp(self):
        self.clock = FakeClock()
        self.don = make_store("djp3", self.clock)
        self.alice = make_store("alice", self.clock)
        self.first, self.second = entry(serial=1), entry(serial=2, tag="b")
        self.alice.set_key(self.second)
        self.don.take_push(self.alice.push_message([self.alice.own_body()]), source=ALICE)

    def restarted(self) -> Store:
        self.clock.advance(5)
        return make_store("alice", self.clock)

    def test_the_answer_to_its_first_repair_request_brings_its_entry_back(self):
        alice = self.restarted()
        self.assertEqual((alice.key, remembered(alice)), (None, []))
        reply = self.don.answer_repair(alice.repair_request(), source=ALICE)
        followup = alice.take_repair_response(reply, source="djp3")
        self.assertEqual((alice.key, alice.rev, alice.own_body().key), (self.second, 2, self.second))
        self.don.take_push(alice.push_message(followup), source=ALICE)
        self.assertEqual(board(self.don)["alice"]["key"], self.second.to_json())
        self.assertEqual((remembered(self.don), self.don.repair_request(to="alice").key_entries),
                         ([("alice", 2, True)], ()))

    def test_a_request_sent_to_it_brings_it_back_as_well(self):
        """Its new record, with no entry, has reached the other grange first."""
        alice = self.restarted()
        self.don.take_push(alice.push_message([alice.own_body()]), source=ALICE)
        self.assertIsNone(board(self.don)["alice"]["key"])
        alice.answer_repair(self.don.repair_request(to="alice"), source="djp3")
        self.assertEqual(alice.key, self.second)

    def test_given_an_older_entry_first_it_is_given_the_newest(self):
        """R5.35: its record is refused, and the answer to its repair request sets it right."""
        alice = self.restarted()
        alice.set_key(self.first)
        with self.assertRaises(OlderKey):
            self.don.take_push(alice.push_message([alice.own_body()]), source=ALICE)
        reply = self.don.answer_repair(alice.repair_request(), source=ALICE)
        self.assertEqual(reply.key_entries, (self.second,))
        followup = alice.take_repair_response(reply, source="djp3")
        self.assertEqual(alice.key, self.second)
        self.assertEqual(self.don.take_push(alice.push_message(followup), source=ALICE), [ACCEPTED])
        with self.assertRaises(OlderKey):
            alice.set_key(self.first)

    def test_when_every_grange_has_restarted_nobody_has_it(self):
        alice, don = self.restarted(), make_store("djp3", self.clock)
        reply = don.answer_repair(alice.repair_request(), source=ALICE)
        self.assertEqual(reply.key_entries, ())
        don.set_key(self.second)                                           # the super user puts it again, anywhere
        alice.answer_repair(don.repair_request(to="alice"), source="djp3")
        self.assertEqual(alice.key, self.second)


class HandedOnOnceTest(unittest.TestCase):
    """R6.23, and R5.38 where the core does the sending."""

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock)
        self.transport = Transport()
        self.core = Core(self.store, self.store.cfg, self.clock, self.transport,
                         Discovery({ALICE: True, BOB: True, CAROL: True}), "100.64.0.5:7789", stats=Stats(self.clock))
        self.core.refresh_discovery()                     # the core has subscribed itself to the store's events

    def sent(self):
        out = [(addr, msg.key_entries, [r.grange for r in msg.records]) for addr, msg, _, _ in self.transport.sent]
        self.transport.sent.clear()
        return sorted(out, key=lambda sent: sent[0])

    def test_an_entry_put_here_goes_to_every_neighbour_with_no_records(self):
        first = entry()
        self.store.set_key(first)
        everyone = [(BOB, (first,), []), (ALICE, (first,), []), (CAROL, (first,), [])]
        self.assertEqual(self.sent(), everyone)
        self.store.set_key(first)                                 # put again: handed on again (R6.23)
        self.assertEqual(self.sent(), everyone)
        self.store.apply_body(body(key=first))                    # her record shows it
        self.sent()                                               # (her record is forwarded; not what is asked here)
        self.store.set_key(first)
        self.assertEqual(self.sent(), [])

    def test_one_that_came_from_a_neighbour_goes_to_the_others(self):
        first = entry()
        self.store.take_push(push(entries=[first]), source=BOB)
        self.assertEqual(self.sent(), [(ALICE, (first,), []), (CAROL, (first,), [])])
        self.store.take_push(push(entries=[first]), source=CAROL)             # and it comes round again: not handed on
        self.assertEqual(self.sent(), [])

    def test_a_request_to_a_bound_address_carries_that_granges_entry(self):
        first = entry()
        self.store.set_key(first)
        self.sent()
        self.core.repair(ALICE)                                               # nobody is bound to the address yet
        self.assertEqual(self.sent(), [(ALICE, (), [])])
        self.core.on_incoming(ALICE, "alice")
        self.core.repair(ALICE)
        self.core.repair(BOB)
        self.assertEqual(self.sent(), [(BOB, (), []), (ALICE, (first,), [])])
        self.core.push(ALICE, [self.store.own_body()])
        self.assertEqual(self.sent(), [(ALICE, (first,), ["djp3"])])

    def test_a_grange_still_owed_its_entry_is_pushed_it_at_each_discovery_refresh(self):
        """R6.23: what makes up for a hand-on that was lost. A grange repairs
        with a neighbour only when it has no other live peer, so in a quiet
        mesh nothing else would send it."""
        for_alice, for_bob, for_zed = entry(), entry("bob", 1), entry("zed", 1)
        for e in (for_alice, for_bob, for_zed):
            self.store.set_key(e)
        self.sent()                                               # the hand-ons, which this test supposes lost
        self.assertEqual(self.core.offer_pending(), [])           # no address is bound to any of the three
        self.core.on_incoming(ALICE, "alice")
        self.core.on_incoming(BOB, "bob")
        self.store.apply_body(body(gid="bob", key=for_bob))       # bob's record shows his
        self.sent()
        self.assertEqual(self.core.offer_pending(), [ALICE])
        self.assertEqual(self.sent(), [(ALICE, (for_alice,), [])])
        self.core.set_stale(True)                                 # nothing is sent while the image is stale
        self.assertEqual((self.core.offer_pending(), self.sent()), ([], []))
        self.core.set_stale(False)
        self.clock.advance(self.store.cfg.discovery_s + 0.1)      # and the tick does it by itself
        self.core.tick()
        self.assertIn((ALICE, (for_alice,), []), self.sent())
        self.core.failed.add(ALICE)                               # outside the live set: nothing is sent to it
        self.core.discovery.answer[ALICE] = False
        self.core.refresh_discovery()
        self.core.failed.add(ALICE)
        self.assertEqual((self.core.offer_pending(), self.sent()), ([], []))

    def test_the_last_push_of_a_leaving_grange_carries_it_too(self):
        """R5.38: a message to a grange, whatever the occasion."""
        self.core.on_incoming(ALICE, "alice")
        first = entry()
        self.store.set_key(first)
        self.sent()
        self.assertEqual(self.core.leave(), 3)
        self.assertEqual(self.sent(), [(BOB, (), ["djp3"]), (ALICE, (first,), ["djp3"]), (CAROL, (), ["djp3"])])

    def test_the_owner_gets_one_copy_when_it_is_also_a_neighbour(self):
        self.core.on_incoming(ALICE, "alice")
        first = entry()
        self.store.set_key(first)
        self.assertEqual([entries for addr, entries, _ in self.sent() if addr == ALICE], [(first,)])


@needs_openssl
class OverGossipTest(unittest.TestCase):
    """R5.37 at the gossip endpoint, and the example of 5.6, with entries the super user signed."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.other = Signer(), Signer()

    def setUp(self):
        self.clock = FakeClock()
        self.don, self.stats, self.app = self.grange("djp3")
        self.alice, self.alice_stats, self.alice_app = self.grange("alice")

    def grange(self, gid):
        cfg = Config(grange_id=gid, superuser_key=self.boss.public)
        store, stats = Store(cfg, self.clock, log=lambda m: None), Stats(self.clock)
        return store, stats, GossipApp(store, None, stats, cfg, allow_source=lambda ip: ip.startswith("100."))

    def send(self, msg, app=None, source="100.64.0.9"):
        return (app or self.app).handle(source, encode_json(msg if isinstance(msg, dict) else msg.to_json()))

    def test_an_entry_beside_the_records_that_is_not_signed_refuses_the_whole_message(self):
        bob = Store(Config(grange_id="bob", superuser_key=self.boss.public), self.clock, log=lambda m: None)
        message = bob.push_message([bob.own_body()], entries=[self.other.entry("alice")]).to_json()
        status, answer = self.send(message)
        self.assertEqual((status, self.stats.rejected["key"]), (403, 1))
        self.assertEqual(answer["error"], "the key entry for alice is not signed by this mesh's super user")
        self.assertEqual((self.don.peer_ids(), remembered(self.don)), ([], []))
        message["key_entries"] = [self.boss.entry("alice").to_json()]
        self.assertEqual(self.send(message), (204, None))
        self.assertEqual((self.don.peer_ids(), remembered(self.don)), (["bob"], [("alice", 1, False)]))

    def test_one_that_is_not_an_entry_or_is_for_another_group_is_400(self):
        good = self.boss.entry("alice").to_json()
        top = {**message_json("bob", records=[]), "superuser_public_key_hash": self.don.cfg.superuser_hash}
        for bad in ({}, "x", {**good, "sig": "short"}, self.boss.entry("alice", group="other").to_json()):
            self.assertEqual(self.send({**top, "key_entries": [bad]})[0], 400, str(bad)[:60])
        for value in (None, {}, "x"):
            self.assertEqual(self.send({**top, "key_entries": value})[0], 400)
        without = {k: v for k, v in top.items() if k != "key_entries"}
        self.assertEqual(self.send(without)[0], 400)
        with self.assertRaises(ValidationError) as cm:
            parse_gossip(without)
        self.assertEqual((cm.exception.status, cm.exception.message), (400, "body lacks 'key_entries'"))
        self.assertEqual((self.stats.rejected["key"], remembered(self.don)), (0, []))

    def test_more_than_sixteen_is_413(self):
        entries = [self.boss.entry("alice").to_json()] * 17
        message = {**message_json("bob", records=[]), "superuser_public_key_hash": self.don.cfg.superuser_hash,
                   "key_entries": entries}
        self.assertEqual(self.send(message)[0], 413)
        message["key_entries"] = entries[:16]
        self.assertEqual(self.send(message)[0], 204)

    def test_a_reply_with_an_unsigned_entry_beside_its_records_is_not_used(self):
        reply = self.don.answer_repair(self.alice.repair_request()).to_json()
        self.assertIsNotNone(parse_reply(encode_json(reply), self.alice.cfg))
        reply["key_entries"] = [self.other.entry("alice").to_json()]
        self.assertIsNone(parse_reply(encode_json(reply), self.alice.cfg))

    def test_the_example_of_5_6_steps_one_two_and_five(self):
        # 1: Don puts Alice's entry to his own grange, and gossip takes it to hers
        hers = self.boss.entry("alice", key_serial=1)
        handed_on = []
        self.don.subscribe(handed_on.append)
        self.don.set_key(hers)
        self.assertEqual((self.don.rev, remembered(self.don)), (1, [("alice", 1, False)]))
        rev = self.alice.rev
        relayed = self.don.push_messages([], entries=[e.entry for e in handed_on])
        self.assertEqual(self.send(relayed[0], app=self.alice_app, source="100.64.0.5"), (204, None))
        self.assertEqual((self.alice.rev, self.alice.key), (rev + 1, hers))
        self.send(self.alice.push_message([self.alice.own_body()]), source="100.64.0.6")
        self.assertEqual((board(self.don)["alice"]["key"], remembered(self.don)),
                         (hers.to_json(), [("alice", 1, True)]))
        # 2: Carol's laptop is closed; her entry waits, and goes with the first message to her
        carols = self.boss.entry("carol")
        self.don.set_key(carols)
        self.assertEqual(remembered(self.don), [("alice", 1, True), ("carol", 1, False)])
        carol, _, carol_app = self.grange("carol")
        status, reply = self.send(carol.repair_request(), source="100.64.0.7")
        self.assertEqual((status, reply["key_entries"]), (200, [carols.to_json()]))
        carol.take_repair_response(parse_reply(encode_json(reply), carol.cfg), source="djp3")
        self.assertEqual(carol.key, carols)
        # 5: Alice restarts, and the answer to her first repair request carries her entry
        self.clock.advance(30)
        again, _, _ = self.grange("alice")
        status, reply = self.send(again.repair_request(), source="100.64.0.6")
        self.assertEqual((status, reply["key_entries"]), (200, [hers.to_json()]))
        again.take_repair_response(parse_reply(encode_json(reply), again.cfg), source="djp3")
        self.assertEqual((again.key, again.rev), (hers, 2))

    def test_a_repair_response_with_entries_is_merged_by_the_core(self):
        """The requester side over the core: the entries are taken with the response."""
        transport = Transport()
        core = Core(self.alice, self.alice.cfg, self.clock, transport, Discovery({"100.64.0.5:7789": True}),
                    ALICE, stats=Stats(self.clock))
        core.refresh_discovery()
        hers = self.boss.entry("alice")
        self.don.set_key(hers)
        core.repair("100.64.0.5:7789")
        _, request, _, done = transport.sent[-1]
        done(Result(True, 200, self.don.answer_repair(request, source=ALICE)))
        self.assertEqual(self.alice.key, hers)


if __name__ == "__main__":
    unittest.main()
