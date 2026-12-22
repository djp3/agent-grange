"""The serial of a key entry: which of a grange's entries is the later (R4.14, R5.35)."""
import copy
import unittest
from dataclasses import replace
from unittest import mock

from grange.api_gossip import GossipApp
from grange.clock import FakeClock
from grange.config import Config
from grange.gossip import Core, Result
from grange.model import Agent, KeyEntry, Record, encode_json, json_size
from grange.state import (ACCEPTED, IGNORED, OLDER_KEY, OVERFLOW, OWN, REFRESHED, OlderKey, Store)
from grange.stats import Stats

from helpers import board, make_store
from keysupport import EXAMPLE, Signer, needs_openssl
from test_mesh import Discovery, Transport

DON, CAROL, EVE = "100.64.0.5", "100.64.0.7", "100.64.0.9"


def entry(gid="alice", serial=1, tag="a") -> KeyEntry:
    """An entry nobody signed. The Store does not check signatures; the routes do."""
    return KeyEntry(group="default", grange=gid, key_serial=serial, public_key=f"public-key-{tag}", sig="sig")


def body(gid="alice", inc=100, counter=1, rev=1, key=None, leaving=False) -> Record:
    return Record(grange=gid, incarnation=inc, counter=counter, rev=rev, farm_age_s=1.0, farm_stale=False,
                  leaving=leaving, agents=(), key=key)


def everything(store: Store) -> dict:
    """All a Store holds, copied, so that two moments can be compared."""
    apart = ("_lock", "_changed", "_listeners", "_batch_listeners", "log", "clock", "cfg", "events")
    return copy.deepcopy({name: value for name, value in vars(store).items() if name not in apart})


class StoreTest(unittest.TestCase):
    """R4.14, in the Store, whatever way a body comes in."""

    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def key(self, gid="alice"):
        return board(self.s)[gid]["key"]

    def test_newer_content_with_a_lower_serial_is_not_taken(self):
        second = entry(serial=2, tag="b")
        self.assertEqual(self.s.apply_body(body(rev=2, counter=2, key=second)), ACCEPTED)
        cursor, events = self.s.cursor, len(self.s.events)
        self.assertEqual(self.s.apply_body(body(rev=3, counter=3, key=entry(serial=1))), OLDER_KEY)
        self.assertEqual(self.s.apply_body(body(inc=200, key=entry(serial=1))), OLDER_KEY)      # nor in a new life
        self.assertEqual((self.key(), self.s.cursor, len(self.s.events)), (second.to_json(), cursor, events))
        self.assertEqual(self.s.mesh_view()["records"]["alice"]["rev"], 2)

    def test_an_equal_serial_is_not_lower(self):
        """Two entries with one serial are equally current; the later record decides."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        other = entry(serial=2, tag="c")
        self.assertEqual(self.s.apply_body(body(rev=3, counter=3, key=other)), ACCEPTED)
        self.assertEqual(self.key(), other.to_json())

    def test_a_higher_serial_is_taken_and_is_then_the_one_remembered(self):
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2)))
        self.assertEqual(self.s.apply_body(body(rev=3, counter=3, key=entry(serial=5, tag="e"))), ACCEPTED)
        self.assertEqual(self.s.apply_body(body(rev=4, counter=4, key=entry(serial=4, tag="d"))), OLDER_KEY)
        self.assertEqual(self.key()["signed"]["key_serial"], 5)

    def test_a_late_body_is_passed_over_as_it_always_was(self):
        """R5.35: older content is late, and no fault, whatever its serial."""
        self.s.apply_body(body(rev=5, counter=5, key=entry(serial=2, tag="b")))
        late = body(rev=4, counter=4, key=entry(serial=1))
        self.assertIsNone(self.s.older_key([late]))
        self.assertEqual(self.s.apply_body(late), IGNORED)
        same = body(rev=5, counter=5, key=entry(serial=1))               # the version held, with other content
        self.assertEqual((self.s.older_key([same]), self.s.apply_body(same)), (None, IGNORED))
        fresher = body(rev=4, counter=9, key=entry(serial=1))            # and its liveness still counts
        self.assertEqual((self.s.older_key([fresher]), self.s.apply_body(fresher)), (None, REFRESHED))
        self.assertEqual(self.key()["signed"]["key_serial"], 2)

    def test_a_record_with_no_entry_is_taken_and_the_serial_stays(self):
        """What a grange sends after a restart."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        self.assertEqual(self.s.apply_body(body(inc=200)), ACCEPTED)
        self.assertIsNone(self.key())
        self.assertEqual(self.s.apply_body(body(inc=200, rev=2, counter=2, key=entry(serial=1))), OLDER_KEY)
        self.assertIsNone(self.key())
        self.assertEqual(self.s.apply_body(body(inc=200, rev=2, counter=2, key=entry(serial=2, tag="b"))), ACCEPTED)

    def test_the_serial_outlives_the_record_it_came_in(self):
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.assertEqual(self.s.expire(), ["alice"])
        self.clock.advance(self.s.cfg.forget_s + 1)
        self.s.expire()
        self.assertEqual((self.s.peer_ids(), self.s.mesh_view()["forgotten"]), ([], []))
        first = body(inc=300, key=entry(serial=1))
        self.assertIsInstance(self.s.older_key([first]), OlderKey)
        self.assertEqual((self.s.apply_body(first), self.s.peer_ids()), (OLDER_KEY, []))
        self.assertEqual(self.s.apply_body(body(inc=300, key=entry(serial=2, tag="b"))), ACCEPTED)

    def test_a_lagging_copy_of_a_forgotten_record_is_still_only_late(self):
        """R6.6 comes first: it would not be taken, so its serial is not looked at."""
        self.s.apply_body(body(rev=1, counter=1, key=entry(serial=1)))
        self.s.apply_body(body(rev=2, counter=5, key=entry(serial=2, tag="b")))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        lagging = body(rev=1, counter=1, key=entry(serial=1))
        self.assertEqual((self.s.older_key([lagging]), self.s.apply_body(lagging)), (None, IGNORED))

    def test_a_leaving_body_is_held_to_it_and_counts_toward_it(self):
        self.assertEqual(self.s.apply_body(body(gid="bob", key=entry("bob", 3), leaving=True)), ACCEPTED)
        self.assertEqual(self.s.apply_body(body(gid="bob", inc=200, key=entry("bob", 2))), OLDER_KEY)
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        self.assertEqual(self.s.apply_body(body(rev=3, counter=3, key=entry(serial=1), leaving=True)), OLDER_KEY)
        self.assertEqual(self.s.peer_ids(), ["alice"])

    def test_a_body_beyond_the_record_cap_is_not_a_fault_either(self):
        self.s.apply_body(body(key=entry(serial=2, tag="b")))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        self.clock.advance(self.s.cfg.forget_s + 1)
        self.s.expire()
        with mock.patch("grange.state.MAX_RECORDS", 3):
            for gid in ("bob", "carol"):
                self.assertEqual(self.s.apply_body(body(gid=gid)), ACCEPTED)
            first = body(inc=300, key=entry(serial=1))
            self.assertEqual((self.s.older_key([first]), self.s.apply_body(first)), (None, OVERFLOW))

    def test_a_body_for_our_own_id_is_never_taken_so_never_a_fault(self):
        """R5.35, and R4.8 still answers it."""
        self.s.set_key(entry("djp3", 2, tag="b"))
        forged = body(gid="djp3", inc=self.s.incarnation + 5, key=entry("djp3", 1))
        before = self.s.incarnation
        self.assertIsNone(self.s.older_key([forged]))
        self.assertEqual(self.s.apply_body(forged), OWN)
        self.assertGreater(self.s.incarnation, before + 5)
        self.assertEqual(self.s.own_body().key.key_serial, 2)

    def test_the_first_fault_in_a_message_is_the_one_named(self):
        self.s.apply_body(body(key=entry(serial=4, tag="d")))
        self.s.apply_body(body(gid="bob", key=entry("bob", 7)))
        older = self.s.older_key([body(gid="carol", key=entry("carol", 1)), body(rev=2, key=entry(serial=3)),
                                  body(gid="bob", rev=2, key=entry("bob", 6))])
        self.assertEqual((older.grange, older.serial, older.taken), ("alice", 3, 4))
        self.assertEqual(str(older), "the key entry for alice has serial 3; this grange has taken serial 4")

    def test_a_grange_that_has_just_started_remembers_nothing(self):
        """R4.14: it takes whichever entry reaches it first, and then holds to that."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        fresh = Store(self.s.cfg, self.clock, log=lambda m: None)
        self.assertEqual(fresh.apply_body(body(rev=3, counter=3, key=entry(serial=1))), ACCEPTED)
        self.assertEqual(fresh.apply_body(body(rev=4, counter=4, key=entry(serial=2, tag="b"))), ACCEPTED)
        self.assertEqual(fresh.apply_body(body(rev=5, counter=5, key=entry(serial=1))), OLDER_KEY)

    # ------------------------------------------------- a message, whole or not at all
    def push(self, *records):
        return self.s.take_push(self.s.push_message([]).__class__(proto=2, group="default", sender="eve",
                                                                 digest=None, records=list(records)))

    def test_a_message_with_an_older_entry_is_refused_before_anything_in_it_is_merged(self):
        """R5.35: one hold of the lock for the check and the merge, so nothing
        comes between them, and what is refused leaves no trace: no record, no
        correction of our own incarnation, no line in the log, no event."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        self.s.apply_body(body(gid="carol", counter=4))
        before, logged, events = everything(self.s), len(self.s.log), len(self.s.events)
        with self.assertRaises(OlderKey) as cm:
            self.push(body(gid="bob"),                                           # a grange not heard of
                      body(gid="djp3", inc=self.s.incarnation + 9),              # a later version of our own id
                      body(gid="carol", counter=5, rev=2, leaving=True),         # one that is leaving
                      body(gid="dave", counter=3, key=entry("dave", 4)),         # one with an entry of its own
                      body(rev=3, counter=3, key=entry(serial=1)))               # and the older entry
        self.assertEqual((cm.exception.grange, cm.exception.serial, cm.exception.taken), ("alice", 1, 2))
        self.assertEqual(everything(self.s), before)
        self.assertEqual((len(self.s.log), len(self.s.events)), (logged, events))
        outcomes = self.push(body(gid="bob"), body(gid="carol", counter=5, rev=2, leaving=True))
        self.assertEqual((outcomes, self.s.peer_ids()), ([ACCEPTED, ACCEPTED], ["alice", "bob"]))

    def test_an_earlier_body_of_the_same_message_can_raise_the_serial(self):
        """The bodies are taken in their order."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        before = everything(self.s)
        with self.assertRaises(OlderKey) as cm:
            self.push(body(rev=3, counter=3, key=entry(serial=5, tag="e")),
                      body(rev=4, counter=4, key=entry(serial=3, tag="c")))
        self.assertEqual((cm.exception.serial, cm.exception.taken, everything(self.s)), (3, 5, before))
        late = self.push(body(rev=4, counter=4, key=entry(serial=5, tag="e")),   # the other way about, the
                         body(rev=3, counter=3, key=entry(serial=3, tag="c")))   # second is late, and no fault
        self.assertEqual(late, [ACCEPTED, IGNORED])

    def test_the_record_cap_is_met_in_the_order_of_the_message(self):
        """An earlier body can fill the last place, or leave and free one."""
        self.s.apply_body(body(key=entry(serial=2, tag="b")))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        self.clock.advance(self.s.cfg.forget_s + 1)
        self.s.expire()
        first = body(inc=300, key=entry(serial=1))                              # for alice, now absent
        with mock.patch("grange.state.MAX_RECORDS", 3):
            self.s.apply_body(body(gid="bob"))
            # one place left: carol fills it, so alice's body would not be taken, and is no fault
            self.assertEqual(self.push(body(gid="carol"), first), [ACCEPTED, OVERFLOW])
            # no place left: bob leaves and frees one, so alice's body would be taken, and is refused
            before = everything(self.s)
            with self.assertRaises(OlderKey):
                self.push(body(gid="bob", counter=2, rev=2, leaving=True), first)
            self.assertEqual((everything(self.s), self.s.peer_ids()), (before, ["bob", "carol"]))

    def test_a_message_that_could_hold_no_such_body_is_not_tried_first(self):
        """The copy is made only when an entry is below a serial taken, or below one earlier in the message."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        with mock.patch("grange.state.copy.copy", side_effect=AssertionError("a trial merge was made")):
            self.push(body(gid="bob", key=entry("bob", 1)), body(rev=3, counter=3, key=entry(serial=2, tag="c")),
                      body(gid="carol"), body(rev=4, counter=4, key=entry(serial=6, tag="f")))
            with self.assertRaises(AssertionError):
                self.push(body(rev=1, counter=1, key=entry(serial=1)))          # late, but it has to be looked at
        self.assertEqual(self.push(body(rev=1, counter=1, key=entry(serial=1))), [IGNORED])

    def test_asking_is_only_asking(self):
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        before, logged = everything(self.s), len(self.s.log)
        older = self.s.older_key([body(gid="djp3", inc=self.s.incarnation + 9), body(gid="bob"),
                                  body(rev=3, counter=3, key=entry(serial=1))])
        self.assertEqual((str(older), everything(self.s), len(self.s.log)),
                         ("the key entry for alice has serial 1; this grange has taken serial 2", before, logged))

    def test_a_repair_response_is_refused_whole_too(self):
        """Its digest refreshes nothing either."""
        self.s.apply_body(body(rev=2, counter=2, key=entry(serial=2, tag="b")))
        self.s.apply_body(body(gid="bob", counter=4))
        eve = make_store("eve", self.clock)
        eve.apply_body(body(gid="bob", counter=9))
        eve.apply_body(body(rev=3, counter=3, key=entry(serial=1)))
        reply = eve.answer_repair(self.s.repair_request())
        before = everything(self.s)
        with self.assertRaises(OlderKey):
            self.s.merge_repair_response(reply)
        with self.assertRaises(OlderKey):
            self.s.take_repair_response(reply)
        self.assertEqual(everything(self.s), before)
        reply.records = [r for r in reply.records if r.grange != "alice"]
        dispatched = len(self.s.events)
        followup, events = self.s.merge_repair_response(reply)
        self.assertEqual((self.s.peer_ids(), self.s.mesh_view()["records"]["bob"]["counter"]),
                         (["alice", "bob", "eve"], 9))
        self.assertEqual(([r.grange for r in followup], [e.record.grange for e in events]), (["djp3"], ["eve"]))
        self.assertEqual(len(self.s.events), dispatched)                         # nothing dispatched until asked
        self.s.dispatch(events)
        self.assertEqual([e.record.grange for e in self.s.events[dispatched:]], ["eve"])

    # ------------------------------------------------------------ its own entry
    def test_its_own_entry_is_held_to_the_same_rule(self):
        """R5.29, the last check: OlderKey, and nothing changes."""
        second = entry("djp3", 2, tag="b")
        self.assertTrue(self.s.set_key(second))
        rev, cursor, events = self.s.rev, self.s.cursor, len(self.s.events)
        with self.assertRaises(OlderKey) as cm:
            self.s.set_key(entry("djp3", 1))
        self.assertEqual((cm.exception.serial, cm.exception.taken), (1, 2))
        self.assertEqual((self.s.key, self.s.rev, self.s.cursor, len(self.s.events)), (second, rev, cursor, events))
        self.assertFalse(self.s.set_key(second))                                  # the same again: nothing
        self.assertTrue(self.s.set_key(entry("djp3", 2, tag="c")))                # equal, another key: taken
        self.assertTrue(self.s.set_key(entry("djp3", 3, tag="d")))
        with self.assertRaises(OlderKey):
            self.s.set_key(second)
        self.assertEqual((self.s.key.key_serial, self.s.rev), (3, rev + 2))


@needs_openssl
class GossipTest(unittest.TestCase):
    """R5.35 at the gossip endpoint, with entries the super user signed."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.other = Signer(), Signer()
        cls.first = cls.boss.entry("alice", key_serial=1)
        cls.second = cls.boss.entry("alice", key_serial=2)

    def setUp(self):
        self.clock = FakeClock()
        self.don, self.stats, self.app = self.grange("djp3")
        self.alice, _, self.alice_app = self.grange("alice")
        self.alice.set_key(self.first)
        self.alice.set_key(self.second)
        self.assertEqual(self.send(self.alice.push_message([self.alice.own_body()]))[0], 204)

    def grange(self, gid):
        cfg = Config(grange_id=gid, superuser_key=self.boss.public)
        store, stats = Store(cfg, self.clock, log=lambda m: None), Stats(self.clock)
        return store, stats, GossipApp(store, None, stats, cfg, allow_source=lambda ip: ip.startswith("100."))

    def send(self, msg, source=EVE, app=None):
        return (app or self.app).handle(source, encode_json(msg if isinstance(msg, dict) else msg.to_json()))

    def key(self, store, gid="alice"):
        return board(store)[gid]["key"]

    def forged(self, rev_ahead=1):
        """Alice's record with a later `rev` and her first entry, as a device with the tag could send it."""
        own = self.alice.own_body()
        return {**own.to_json(), "rev": own.rev + rev_ahead, "counter": own.counter + rev_ahead,
                "key": self.first.to_json()}

    def test_an_older_entry_refuses_the_whole_message(self):
        """The good body beside it is not merged either."""
        bob = Store(Config(grange_id="bob", superuser_key=self.boss.public), self.clock, log=lambda m: None)
        push = bob.push_message([bob.own_body()]).to_json()
        push["records"].append(self.forged())
        status, answer = self.send(push)
        self.assertEqual((status, self.stats.rejected["key"]), (403, 1))
        self.assertEqual(answer["error"], "the key entry for alice has serial 1; this grange has taken serial 2")
        self.assertEqual((self.don.peer_ids(), self.key(self.don)), (["alice"], self.second.to_json()))
        self.assertEqual([(r["kind"], r["status"], r["count"]) for r in self.app.refusals()], [("key", 403, 1)])
        push["records"].pop()
        self.assertEqual(self.send(push)[0], 204)
        self.assertEqual(self.don.peer_ids(), ["alice", "bob"])

    def test_a_late_body_is_not_refused(self):
        own = self.alice.own_body()
        late = {**own.to_json(), "rev": own.rev - 1, "counter": own.counter - 1, "key": self.first.to_json()}
        push = {**self.alice.push_message([]).to_json(), "records": [late]}
        self.assertEqual(self.send(push), (204, None))
        self.assertEqual((self.stats.rejected["key"], self.key(self.don)), (0, self.second.to_json()))

    def test_the_signature_is_looked_at_first_and_only_a_verified_entry_raises_the_serial(self):
        for serial in (1, 9):                             # lower than the one taken, and higher
            unsigned = self.other.entry("alice", key_serial=serial)
            push = {**self.alice.push_message([]).to_json(), "records": [{**self.forged(), "key": unsigned.to_json()}]}
            status, answer = self.send(push)
            self.assertEqual((status, answer["error"]),
                             (403, "the key entry for alice is not signed by this mesh's super user"))
        third = self.boss.entry("alice", key_serial=3)
        self.alice.set_key(third)                                             # 3 is below 9, and is taken
        self.assertEqual(self.send(self.alice.push_message([self.alice.own_body()]))[0], 204)
        self.assertEqual(self.key(self.don), third.to_json())

    def test_the_example_of_5_6_steps_six_to_eight(self):
        # 6: every board shows Alice's second key, and her own grange holds to it
        self.assertEqual(self.key(self.don), self.second.to_json())
        with self.assertRaises(OlderKey):
            self.alice.set_key(self.first)
        # 7: a record for alice with a later rev and her first entry, sent to Don's grange
        forged = {**self.alice.push_message([]).to_json(), "from": "eve", "records": [self.forged()]}
        self.assertEqual(self.send(forged)[0], 403)
        self.assertEqual((self.stats.rejected["key"], self.key(self.don)), (1, self.second.to_json()))
        # 8: Carol's grange started a moment ago and holds nothing for alice
        carol, carol_stats, carol_app = self.grange("carol")
        handed_on = []
        carol.subscribe(handed_on.append)
        self.assertEqual(self.send(forged, app=carol_app), (204, None))
        self.assertEqual(self.key(carol), self.first.to_json())
        relayed = carol.push_message([ev.record for ev in handed_on])
        self.assertEqual(self.send(relayed, source=CAROL)[0], 403)                 # Don's grange refuses it from Carol
        self.assertEqual(self.stats.rejected["key"], 2)
        before = self.alice.incarnation
        self.assertEqual(self.send(relayed, source=CAROL, app=self.alice_app), (204, None))
        self.assertGreater(self.alice.incarnation, before)                         # R4.8: her grange corrects
        corrected = self.alice.push_message([self.alice.own_body()])
        self.assertEqual(self.send(corrected, source=DON, app=carol_app), (204, None))
        self.assertEqual(self.key(carol), self.second.to_json())
        later = {**self.forged(), "incarnation": self.alice.incarnation, "rev": 9, "counter": 9}
        again = {**forged, "records": [later]}
        self.assertEqual(self.send(again, app=carol_app)[0], 403)
        self.assertEqual(carol_stats.rejected["key"], 1)

    def test_a_repair_response_with_an_older_entry_is_not_used_and_the_exchange_has_failed(self):
        """R5.35, R6.20: the address is marked failed, and the ledger says why."""
        addr = "100.64.0.9:7789"
        transport = Transport()
        core = Core(self.don, self.don.cfg, self.clock, transport, Discovery({addr: True}), "100.64.0.5:7789",
                    stats=Stats(self.clock))
        core.refresh_discovery()
        core.repair(addr)
        _, _, _, done = transport.sent[-1]
        eve = Store(Config(grange_id="eve", superuser_key=self.boss.public), self.clock, log=lambda m: None)
        reply = eve.answer_repair(self.don.repair_request())
        reply.records.append(replace(self.alice.own_body(), rev=9, counter=9, key=self.first))
        done(Result(True, 200, reply))
        peer = {p["address"]: p for p in core.mesh_view()["peers"]}[addr]
        self.assertEqual((peer["failed"], peer["fails"], peer["last_fail_status"]), (True, 1, 200))
        self.assertEqual(peer["last_error"], "the key entry for alice has serial 1; this grange has taken serial 2")
        self.assertEqual((self.don.peer_ids(), self.key(self.don)), (["alice"], self.second.to_json()))
        core.repair(addr)                                                   # and one without it is used
        _, _, _, done = transport.sent[-1]
        bound = []                             # what the address was bound to when the merge's events went out
        self.don.subscribe(lambda event: bound.append((event.record.grange, core.bound_id(addr), addr in core.failed)))
        done(Result(True, 200, eve.answer_repair(self.don.repair_request())))
        self.assertEqual(self.don.peer_ids(), ["alice", "eve"])
        self.assertEqual(bound, [("eve", "eve", False)])                   # merged first, told after the binding


class SizeTest(unittest.TestCase):
    """R4.13: the sizes it gives, for ten agents named as the two in 4.2 are."""

    AGENTS = tuple(Agent(owner="djp3", name=f"acme-web-pr-{90 + i} fix tests", state="busy") for i in range(10))

    def record(self, gid, key):
        return Record(grange=gid, incarnation=1763323200123, counter=418, rev=12, farm_age_s=7.2, farm_stale=False,
                      leaving=False, agents=self.AGENTS, key=key)

    def test_a_body_with_and_without_an_entry(self):
        signed = EXAMPLE["entry"]["signed"]
        example = KeyEntry(group="default", grange="djp3", key_serial=signed["key_serial"],
                           public_key=signed["public_key"], sig=EXAMPLE["entry"]["sig"])
        self.assertEqual(example.to_json(), EXAMPLE["entry"])
        without, with_one = self.record("djp3", None), self.record("djp3", example)
        self.assertEqual((json_size(without.to_json()), json_size(with_one.to_json())), (830, 5921))

    def hub(self, others: int) -> Store:
        """A grange with that many others' records, every one of them, its own
        included, ten agents and an entry."""
        signed, sig = EXAMPLE["entry"]["signed"], EXAMPLE["entry"]["sig"]

        def unchecked(gid):
            return KeyEntry(group="default", grange=gid, key_serial=1, public_key=signed["public_key"], sig=sig)

        hub = Store(Config(grange_id="g000"), FakeClock(), log=lambda m: None)
        hub.set_agents(self.AGENTS)
        hub.set_key(unchecked("g000"))
        for i in range(1, others + 1):
            hub.apply_body(self.record(f"g{i:03d}", unchecked(f"g{i:03d}")))
        return hub

    def answer(self, hub: Store):
        """What it sends a grange that has just started, which lacks them all."""
        new = Store(Config(grange_id="new0"), hub.clock, log=lambda m: None)
        return hub.answer_repair(new.repair_request())

    def test_every_body_of_a_hundred_granges(self):
        """The design size: about 596 KB, inside the 1 MiB of R5.17."""
        reply = self.answer(self.hub(99))
        self.assertEqual((len(reply.records), len(reply.digest)), (100, 100))
        self.assertEqual(round(json_size(reply.to_json()) / 1000), 596)

    def test_how_many_such_bodies_one_message_carries(self):
        """176, counted as the sender trims (R5.17): the digest takes its share first."""
        whole = self.answer(self.hub(175))
        self.assertEqual((len(whole.records), len(whole.digest)), (176, 176))
        self.assertLessEqual(json_size(whole.to_json()), 1 << 20)
        trimmed = self.answer(self.hub(176))                                    # one grange more, and one is left out
        self.assertEqual((len(trimmed.records), len(trimmed.digest)), (176, 177))


if __name__ == "__main__":
    unittest.main()
