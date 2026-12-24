"""Replay of the worked example of requirements section 4.6, "Worked example: statements" (R10.1).

The granges of the text, each a real Store on a fake clock of its own, set to the times the text gives: UTC
on 2026-12-23. The keys are real ML-DSA-44 keys made for the run: Don's as the super user of `default`, and
one for each lead agent. Every outcome the text gives is asserted as the text gives it, 204 or the refusal.
A put that a Store takes is the 204 of the route, and a put it refuses carries the status the route answers.

`Mesh` stands in for what drives a Store in a running grange, by the rules of section 6: each second the
ticker's run (R4.20, R6.4), a heartbeat every 10 seconds (R6.2), a repair tick every 3 seconds in which every
grange repairs with one other (R6.13), and a push for every event a Store gives, to every other grange of the
group but the one it came from (R6.12, R6.23). A message about a group its receiver does not carry is not
delivered: the receiver would answer 409 (R5.39).
"""
from __future__ import annotations

import calendar
import unittest
from collections import namedtuple
from dataclasses import replace

from grange import api_local
from grange.clock import FakeClock
from grange.model import GossipMessage, GrangeEntry, json_size
from grange.state import GRANGE, KEY, LOCAL, STATEMENT, Refusal

from helpers import agent, board, listed, make_store
from keysupport import Lead, Signer, needs_openssl

DEFAULT, STAGING = "default", "staging"
FIVE_MINUTES_MS = 300_000
HEARTBEAT_SECONDS = 10           # R6.2
REPAIR_SECONDS = 3               # R6.13
DEVICE = "100.64.0.66:7789"      # the device of step 6: it has the tag, and no key that anyone signed

Push = namedtuple("Push", "frm to group kind about size")


def clock(hms: str, day: int = 23) -> int:
    """A time of day, UTC, on a day of December 2026, in seconds since 1970."""
    hours, minutes, seconds = (int(part) for part in hms.split(":"))
    return calendar.timegm((2026, 12, day, hours, minutes, seconds))


def ms(hms: str, day: int = 23) -> int:
    return clock(hms, day) * 1000


def two_agents() -> list:
    """The two agents of the statement in 4.5."""
    return [agent("acme-web-pr-98 fix tests", "busy", "alice"), agent("acme-web-pr-102 review", "waiting", "alice")]


def status(fn, *args) -> int:
    """What the route answers: 204 when the Store takes what is put, or the status of its refusal."""
    try:
        fn(*args)
    except Refusal as refusal:
        return refusal.status
    return 204


def from_device(statements=(), entries=(), granges=None, group: str = DEFAULT) -> GossipMessage:
    """A push as the device of step 6 sends it, under a grange id of its own."""
    return GossipMessage(proto=3, group=group, sender="erin", granges=dict(granges or {}),
                         key_entries=tuple(entries), statements=tuple(statements))


class Node:
    def __init__(self, gid: str, groups: tuple, wall: float):
        self.clock = FakeClock(wall=wall)
        self.store = make_store(gid, self.clock, groups=groups)
        self.asleep = False              # the machine is closed: nothing runs
        self.forwarded = 0               # how many of the Store's events have been turned into pushes
        self.age = 0                     # seconds it has run


class Mesh:
    def __init__(self, now: int):
        self.now = now                   # the true time, in seconds since 1970
        self.nodes: dict = {}            # grange id -> Node, in the order they started
        self.pushes: list = []           # every push delivered, as a Push
        self.not_carried: list = []      # (from, to, group) of each message its receiver would answer 409
        self.ticks = 0                   # repair ticks so far
        self.seconds = 0

    # ------------------------------------------------------------------------------------- machines
    def start(self, gid: str, groups: tuple, slow: int = 0, repairs: bool = True):
        """A grange starts, on a clock `slow` seconds behind the true time, and repairs with the others, unless
        it is to be looked at before its first repair."""
        node = self.nodes[gid] = Node(gid, groups, self.now - slow)
        for peer in self.awake() if repairs else ():
            for group in node.store.cfg.group_names:
                if peer != gid:
                    self.repair(gid, peer, group)
        self.flush()
        return node.store

    def stop(self, gid: str) -> None:
        del self.nodes[gid]

    def awake(self) -> list:
        return [gid for gid, node in self.nodes.items() if not node.asleep]

    def stores(self) -> list:
        """The Stores of the granges that are running."""
        return [self.nodes[gid].store for gid in self.awake()]

    def cursors(self) -> list:
        return [store.cursor for store in self.stores()]

    def snapshot(self) -> dict:
        """What every running grange shows, once all is quiet: its board with its cursor, and its lists of
        granges."""
        self.flush()
        return {gid: (self.nodes[gid].store.picture(),
                      {group: sorted(listed(self.nodes[gid].store, group))
                       for group in self.nodes[gid].store.cfg.group_names})
                for gid in self.awake()}

    # ---------------------------------------------------------------------------------------- gossip
    def carries(self, gid: str, group: str) -> bool:
        return self.nodes[gid].store.cfg.carries(group)

    def send(self, frm: str, to: str, group: str, kind: str, about: str, granges=None, entries=(),
             statements=()) -> None:
        if not self.carries(to, group):
            self.not_carried.append((frm, to, group))
            return
        for msg in self.nodes[frm].store.push_messages(group, granges, entries, statements):
            self.pushes.append(Push(frm, to, group, kind, about, json_size(msg.to_json())))
            self.nodes[to].store.take_push(msg, source=frm)

    def forward(self, frm: str, event) -> None:
        own = self.nodes[frm].store
        groups = own.cfg.group_names if event.kind == LOCAL else (event.group,)
        for group in groups:
            for to in self.awake():
                if to in (frm, event.source):
                    continue
                if event.kind == LOCAL:                             # R6.11
                    self.send(frm, to, group, LOCAL, own.grange_id, {own.grange_id: event.entry})
                elif event.kind == GRANGE:                          # R6.12
                    self.send(frm, to, group, GRANGE, event.grange, {event.grange: event.entry})
                elif event.kind == KEY:                             # R6.23
                    self.send(frm, to, group, KEY, event.key_entry.lead_agent, entries=[event.key_entry])
                elif event.kind == STATEMENT:                       # R6.23
                    self.send(frm, to, group, STATEMENT, event.statement.lead_agent, statements=[event.statement])

    def flush(self) -> None:
        """Turn the events the Stores have given into pushes, and those they cause, until all is quiet."""
        while True:
            fresh = []
            for gid in self.awake():
                node = self.nodes[gid]
                fresh += [(gid, event) for event in node.store.events[node.forwarded:]]
                node.forwarded = len(node.store.events)
            if not fresh:
                return
            for gid, event in fresh:
                self.forward(gid, event)

    def repair(self, requester: str, responder: str, group: str) -> None:
        """One repair exchange about one group (R5.10)."""
        if not self.carries(responder, group):
            self.not_carried.append((requester, responder, group))
            return
        asks, answers = self.nodes[requester].store, self.nodes[responder].store
        answer = answers.answer_repair(asks.repair_request(group), source=requester)
        entries, statements = asks.take_repair_response(answer, source=responder)
        for msg in asks.push_messages(group, None, entries, statements):
            answers.take_push(msg, source=requester)

    def repair_tick(self) -> None:
        """R6.13: every grange runs one repair exchange in each group, with one other grange, in turn."""
        self.ticks += 1
        awake = self.awake()
        for place, gid in enumerate(awake):
            for group in self.nodes[gid].store.cfg.group_names:
                peers = [peer for peer in awake if peer != gid and self.carries(peer, group)]
                if peers:
                    self.repair(gid, peers[(self.ticks + place) % len(peers)], group)

    # ------------------------------------------------------------------------------------------ time
    def step(self) -> None:
        """One second."""
        self.now += 1
        self.seconds += 1
        for node in self.nodes.values():
            node.clock.advance(1)
        for gid in self.awake():
            node = self.nodes[gid]
            node.age += 1
            node.store.expire()
            if node.age % HEARTBEAT_SECONDS == 0:
                node.store.bump()
        if self.seconds % REPAIR_SECONDS == 0:
            self.repair_tick()
        self.flush()

    def to(self, hms: str, day: int = 23) -> None:
        """Let time pass, second by second, until the true time is the one given."""
        self.flush()
        assert clock(hms, day) >= self.now, hms
        while self.now < clock(hms, day):
            self.step()

    def overnight(self, hms: str, day: int) -> None:
        """Every clock moves on to a time on a later day at once, and then a second passes."""
        seconds = clock(hms, day) - 1 - self.now
        self.now += seconds
        for node in self.nodes.values():
            node.clock.advance(seconds)
        self.step()


@needs_openssl
class WorkedExampleTest(unittest.TestCase):

    def within(self, m: Mesh, limit: int, condition) -> int:
        """Let at most `limit` seconds pass until `condition` holds. Returns how many did."""
        m.flush()
        for waited in range(limit + 1):
            if condition():
                return waited
            if waited < limit:
                m.step()
        self.fail(f"not within {limit} seconds")

    def refusal(self, fn, *args) -> Refusal:
        with self.assertRaises(Refusal) as caught:
            fn(*args)
        return caught.exception

    def shown(self, m: Mesh, lead: str = "alice-web", group: str = DEFAULT) -> list:
        """What every running grange's board shows for a lead agent, None where it is not on the board."""
        return [board(store, group).get(lead) for store in m.stores()]

    def serials(self, m: Mesh) -> list:
        return [None if entry is None else entry["statement_serial"] for entry in self.shown(m)]

    def assertEveryCursorMoved(self, m: Mesh, cursors: list) -> None:
        for before, now in zip(cursors, m.cursors()):
            self.assertGreater(now, before)

    def test_steps_1_to_10(self):
        """4.6 steps 1 to 10, with the first sentence of step 10 in a test of its own."""
        don = Signer()                                              # Don is the super user of `default`,
        env = ((DEFAULT, don.public),)                              # and every `.env` has his public key for it
        m = Mesh(clock("13:59:00"))
        djp3, alice = m.start("djp3", env), m.start("alice", env)
        desk, bob = m.start("alice-desk", env), m.start("bob", env)
        alice_web, bob_docs = Lead(don, "alice-web"), Lead(don, "bob-docs")
        self.assertEqual(status(djp3.put_key, bob_docs.entry), 204)     # Bob's own lead agent has a key (step 7)
        m.to("13:59:40")
        for store in m.stores():
            self.assertEqual(listed(store) | {store.grange_id}, {"djp3", "alice", "alice-desk", "bob"})
            self.assertEqual(store.key_entry(DEFAULT, "bob-docs"), bob_docs.entry)
        two = two_agents()
        one = two[1:]

        # ---- 1. A key for the lead agent ---------------------------------------------------------
        first = alice_web.entry
        self.assertEqual((first.group, first.lead_agent, first.key_serial), (DEFAULT, "alice-web", 1))
        cursors, pushed = m.cursors(), len(m.pushes)
        self.assertEqual(status(djp3.put_key, first), 204)
        self.within(m, 5, lambda: all(s.key_entry(DEFAULT, "alice-web") == first for s in m.stores()))
        self.assertEqual(sorted((p.frm, p.to) for p in m.pushes[pushed:] if (p.kind, p.about) == (KEY, "alice-web")
                                and p.frm == "djp3"), [("djp3", "alice"), ("djp3", "alice-desk"), ("djp3", "bob")])
        self.assertEqual(m.cursors(), cursors)                      # no board changes: a lead agent with a key
        self.assertEqual(self.shown(m), [None] * 4)                 # and no statement is on no board

        # ---- 2. The first statement, at 14:00:00 -------------------------------------------------
        m.to("14:00:00")
        expires = alice.now_ms() + FIVE_MINUTES_MS                  # five minutes on, at 14:05:00,
        self.assertEqual((expires, ms("14:05:00")), (1798034700000, 1798034700000))     # which is 1798034700000
        s12 = alice_web.statement(expires, two, serial=12)
        cursors, pushed = m.cursors(), len(m.pushes)
        self.assertEqual(status(alice.put_statement, s12), 204)
        self.within(m, 5, lambda: all(self.shown(m)))
        self.assertEqual(self.shown(m), [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12,
                                          "expires_at": 1798034700000, "key": first.to_json(),
                                          "agents": [a.to_json() for a in two]}] * 4)
        self.assertEveryCursorMoved(m, cursors)                             # it is a change,
        sent = [p for p in m.pushes[pushed:] if p.frm == "alice"]   # so it is pushed
        self.assertEqual(sorted((p.to, p.kind) for p in sent),
                         [("alice-desk", STATEMENT), ("bob", STATEMENT), ("djp3", STATEMENT)])
        self.assertEqual(json_size(s12.to_json()), 3551)            # the statement is 3551 bytes,
        self.assertEqual({p.size for p in sent}, {3779})            # and the push that carries it 3779

        # ---- 3. A refresh, at 14:01:40 -----------------------------------------------------------
        m.to("14:01:40")
        self.assertEqual((clock("14:01:40") - clock("14:00:00")) * 3, 5 * 60)       # a third of the five minutes
        s13 = alice_web.statement(ms("14:06:40"), two)
        self.assertEqual(s13.statement_serial, 13)
        cursors, pushed, ticks = m.cursors(), len(m.pushes), m.ticks
        self.assertEqual(status(alice.put_statement, s13), 204)
        m.flush()
        self.assertEqual(m.pushes[pushed:], [])                     # it is a refresh: nothing is pushed,
        self.assertEqual(m.cursors(), cursors)                      # and no cursor moves
        self.assertEqual(sorted(self.serials(m)), [12, 12, 12, 13])
        self.within(m, 3 * REPAIR_SECONDS, lambda: self.serials(m) == [13] * 4)
        self.assertLessEqual(m.ticks - ticks, 3)                    # within a few repair ticks
        self.assertEqual([entry["expires_at"] for entry in self.shown(m)], [ms("14:06:40")] * 4)
        self.assertEqual(m.pushes[pushed:], [])
        self.assertEqual(m.cursors(), cursors)

        # ---- 4. A change, at 14:02:10 ------------------------------------------------------------
        m.to("14:02:10")
        s14 = alice_web.statement(ms("14:07:10"), one)              # one agent finishes
        self.assertEqual(s14.statement_serial, 14)
        cursors = m.cursors()
        self.assertEqual(status(alice.put_statement, s14), 204)
        self.within(m, 5, lambda: self.serials(m) == [14] * 4)      # every board shows it within 5 seconds
        self.assertEqual([entry["agents"] for entry in self.shown(m)], [[one[0].to_json()]] * 4)
        self.assertEveryCursorMoved(m, cursors)

        # ---- 5. Through another grange, at 14:03:00 ----------------------------------------------
        m.to("14:03:00")
        changed = [replace(one[0], state="busy")]                   # with one agent's state changed
        s15 = alice_web.statement(ms("14:08:00"), changed)
        self.assertEqual(s15.statement_serial, 15)
        cursors, pushed = m.cursors(), len(m.pushes)
        self.assertEqual(status(desk.put_statement, s15), 204)      # put to `alice-desk`
        self.within(m, 5, lambda: self.serials(m) == [15] * 4)      # and every board shows it as before
        self.assertEqual(sorted((p.frm, p.to, p.kind) for p in m.pushes[pushed:] if p.frm == "alice-desk"),
                         [("alice-desk", "alice", STATEMENT), ("alice-desk", "bob", STATEMENT),
                          ("alice-desk", "djp3", STATEMENT)])
        self.assertEqual([entry["agents"] for entry in self.shown(m)], [[changed[0].to_json()]] * 4)
        self.assertEveryCursorMoved(m, cursors)
        self.assertEqual(board(alice)["alice-web"]["statement_serial"], 15)
        again = self.refusal(alice.put_statement, s14)              # statement 14 put again to `alice`
        self.assertEqual(again.status, 409)                         # answers 409, because `alice` holds 15
        self.assertIn("14", again.message)
        self.assertIn("15", again.message)

        # ---- 6. A forgery ------------------------------------------------------------------------
        m.to("14:03:30")
        its_own = Signer()
        forged = its_own.statement("alice-web", 16, ms("14:08:30"), [agent("acme-web-pr-98", "busy", "erin")],
                                   key_serial=1)
        before = m.snapshot()
        refusal = self.refusal(bob.take_push, from_device([forged], granges={"erin": GrangeEntry(1, 1, False)}),
                               DEVICE)
        self.assertEqual((refusal.status, refusal.counter), (403, "statement"))     # `rejected.statement`
        m.flush()
        self.assertEqual(m.snapshot(), before)                      # and no board changes
        bob.take_push(from_device([s13]), DEVICE)                   # then the true statement 13 again:
        m.flush()
        self.assertEqual(m.snapshot(), before)                      # passed over, since 15 is newer

        # ---- 7. From the same machine ------------------------------------------------------------
        self.assertNotIn("/v1/farm", api_local.ROUTES)              # there is no such route
        theirs = bob_docs.signer.statement("alice-web", 16, ms("14:08:30"), [agent("acme-web-pr-98")], key_serial=1)
        self.assertEqual(status(bob.put_statement, theirs), 403)
        m.flush()
        self.assertEqual(m.snapshot(), before)

        # ---- 8. A new key, at 14:04:00 -----------------------------------------------------------
        m.to("14:04:00")
        first_key = alice_web.signer
        second = alice_web.new_key()
        self.assertEqual(second.key_serial, 2)
        cursors = m.cursors()
        self.assertEqual(status(djp3.put_key, second), 204)
        self.within(m, 5, lambda: all(s.key_entry(DEFAULT, "alice-web") == second for s in m.stores()))
        self.assertEqual(self.shown(m), [None] * 4)                 # statement 15 dropped: off every board
        self.assertEveryCursorMoved(m, cursors)
        late = first_key.statement("alice-web", 16, ms("14:09:00"), one, key_serial=1)
        before = m.snapshot()
        for store in m.stores():                                    # from then on a statement with key
            store.take_push(from_device([late]), DEVICE)            # serial 1 is passed over
        refusal = self.refusal(alice.put_statement, late)
        self.assertEqual(refusal.status, 409)
        self.assertIn("2", refusal.message)                         # the serial it remembers (R5.1)
        m.flush()
        self.assertEqual(m.snapshot(), before)

        m.to("14:05:00")
        s1 = alice_web.statement(ms("14:10:00"), one)               # signed with the new private key
        self.assertEqual((s1.key_serial, s1.statement_serial), (2, 1))
        self.assertEqual(status(desk.put_statement, s1), 204)
        self.within(m, 5, lambda: all(self.shown(m)))               # the boards show `alice-web` again
        for entry in self.shown(m):
            self.assertEqual((entry["key_serial"], entry["statement_serial"], entry["expires_at"], entry["key"]),
                             (2, 1, ms("14:10:00"), second.to_json()))

        # ---- 9. Gone quiet -----------------------------------------------------------------------
        m.to("14:05:30")
        m.nodes["alice"].asleep = m.nodes["alice-desk"].asleep = True       # Alice closes both machines
        m.to("14:09:59")
        self.assertEqual(m.awake(), ["djp3", "bob"])
        self.assertEqual(self.serials(m), [1, 1])
        cursors = m.cursors()
        m.to("14:10:00")                                            # at that moment by its own clock each
        self.assertEqual(self.shown(m), [None, None])               # grange drops it
        self.assertEveryCursorMoved(m, cursors)
        m.to("14:10:30")
        carol = m.start("carol", env)                               # Carol's starts, and never held it
        self.assertEqual(carol.key_entry(DEFAULT, "alice-web"), second)
        self.assertEqual(board(carol), {})
        m.to("14:11:00")
        before = m.snapshot()
        for store in m.stores():                                    # the device sends that statement again
            store.take_push(from_device([s1]), DEVICE)
        m.flush()
        self.assertEqual(m.snapshot(), before)                      # every grange passes it over, Carol's too
        self.assertEqual(self.shown(m), [None] * 3)

        # ---- 10. A clock that is wrong: the next morning ------------------------------------------
        m.overnight("08:00:00", day=24)
        m.stop("alice-desk")
        desk = m.start("alice-desk", env, slow=600)                 # it starts with its clock 10 minutes slow
        self.assertEqual(desk.now_ms(), ms("07:50:00", day=24))
        self.assertEqual(desk.key_entry(DEFAULT, "alice-web"), second)
        expires = desk.now_ms() + FIVE_MINUTES_MS                   # five minutes on by that clock,
        self.assertEqual(expires, djp3.now_ms() - FIVE_MINUTES_MS)  # which is five minutes ago by every other
        s2 = alice_web.statement(expires, two)
        others = (djp3, bob, carol)
        cursors = [store.cursor for store in others]
        self.assertEqual(status(desk.put_statement, s2), 204)       # it runs on the same clock and takes it
        for _ in range(4 * REPAIR_SECONDS):                         # the push, and four repair ticks
            m.step()
        self.assertEqual(board(desk)["alice-web"]["agents"], [a.to_json() for a in two])    # her own board
        self.assertEqual([board(store) for store in others], [{}] * 3)      # every other passes it over
        self.assertEqual([store.cursor for store in others], cursors)

        m.nodes["alice-desk"].clock.set_wall(m.now)                 # until the clock is set right
        m.step()
        self.assertEqual(board(desk), {})                           # by the right clock it has expired (R4.20)
        s3 = alice_web.statement(desk.now_ms() + FIVE_MINUTES_MS, two)
        self.assertEqual(status(desk.put_statement, s3), 204)
        self.within(m, 5, lambda: all(self.shown(m)))
        self.assertEqual(self.serials(m), [3] * 4)

    def test_step_5_had_statement_15_listed_the_same_agents_it_would_have_come_by_repair(self):
        """4.6 step 5, last sentence, and R5.3: it would have been a refresh, which is not pushed; the other
        granges would have had it from their next repairs, a few seconds later."""
        don = Signer()
        env = ((DEFAULT, don.public),)
        m = Mesh(clock("14:02:00"))
        djp3, alice = m.start("djp3", env), m.start("alice", env)
        desk, bob = m.start("alice-desk", env), m.start("bob", env)
        alice_web = Lead(don, "alice-web")
        self.assertEqual(status(djp3.put_key, alice_web.entry), 204)
        m.to("14:02:10")
        one = two_agents()[1:]
        self.assertEqual(status(alice.put_statement, alice_web.statement(ms("14:07:10"), one, serial=14)), 204)
        m.to("14:03:00")
        self.assertEqual(self.serials(m), [14] * 4)
        s15 = alice_web.statement(ms("14:08:00"), one)              # the same agents as 14
        cursors, pushed, started, ticks = m.cursors(), len(m.pushes), m.now, m.ticks
        self.assertEqual(status(desk.put_statement, s15), 204)
        m.flush()
        self.assertEqual(m.pushes[pushed:], [])                     # a refresh, which is not pushed
        self.assertEqual(sorted(self.serials(m)), [14, 14, 14, 15])
        self.within(m, 3 * REPAIR_SECONDS, lambda: self.serials(m) == [15] * 4)     # from their next repairs,
        self.assertGreater(m.now, started)                          # a few seconds later
        self.assertLessEqual(m.ticks - ticks, 3)
        self.assertEqual([entry["expires_at"] for entry in self.shown(m)], [ms("14:08:00")] * 4)
        self.assertEqual(m.pushes[pushed:], [])
        self.assertEqual(m.cursors(), cursors)                      # and no cursor moves for it

    def test_step_10_a_grange_20_seconds_slow_shows_the_statement_20_seconds_longer(self):
        """4.6 step 10, first sentence, and R4.21: had Bob's machine been 20 seconds slow in step 9, his board
        would have shown `alice-web` for 20 seconds longer than the others, and that is all."""
        don = Signer()
        env = ((DEFAULT, don.public),)
        m = Mesh(clock("14:04:50"))
        djp3, desk, bob = m.start("djp3", env), m.start("alice-desk", env), m.start("bob", env, slow=20)
        self.assertEqual(bob.now_ms(), ms("14:04:30"))
        alice_web = Lead(don, "alice-web", key_serial=2)
        self.assertEqual(status(djp3.put_key, alice_web.entry), 204)
        m.to("14:05:00")
        s1 = alice_web.statement(ms("14:10:00"), two_agents()[1:])
        self.assertEqual(status(desk.put_statement, s1), 204)
        m.to("14:05:30")
        m.nodes["alice-desk"].asleep = True
        left, cursors = {}, {"djp3": djp3.cursor, "bob": bob.cursor}
        while m.now < clock("14:11:00"):
            m.step()
            for store in (djp3, bob):
                if not board(store):
                    left.setdefault(store.grange_id, m.now)
            if "djp3" in left:
                self.assertEqual(board(djp3), {})                   # and that is all: nothing brings it back
        self.assertEqual(left, {"djp3": clock("14:10:00"), "bob": clock("14:10:20")})
        self.assertEqual(left["bob"] - left["djp3"], 20)
        self.assertGreater(djp3.cursor, cursors["djp3"])
        self.assertGreater(bob.cursor, cursors["bob"])

    def test_step_11_a_second_group(self):
        """4.6 step 11: Alice and Don carry `default` and `staging`, and Bob carries `default` alone."""
        don, hers = Signer(), Signer()                              # she makes a super user key of her own
        both = ((DEFAULT, don.public), (STAGING, hers.public))      # GRANGE_GROUPS with two groups in it
        m = Mesh(clock("09:00:00", day=24))
        alice, djp3 = m.start("alice", both), m.start("djp3", both)
        bob = m.start("bob", ((DEFAULT, don.public),))              # Bob's `.env` stays as it is
        two = two_agents()
        in_default = Lead(don, "alice-web", group=DEFAULT)
        self.assertEqual(status(djp3.put_key, in_default.entry), 204)
        self.within(m, 5, lambda: all(s.key_entry(DEFAULT, "alice-web") for s in m.stores()))
        soon = alice.now_ms() + FIVE_MINUTES_MS
        self.assertEqual(status(alice.put_statement, in_default.statement(soon, two)), 204)
        self.within(m, 5, lambda: all(self.shown(m)))

        in_staging = Lead(hers, "alice-web", group=STAGING)         # a second key for `alice-web`, in `staging`
        self.assertNotEqual(in_staging.signer.public, in_default.signer.public)
        self.assertEqual(status(alice.put_key, in_staging.entry), 204)      # put to her own grange
        statement = in_staging.statement(soon, two[:1])
        self.assertEqual(statement.group, STAGING)
        self.assertEqual(status(alice.put_statement, statement), 204)       # which takes it into `staging`
        self.assertEqual(board(alice, STAGING)["alice-web"]["agents"], [two[0].to_json()])
        self.assertEqual(board(alice, DEFAULT)["alice-web"]["agents"], [a.to_json() for a in two])

        before = m.snapshot()                                       # a statement it signed for `default` would
        for signer in (in_default.signer, in_staging.signer):       # not check there, whichever key it used
            for_default = signer.statement("alice-web", 7, soon, two, group=DEFAULT, key_serial=1)
            self.assertEqual(status(alice.put_statement, replace(for_default, group=STAGING)), 403)
        m.flush()
        self.assertEqual(m.snapshot(), before)

        self.within(m, 5, lambda: "alice-web" in board(djp3, STAGING))
        picture = djp3.picture()                                    # Don's board lists `alice-web` under
        self.assertEqual([group["name"] for group in picture["groups"]], [DEFAULT, STAGING])    # `staging` as
        self.assertEqual([[lead["lead_agent"] for lead in group["lead_agents"]] for group in picture["groups"]],
                         [["alice-web"], ["alice-web"]])            # well as under `default`
        self.assertEqual(board(djp3, STAGING)["alice-web"]["key"], in_staging.entry.to_json())
        self.assertEqual(board(djp3, DEFAULT)["alice-web"]["key"], in_default.entry.to_json())

        for _ in range(4 * REPAIR_SECONDS):
            m.step()
        self.assertEqual([group["name"] for group in bob.picture()["groups"]], [DEFAULT])   # `default` alone
        self.assertEqual(bob.key_entry(DEFAULT, "alice-web"), in_default.entry)     # nothing of `staging`
        self.assertEqual(board(bob)["alice-web"]["agents"], [a.to_json() for a in two])     # reaches him
        self.assertEqual({(to, group) for _, to, group in m.not_carried}, {("bob", STAGING)})
        self.assertEqual({p.group for p in m.pushes if "bob" in (p.frm, p.to)}, {DEFAULT})  # that group only
        self.assertEqual(status(bob.put_statement, statement), 409)     # he would answer 409 to one about it
        self.assertEqual(status(bob.put_key, in_staging.entry), 409)

        signed_by_don = don.entry("bob-docs", group=STAGING)        # Don's key signs nothing there
        before = m.snapshot()
        self.assertEqual(status(alice.put_key, signed_by_don), 403)
        refusal = self.refusal(djp3.take_push, from_device(entries=[signed_by_don], group=STAGING), DEVICE)
        self.assertEqual((refusal.status, refusal.counter), (403, "key"))
        m.flush()
        self.assertEqual(m.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
