"""Replay of the worked example of requirements section 4.3, "Worked example: granges" (R10.1).

Three granges, Don's (`djp3`), Alice's and Bob's, each a real Store on a fake clock of its own. The text's
times are Don's clock; here they are seconds since 09:00:00. Every number the text gives is asserted as the
text gives it: a number this replay contradicts is to be put right in the requirements or in the code, and
not here.

`Mesh` stands in for what drives a Store in a running grange, by the rules of section 6: a heartbeat every
10 seconds (R6.2), one repair exchange every 3 seconds on a fixed rota (R6.13), a push for every event a
Store gives, to every other grange but the one it came from (R6.11, R6.12, R6.23), and a ticker that runs
once a second, expires what is due, and on a gap of more than 5 seconds bumps the counter and repairs at once
(R6.22). The three are neighbours of each other, as three granges are with a fanout of five.
"""
from __future__ import annotations

import unittest
from collections import namedtuple

from grange.clock import FakeClock
from grange.model import GossipMessage, GrangeEntry
from grange.state import GRANGE, KEY, LOCAL, STATEMENT

from helpers import GROUP, agent, board, listed, make_store
from keysupport import Lead, Signer, needs_openssl

T0 = 1_763_974_800.0             # 09:00:00 on Don's clock, in seconds since 1970
I1 = 1763974800000               # step 1: "reads its clock in milliseconds, 1763974800000, written I1"
HEARTBEAT_SECONDS = 10           # R6.2
REPAIR_SECONDS = 3               # R6.13
RESUME_GAP_SECONDS = 5           # R6.22
TEN_MINUTES = 600                # FORGET_SECONDS
DAY_MS = 24 * 3600 * 1000

Push = namedtuple("Push", "t frm to kind about")


def at(hms: str) -> int:
    """'09:01:12' -> seconds since 09:00:00 on Don's clock."""
    hours, minutes, seconds = (int(part) for part in hms.split(":"))
    return (hours - 9) * 3600 + minutes * 60 + seconds


class Node:
    """One machine: a clock, and the grange that runs on it."""

    def __init__(self, addr: str, gid: str, t: int, superuser_key: str, wall_offset: float = 0.0):
        self.addr = addr
        self.clock = FakeClock(monotonic=50_000.0 + t, wall=T0 + t + wall_offset)
        self.store = make_store(gid, self.clock, superuser_key=superuser_key)
        self.reachable = True            # false: the process runs, and no message gets in or out
        self.asleep = False              # true: the lid is closed, and nothing runs
        self.stopwatch_runs = True       # whether the monotonic clock goes on while the machine sleeps
        self.next_beat = self.clock.monotonic() + HEARTBEAT_SECONDS
        self.last_tick = self.clock.monotonic()
        self.beats = 0                   # heartbeats so far
        self.gaps = []                   # the gaps the ticker took for a resume
        self.expired = []                # (t, ids) for each run of the ticker that removed a grange
        self.forwarded = 0               # how many of the Store's events have been turned into pushes
        self.cursor = self.store.cursor
        self.moved = []                  # the seconds at which the cursor was seen to have moved


class Mesh:
    ROTA = {0: [("alice", "don")], 1: [("bob", "don")], 2: [("alice", "bob")]}

    def __init__(self, superuser_key: str, start: int):
        self.key = superuser_key
        self.t = start
        self.nodes: dict = {}
        self.pushes: list = []           # every push delivered, as a Push
        self.queue: list = []            # (due, from, event), when a push takes `hop` seconds
        self.script: dict = {}
        self.hop = 0                     # seconds a push takes; 0 delivers it within the second
        self.rota_on = True

    # ------------------------------------------------------------------------------------- machines
    def start(self, addr: str, gid: str, wall_offset: float = 0.0) -> Node:
        node = self.nodes[addr] = Node(addr, gid, self.t, self.key, wall_offset)
        return node

    def stop(self, addr: str) -> None:
        del self.nodes[addr]

    def up(self, addr: str) -> bool:
        node = self.nodes.get(addr)
        return node is not None and node.reachable and not node.asleep

    def at(self, t: int, fn) -> None:
        """Run `fn` at the end of second `t`."""
        self.script.setdefault(t, []).append(fn)

    # ---------------------------------------------------------------------------------------- pushes
    def send(self, frm: str, to: str, kind: str, about: str, granges=None, entries=(), statements=()) -> None:
        if not (self.up(frm) and self.up(to)):
            return
        self.pushes.append(Push(self.t, frm, to, kind, about))
        for msg in self.nodes[frm].store.push_messages(GROUP, granges, entries, statements):
            self.nodes[to].store.take_push(msg, source=frm)

    def forward(self, frm: str, event) -> None:
        """What the gossip core does with an event: a push to every other grange but the one it came from."""
        if frm not in self.nodes:
            return
        own = self.nodes[frm].store.grange_id
        for to in list(self.nodes):
            if to in (frm, event.source):
                continue
            if event.kind == LOCAL:                                 # R6.11
                self.send(frm, to, LOCAL, own, {own: event.entry})
            elif event.kind == GRANGE:                              # R6.12
                self.send(frm, to, GRANGE, event.grange, {event.grange: event.entry})
            elif event.kind == KEY:                                 # R6.23
                self.send(frm, to, KEY, event.key_entry.lead_agent, entries=[event.key_entry])
            elif event.kind == STATEMENT:                           # R6.23
                self.send(frm, to, STATEMENT, event.statement.lead_agent, statements=[event.statement])

    def flush(self) -> None:
        """Turn the events the Stores have given into pushes, and those they cause, until all is quiet."""
        while True:
            fresh = []
            for addr, node in self.nodes.items():
                fresh += [(addr, event) for event in node.store.events[node.forwarded:]]
                node.forwarded = len(node.store.events)
            if not fresh:
                break
            if self.hop:
                self.queue += [(self.t + self.hop, addr, event) for addr, event in fresh]
                break
            for addr, event in fresh:
                self.forward(addr, event)
        self.sample()

    def deliver(self) -> None:
        due = [item for item in self.queue if item[0] <= self.t]
        self.queue = [item for item in self.queue if item[0] > self.t]
        for _, addr, event in due:
            self.forward(addr, event)
        self.flush()

    def push_own(self, addr: str) -> None:
        """A grange pushes its own entry to all neighbours: the last one, which says leaving (R6.16)."""
        store = self.nodes[addr].store
        for to in list(self.nodes):
            if to != addr:
                self.send(addr, to, LOCAL, store.grange_id, {store.grange_id: store.own_entry()})
        self.flush()

    # --------------------------------------------------------------------------------------- repairs
    def repair(self, requester: str, responder: str):
        """One repair exchange (R5.10). Returns (the request, the answer), or None if either is away."""
        if not (self.up(requester) and self.up(responder)):
            return None
        asks, answers = self.nodes[requester].store, self.nodes[responder].store
        request = asks.repair_request(GROUP)
        answer = answers.answer_repair(request, source=requester)
        entries, statements = asks.take_repair_response(answer, source=responder)
        for msg in asks.push_messages(GROUP, None, entries, statements):
            answers.take_push(msg, source=requester)
        self.flush()
        return request, answer

    def startup_repairs(self, requester: str, peers) -> tuple:
        """6.1 step 5: repairs with several peers in parallel. Every peer answers the one request before any
        answer is merged. Returns (the request, {peer: its answer})."""
        asks = self.nodes[requester].store
        request = asks.repair_request(GROUP)
        answers = {peer: self.nodes[peer].store.answer_repair(request, source=requester)
                   for peer in peers if self.up(peer)}
        for peer, answer in answers.items():
            entries, statements = asks.take_repair_response(answer, source=peer)
            for msg in asks.push_messages(GROUP, None, entries, statements):
                self.nodes[peer].store.take_push(msg, source=requester)
        self.flush()
        return request, answers

    # ------------------------------------------------------------------------- what a lead agent puts
    def put_key(self, addr: str, entry) -> None:
        self.nodes[addr].store.put_key(entry)
        self.flush()

    def put(self, addr: str, statement) -> None:
        self.nodes[addr].store.put_statement(statement)
        self.flush()

    # ------------------------------------------------------------------------------------------ time
    def tick(self, addr: str) -> None:
        """The ticker's run: expiry, and a resume when the gap since its last run is over 5 seconds."""
        node = self.nodes[addr]
        now = node.clock.monotonic()
        gap, node.last_tick = now - node.last_tick, now
        gone = node.store.expire()
        if gone:
            node.expired.append((self.t, sorted(gone)))
        if gap > RESUME_GAP_SECONDS:                                # R6.22
            node.gaps.append(gap)
            node.store.bump()
            node.next_beat = now + HEARTBEAT_SECONDS
            peer = next((other for other in self.nodes if other != addr and self.up(other)), None)
            if peer is not None:
                self.repair(addr, peer)

    def sample(self) -> None:
        for node in self.nodes.values():
            if node.store.cursor != node.cursor:
                node.cursor = node.store.cursor
                node.moved.append(self.t)

    def run_to(self, t_end: int) -> None:
        while self.t < t_end:
            self.t += 1
            for node in self.nodes.values():
                if node.asleep and not node.stopwatch_runs:
                    node.clock.set_wall(node.clock.wall() + 1)
                else:
                    node.clock.advance(1)
            self.deliver()
            for addr in list(self.nodes):
                node = self.nodes[addr]
                if node.asleep:
                    continue
                self.tick(addr)
                if node.clock.monotonic() >= node.next_beat:        # R6.2: nothing is sent
                    node.store.bump()
                    node.beats += 1
                    node.next_beat += HEARTBEAT_SECONDS
            if self.rota_on:
                for requester, responder in self.ROTA[self.t % REPAIR_SECONDS]:
                    self.repair(requester, responder)
            for fn in self.script.pop(self.t, []):
                fn()
            self.flush()


def held(m: Mesh, addr: str, gid: str = "djp3"):
    """(incarnation, counter) of the entry the grange at `addr` holds for `gid`, or None."""
    entry = m.nodes[addr].store.repair_request(GROUP).granges.get(gid)
    return None if entry is None else entry.version()


def remembered(m: Mesh, addr: str, gid: str = "djp3"):
    return m.nodes[addr].store.remembered(GROUP, gid)


def entry_view(m: Mesh, addr: str, gid: str = "djp3") -> dict:
    return m.nodes[addr].store.mesh_view(GROUP)["entries"][gid]


def offer(m: Mesh, addr: str, entry: GrangeEntry, source: str) -> None:
    """A copy of Don's entry that reaches the grange at `addr` from somewhere else."""
    m.nodes[addr].store.take_push(GossipMessage(proto=3, group=GROUP, sender="carol", granges={"djp3": entry}),
                                  source=source)
    m.flush()


def noticed(node: Node) -> list:
    """The seconds since 09:00:00 at which a reader of this grange's board saw its cursor move."""
    return [t for t in node.moved if t >= at("09:00:00")]


def two_sessions(second_state: str = "busy") -> list:
    return [agent("acme-web-pr-98 fix tests", "busy"), agent("acme-web-pr-102 review", second_state)]


DON_LEAD = "djp3"                # Don's lead agent. A lead agent's id is its own, and may read like a grange's.
STEP_3 = [at("09:00:05"), at("09:01:12")]       # the two statements of step 3: all that frolic notices


@needs_openssl
class WorkedExampleTest(unittest.TestCase):
    """Steps 1 to 6, on Don's clock."""

    maxDiff = None

    def to_lid_close(self) -> tuple:
        """Steps 1 to 5 and the hours up to 12:30:00, when Don closes the lid. Returns (the mesh, I2)."""
        superuser = Signer()                                        # Don is the super user of `default`
        m = Mesh(superuser.public, start=at("08:59:00"))
        alice, bob = m.start("alice", "alice"), m.start("bob", "bob")
        m.repair("alice", "bob")
        alice_web = Lead(superuser, "alice-web")                    # a lead agent on Alice's machine. It has
        m.put_key("alice", alice_web.entry)                         # signed since before Don's grange started,
        for t in range(at("08:59:30"), at("13:20:00") + 1, 100):    # and signs again every 100 seconds, each
            m.at(t, lambda: m.put("alice", alice_web.statement(alice.store.now_ms() + 300_000,   # a refresh
                                                               [agent("acme-web-pr-98", account="alice")])))
        m.run_to(at("09:00:00"))
        self.assertEqual(alice.moved, [at("08:59:30")])

        # ---- 1. Start, at 09:00:00 --------------------------------------------------------------
        don = m.start("don", "djp3")
        d = don.store
        self.assertEqual(I1, int(T0 * 1000))
        self.assertEqual(d.own_entry(), GrangeEntry(1763974800000, 1, False))
        request, answers = m.startup_repairs("don", ["alice", "bob"])
        self.assertEqual(request.granges, {"djp3": GrangeEntry(I1, 1, False)})      # its own entry is in the list
        self.assertEqual(sorted(answers), ["alice", "bob"])
        for peer in ("alice", "bob"):
            self.assertEqual(held(m, peer), (I1, 1))                # both now hold "djp3: I1, counter 1"
        self.assertEqual(sorted((p.frm, p.to) for p in m.pushes if (p.kind, p.about) == (GRANGE, "djp3")),
                         [("alice", "bob"), ("bob", "alice")])      # and each pushes that on once
        self.assertEqual(listed(d), {"alice", "bob"})
        started = len(m.pushes)

        # ---- 2. Heartbeats, and 3. Agents do not move it ----------------------------------------
        lead = Lead(superuser, DON_LEAD)
        climbs = [1]
        for t in range(at("09:00:01"), at("09:01:00") + 1):
            m.run_to(t)
            if t == at("09:00:02"):
                m.put_key("don", lead.entry)
            if t == at("09:00:05"):                                 # his lead agent's first statement
                before = (d.own_entry(), held(m, "alice"), held(m, "bob"))
                m.put("don", lead.statement(d.now_ms() + DAY_MS, two_sessions()))
                self.assertEqual((d.own_entry(), held(m, "alice"), held(m, "bob")), before)
                self.assertEqual((d.counter, don.beats), (1, 0))
                for peer in (alice, bob):                           # it crossed the mesh as a statement
                    self.assertEqual(len(board(peer.store)[DON_LEAD]["agents"]), 2)
            counter = held(m, "alice")[1]
            if counter != climbs[-1]:
                climbs.append(counter)
                self.assertEqual(alice.store.seen_age(GROUP, "djp3"), 0.0)   # her seen age resets to zero
        self.assertEqual(climbs[1:4], [2, 3, 4])                    # "climbs, 2, 3, 4"
        self.assertEqual(climbs, [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual((d.counter, don.beats), (7, 6))            # by 09:01:00 the counter is 7
        self.assertEqual([p for p in m.pushes[started:] if p.kind in (GRANGE, LOCAL)], [])   # nothing is pushed

        m.run_to(at("09:01:12"))                                    # another, with one agent's state changed
        before = (d.own_entry(), held(m, "alice"), held(m, "bob"))
        m.put("don", lead.statement(d.now_ms() + DAY_MS, two_sessions("waiting")))
        self.assertEqual((d.own_entry(), held(m, "alice"), held(m, "bob")), before)
        self.assertEqual((d.counter, don.beats), (8, 7))            # its own heartbeats and nothing else
        for peer in (alice, bob):
            self.assertEqual(board(peer.store)[DON_LEAD]["agents"][1]["state"], "waiting")
        self.assertEqual(noticed(alice), STEP_3)

        # ---- 4. A copy that is behind -----------------------------------------------------------
        m.run_to(at("09:01:22"))
        self.assertEqual(held(m, "bob"), (I1, 9))
        bob.reachable = False                                       # Bob is briefly unreachable
        m.run_to(at("09:02:00"))
        self.assertEqual((held(m, "bob"), held(m, "alice"), d.counter), ((I1, 9), (I1, 13), 13))
        bob.reachable = True
        pushed = len(m.pushes)
        request, answer = m.repair("bob", "alice")                  # at 09:02:00 he repairs with Alice
        self.assertEqual(request.granges["djp3"], GrangeEntry(I1, 9, False))        # his list says counter 9
        self.assertEqual(sorted(answer.granges), ["alice", "bob", "djp3"])          # her answer: her whole list
        self.assertEqual(answer.granges["djp3"], GrangeEntry(I1, 13, False))
        self.assertEqual((held(m, "alice"), held(m, "bob")), ((I1, 13), (I1, 13)))  # 13 beats 9
        self.assertEqual([p for p in m.pushes[pushed:] if p.about == "djp3"], [])   # a heartbeat is not pushed on
        m.run_to(at("09:02:30"))
        before = (held(m, "alice"), alice.store.seen_age(GROUP, "djp3"), len(alice.store.events))
        offer(m, "alice", GrangeEntry(I1, 7, False), source="carol")                # a slow neighbour offers 7
        self.assertEqual((held(m, "alice"), alice.store.seen_age(GROUP, "djp3"), len(alice.store.events)), before)

        # ---- 5. Update and restart --------------------------------------------------------------
        m.run_to(at("09:10:03"))
        cursors = (alice.store.cursor, bob.store.cursor)
        pushed = len(m.pushes)
        self.assertEqual(don.beats, 60)                             # the starting 1, sixty heartbeats,
        self.assertEqual(d.leave(), GrangeEntry(I1, 62, True))      # and this: counter 62
        m.push_own("don")
        self.assertEqual(sorted((p.frm, p.to) for p in m.pushes[pushed:]),          # to its neighbours, and they
                         [("alice", "bob"), ("bob", "alice"), ("don", "alice"), ("don", "bob")])   # push it on
        m.stop("don")
        for peer in ("alice", "bob"):                               # peers remove Don at once, and remember
            self.assertIsNone(held(m, peer))
            self.assertEqual(remembered(m, peer), (I1, 62))
            (forgotten,) = m.nodes[peer].store.mesh_view(GROUP)["forgotten"]
            self.assertEqual((forgotten["why"], forgotten["forget_left_s"]), ("left", TEN_MINUTES))
        m.run_to(at("09:10:19"))
        self.assertEqual((remembered(m, "alice"), remembered(m, "bob")), ((I1, 62), (I1, 62)))

        m.run_to(at("09:10:20"))                                    # the new container
        don = m.start("don", "djp3")
        d = don.store
        I2 = d.incarnation
        self.assertEqual((I2, d.counter), (I1 + 620_000, 1))        # larger, because the clock moved on
        self.assertGreater(I2, I1)
        m.startup_repairs("don", ["alice", "bob"])
        for peer in ("alice", "bob"):                               # counter 1 is far below the 62 remembered
            self.assertEqual(held(m, peer), (I2, 1))
            self.assertEqual(entry_view(m, peer)["admitted"], "restart")            # a new life of the grange
        offer(m, "alice", GrangeEntry(I1, 61, False), source="bob")                 # Bob, lagging, sends the old
        offer(m, "alice", GrangeEntry(I1, 62, True), source="bob")                  # I1 entry: ignored
        self.assertEqual(held(m, "alice"), (I2, 1))
        self.assertEqual((alice.store.cursor, bob.store.cursor), cursors)           # none of this touched a board
        for store in (alice.store, bob.store, d):                   # the statement stood throughout, and Don's
            self.assertEqual(board(store)[DON_LEAD]["statement_serial"], 2)         # own grange has it back
        self.assertEqual(at("09:10:20") - at("09:10:03"), 17)       # "those 17 seconds"
        m.put("don", lead.statement(d.now_ms() + DAY_MS, two_sessions("waiting")))  # and it can put another
        self.assertEqual(board(d)[DON_LEAD]["statement_serial"], 3)

        # ---- the hours up to 12:30 --------------------------------------------------------------
        m.run_to(at("12:30:00"))
        self.assertEqual((d.counter, don.beats), (1199, 1198))      # the lid closes with the counter at 1199
        self.assertEqual(held(m, "alice"), (I2, 1199))
        self.assertEqual(noticed(alice), STEP_3)
        return m, I2

    def peers_expire_and_remember(self, m: Mesh, I2: int, forget: bool = True) -> None:
        """Step 6, while Don sleeps: by 12:31 every peer removes him, and remembers "I2, counter 1199" for ten
        minutes, until about 12:41."""
        m.run_to(at("12:30:59"))
        for peer in ("alice", "bob"):
            self.assertEqual(held(m, peer), (I2, 1199))
        m.run_to(at("12:31:05"))
        for peer in ("alice", "bob"):
            self.assertIsNone(held(m, peer))
            self.assertEqual(remembered(m, peer), (I2, 1199))
            when, gone = m.nodes[peer].expired[-1]
            self.assertEqual(gone, ["djp3"])
            self.assertTrue(at("12:31:00") <= when <= at("12:31:05"), when)         # seen age passes 60 seconds
            (forgotten,) = m.nodes[peer].store.mesh_view(GROUP)["forgotten"]
            self.assertEqual(forgotten["why"], "expired")
        if forget:
            m.run_to(at("12:40:55"))
            self.assertEqual((remembered(m, "alice"), remembered(m, "bob")), ((I2, 1199), (I2, 1199)))
            m.run_to(at("12:41:10"))
            self.assertEqual((remembered(m, "alice"), remembered(m, "bob")), (None, None))

    def close_the_lid(self, m: Mesh, stopwatch_runs: bool = True) -> dict:
        """12:30: Don closes the lid, and the process is frozen. Returns what his board showed of `alice-web`
        as he did."""
        don = m.nodes["don"]
        shown = board(don.store)["alice-web"]
        self.assertGreater(shown["expires_at"], don.store.now_ms())
        don.asleep, don.stopwatch_runs = True, stopwatch_runs
        return shown

    def test_steps_1_to_6_the_stopwatch_ran_on(self):
        """4.3 steps 1 to 6: the lid opens at 13:15 and the ticker sees a 45-minute gap (R6.22)."""
        m, I2 = self.to_lid_close()
        don, alice = m.nodes["don"], m.nodes["alice"]
        old = self.close_the_lid(m)
        self.peers_expire_and_remember(m, I2)
        m.run_to(at("13:14:59"))
        for peer in ("alice", "bob"):                               # no peer holds his entry or remembers it
            self.assertEqual((held(m, peer), remembered(m, peer)), (None, None))
        self.assertEqual(don.store.counter, 1199)                   # no heartbeat moved
        self.assertGreaterEqual(don.store.seen_age(GROUP, "alice"), 45 * 60 - 1)    # every seen age: 45 minutes
        self.assertLess(old["expires_at"], don.store.now_ms())      # a statement expired while it slept
        cursor, pushed = don.store.cursor, len(m.pushes)

        don.asleep = False                                          # 13:15: the lid opens
        m.run_to(at("13:15:00"))
        self.assertEqual(don.gaps, [45 * 60])                       # a 45-minute gap between two runs
        self.assertEqual(don.expired, [(at("13:15:00"), ["alice", "bob"])])         # the wake expires everyone,
        self.assertEqual(listed(don.store), {"alice", "bob"})       # and the repair's answer refills the list
        self.assertGreater(don.store.counter, 1199)                 # bumps the counter
        for peer in ("alice", "bob"):                               # back in every list within a few seconds
            self.assertEqual(held(m, peer), (I2, don.store.counter))
            self.assertEqual(entry_view(m, peer)["admitted"], "first")              # taken as new
        self.assertEqual([(p.frm, p.to) for p in m.pushes[pushed:] if (p.kind, p.about) == (GRANGE, "djp3")],
                         [("alice", "bob"), ("bob", "don")])        # the peer takes it and pushes it on

        new = board(don.store)["alice-web"]                         # statements go by the other clock: the one
        self.assertGreater(new["statement_serial"], old["statement_serial"])        # that expired is dropped, and
        self.assertGreater(new["expires_at"], don.store.now_ms())   # the first repair brings its replacement
        self.assertGreater(don.store.cursor, cursor)
        m.run_to(at("13:20:00"))
        self.assertEqual(noticed(alice), STEP_3)                    # frolic on Alice's machine: nothing else

    def test_step_6_the_stopwatch_stood_still(self):
        """4.3 step 6: no gap is seen. The next repair, at most 3 seconds away, offers counter 1199, and the
        peer takes it. A teammate who left while Don slept drops off his list within 60 seconds. Until then
        his repairs offer the old entry: a peer that has forgotten the grange, because it removed that grange
        from its list more than ten minutes ago, takes the entry as new and pushes it on, so the grange is
        listed again for about a minute and then expires."""
        m, I2 = self.to_lid_close()
        don, alice = m.nodes["don"], m.nodes["alice"]
        old = self.close_the_lid(m, stopwatch_runs=False)
        self.peers_expire_and_remember(m, I2)
        m.run_to(at("12:50:00"))
        m.stop("bob")                                               # Bob leaves while Don sleeps
        m.run_to(at("13:14:59"))
        self.assertEqual((held(m, "alice"), remembered(m, "alice")), (None, None))
        self.assertEqual((held(m, "alice", "bob"), remembered(m, "alice", "bob")), (None, None))    # forgotten:
        removed_bob = [when for when, gone in alice.expired if gone == ["bob"]][-1]     # she removed him from her
        self.assertGreater(at("13:15:00") - removed_bob, TEN_MINUTES)               # list over ten minutes ago
        self.assertEqual(listed(don.store), {"alice", "bob"})       # his list keeps the picture from before
        stale = held(m, "don", "alice")[1]
        self.assertLess(old["expires_at"], don.store.now_ms())
        cursor = don.store.cursor
        about_bob = len([e for e in alice.store.events if (e.kind, e.grange) == (GRANGE, "bob")])

        don.asleep = False
        wake, back, bob_gone, listed_again = at("13:15:00"), None, None, []
        for t in range(wake, wake + 71):
            m.run_to(t)
            if back is None and held(m, "alice") is not None:
                back = t - wake
                self.assertEqual(held(m, "alice"), (I2, 1199))      # taken, whatever its counter
                self.assertEqual(entry_view(m, "alice")["admitted"], "first")
                self.assertEqual(held(m, "don", "alice"), alice.store.own_entry().version())    # the first repair
                self.assertGreater(held(m, "don", "alice")[1], stale + 260)         # corrects who still runs
                new = board(don.store)["alice-web"]                 # and brings the statement that replaced
                self.assertGreater(new["statement_serial"], old["statement_serial"])        # the expired one
                self.assertGreater(new["expires_at"], don.store.now_ms())
                self.assertGreater(don.store.cursor, cursor)
                self.assertEqual(held(m, "alice", "bob"), held(m, "don", "bob"))    # his repair offered Bob's
                self.assertEqual(entry_view(m, "alice", "bob")["admitted"], "first")    # old entry: taken as new
            if bob_gone is None and "bob" not in listed(don.store):
                bob_gone = t - wake
            if "bob" in listed(alice.store):
                listed_again.append(t)
        self.assertLessEqual(back, REPAIR_SECONDS)                  # "at most 3 seconds away"
        self.assertEqual(don.gaps, [])                              # no gap is seen
        self.assertIsNotNone(bob_gone)
        self.assertLessEqual(bob_gone, 60)                          # "drop off within 60 seconds"
        self.assertEqual(listed(don.store), {"alice"})
        (pushed_on,) = [e for e in alice.store.events if (e.kind, e.grange) == (GRANGE, "bob")][about_bob:]
        self.assertEqual(pushed_on.source, "don")                   # and pushes it on
        self.assertEqual(listed_again, list(range(at("13:15:00"), at("13:16:00") + 1)))     # listed again for
        self.assertEqual(alice.expired[-1], (at("13:16:01"), ["bob"]))              # about a minute, then expires
        self.assertEqual(noticed(alice), STEP_3)                    # no board is touched by it

    def test_step_6_the_stopwatch_stood_still_and_a_peer_still_remembers_who_left(self):
        """4.3 step 6: until the teammates who left drop off Don's list, his repairs offer their old entries.
        A peer that still remembers such a grange's last version ignores the entry."""
        m, I2 = self.to_lid_close()
        don, alice = m.nodes["don"], m.nodes["alice"]
        self.close_the_lid(m, stopwatch_runs=False)
        m.run_to(at("13:10:00"))
        m.stop("bob")                                               # Bob leaves five minutes before Don wakes
        m.run_to(at("13:14:59"))
        last = remembered(m, "alice", "bob")
        self.assertIsNotNone(last)                                  # Alice has removed him, and remembers
        self.assertLess(held(m, "don", "bob"), last)                # Don's copy of his entry is from 12:30
        don.asleep = False
        wake, bob_gone = at("13:15:00"), None
        for t in range(wake, wake + 71):
            m.run_to(t)
            self.assertNotIn("bob", listed(alice.store))            # the entry Don's repairs offer is ignored
            self.assertEqual(remembered(m, "alice", "bob"), last)
            if bob_gone is None and "bob" not in listed(don.store):
                bob_gone = t - wake
        self.assertIsNotNone(held(m, "alice"))                      # Don himself is back in her list
        self.assertLessEqual(bob_gone, 60)
        self.assertEqual(noticed(alice), STEP_3)

    def test_step_6_a_sleep_shorter_than_ten_minutes_the_stopwatch_ran_on(self):
        """4.3 step 6: waking at 12:35, the bump of R6.22 lifts his counter above the remembered 1199, so the
        immediate repair readmits him."""
        m, I2 = self.to_lid_close()
        don = m.nodes["don"]
        old = self.close_the_lid(m)
        self.peers_expire_and_remember(m, I2, forget=False)
        m.run_to(at("12:34:59"))
        for peer in ("alice", "bob"):                               # peers still remember "I2, counter 1199"
            self.assertEqual((held(m, peer), remembered(m, peer)), (None, (I2, 1199)))
        self.assertLess(old["expires_at"], don.store.now_ms())
        don.asleep = False
        m.run_to(at("12:35:00"))
        self.assertEqual(don.gaps, [5 * 60])
        self.assertEqual(don.store.counter, 1200)
        for peer in ("alice", "bob"):
            self.assertEqual(held(m, peer), (I2, 1200))
            self.assertEqual(entry_view(m, peer)["admitted"], "readmit")
        self.assertGreater(board(don.store)["alice-web"]["statement_serial"], old["statement_serial"])
        self.assertEqual(noticed(m.nodes["alice"]), STEP_3)

    def test_step_6_a_sleep_shorter_than_ten_minutes_the_stopwatch_stood_still(self):
        """4.3 step 6: the first repair offers counter 1199, which does not beat the remembered 1199 and is
        ignored. The next heartbeat makes it 1200, the next repair delivers that, and Don is back in every
        list within about 13 seconds."""
        m, I2 = self.to_lid_close()
        don = m.nodes["don"]
        old = self.close_the_lid(m, stopwatch_runs=False)
        self.peers_expire_and_remember(m, I2, forget=False)
        m.run_to(at("12:34:59"))
        self.assertLess(old["expires_at"], don.store.now_ms())
        don.asleep = False
        wake, back, offered = at("12:35:00"), None, 0
        for t in range(wake, wake + 31):
            exchanges = [pair for pair in m.ROTA[t % REPAIR_SECONDS] if "don" in pair]
            m.run_to(t)
            if all(held(m, peer) is not None for peer in ("alice", "bob")):
                back = t - wake
                break
            if exchanges and don.store.counter == 1199:             # a repair that offered 1199: ignored
                offered += 1
                self.assertEqual((held(m, "alice"), remembered(m, "alice")), (None, (I2, 1199)))
                self.assertEqual((held(m, "bob"), remembered(m, "bob")), (None, (I2, 1199)))
        self.assertGreaterEqual(offered, 1)
        self.assertEqual(don.gaps, [])
        self.assertEqual(don.store.counter, 1200)                   # the next heartbeat makes it 1200
        self.assertEqual((held(m, "alice"), held(m, "bob")), ((I2, 1200), (I2, 1200)))
        self.assertEqual(entry_view(m, "alice")["admitted"], "readmit")
        self.assertLessEqual(back, 13)                              # "within about 13 seconds"
        self.assertLessEqual(back, HEARTBEAT_SECONDS + REPAIR_SECONDS)
        self.assertGreater(board(don.store)["alice-web"]["statement_serial"], old["statement_serial"])
        self.assertEqual(noticed(m.nodes["alice"]), STEP_3)


class ClockWasWrongTest(unittest.TestCase):
    """Step 7: Don's clock was an hour ahead when his grange started."""

    def setUp(self):
        m = self.m = Mesh("", start=at("08:59:00"))
        m.start("alice", "alice"), m.start("bob", "bob")
        m.repair("alice", "bob")
        m.run_to(at("09:00:00"))
        don = m.start("don", "djp3", wall_offset=3600)              # an incarnation I3 that is too large
        self.I3 = don.store.incarnation
        self.assertEqual(self.I3, I1 + 3_600_000)
        m.startup_repairs("don", ["alice", "bob"])
        don.clock.set_wall(T0 + m.t)                                # NTP then fixes the clock
        m.run_to(at("09:00:30"))                                    # thirty seconds later
        self.assertEqual(don.store.own_entry(), GrangeEntry(self.I3, 4, False))

    def restart(self) -> Node:
        """Don starts it again: the new process picks I4 from the corrected clock."""
        don = self.m.start("don", "djp3")
        self.assertEqual(don.store.own_entry(), GrangeEntry(I1 + self.m.t * 1000, 1, False))
        self.assertLess(don.store.incarnation, self.I3)             # I4 is less than I3
        return don

    def test_a_crash_and_a_restart_are_healed_in_one_exchange(self):
        """4.3 step 7: the answer to his startup repair lists his own id as "I3, counter 4"; he adopts I3
        plus 1, resets the counter to 1, and pushes; everyone takes it."""
        m, I3 = self.m, self.I3
        m.stop("don")                                               # a crash: no `leaving` entry
        m.run_to(at("09:00:35"))
        self.assertEqual((held(m, "alice"), held(m, "bob")), ((I3, 4), (I3, 4)))    # peers still hold it
        don = self.restart()
        I4 = don.store.incarnation
        offer(m, "bob", GrangeEntry(I4, 1, False), source="carol")  # had a copy of the I4 entry come first:
        self.assertEqual(held(m, "bob"), (I3, 4))                   # ignored as an older incarnation
        pushed = len(m.pushes)
        request, answers = m.startup_repairs("don", ["alice", "bob"])
        self.assertEqual(request.granges["djp3"], GrangeEntry(I4, 1, False))
        for peer in ("alice", "bob"):
            self.assertEqual(answers[peer].granges["djp3"], GrangeEntry(I3, 4, False))
        self.assertEqual(don.store.own_entry(), GrangeEntry(I3 + 1, 1, False))
        self.assertEqual((don.store.corrections, don.store.duplicate_id), (1, False))
        self.assertEqual(sorted((p.frm, p.to) for p in m.pushes[pushed:] if p.kind == LOCAL),
                         [("don", "alice"), ("don", "bob")])            # he pushes his entry
        for peer in ("alice", "bob"):                               # everyone takes it
            self.assertEqual(held(m, peer), (I3 + 1, 1))
        m.run_to(at("09:05:00"))                                    # healed: nothing more comes of it
        self.assertEqual((don.store.corrections, don.store.duplicate_id), (1, False))
        self.assertEqual(held(m, "alice"), (I3 + 1, don.store.counter))
        self.assertEqual(m.nodes["alice"].moved, [])                # frolic on Alice's machine: nothing

    def passed_over_until_ten_minutes_after_the_removal(self, don: Node, removed: dict) -> None:
        m = self.m
        request, answers = m.startup_repairs("don", ["alice", "bob"])
        for peer in ("alice", "bob"):                               # nothing lists I3
            self.assertNotIn("djp3", answers[peer].granges)
            self.assertIsNone(held(m, peer))                        # his new entry is passed over silently
        latest = max(removed.values())
        for peer in ("alice", "bob"):
            m.run_to(removed[peer] + TEN_MINUTES - 1)
            self.assertIsNone(held(m, peer))
        self.assertEqual((don.store.corrections, don.store.duplicate_id), (0, False))
        self.assertEqual(don.store.picture()["grange"], "djp3")     # its own local API keeps working
        self.assertEqual(listed(don.store), {"alice", "bob"})
        m.run_to(latest + TEN_MINUTES + 4)                          # then taken as a fresh start
        for peer in ("alice", "bob"):
            self.assertEqual(held(m, peer), (don.store.incarnation, don.store.counter))
            self.assertEqual(entry_view(m, peer)["admitted"], "first")
        self.assertEqual(don.store.corrections, 0)
        self.assertEqual(m.nodes["alice"].moved, [])                # frolic on Alice's machine: nothing

    def test_a_restart_after_every_peer_has_expired_the_entry_waits_ten_minutes(self):
        """4.3 step 7, R4.8: nothing lists I3, so there is no correction; the forget map passes the new
        entry over until ten minutes have passed since the removal."""
        m = self.m
        m.stop("don")
        m.run_to(at("09:01:40"))
        removed = {}
        for peer in ("alice", "bob"):
            (when, gone), = m.nodes[peer].expired
            self.assertEqual(gone, ["djp3"])
            removed[peer] = when
            self.assertEqual(remembered(m, peer), (self.I3, 4))
        self.passed_over_until_ten_minutes_after_the_removal(self.restart(), removed)

    def test_a_restart_after_a_clean_stop_waits_ten_minutes(self):
        """4.3 step 7: a clean `make update`, whose `leaving` entry makes peers drop the entry at once."""
        m = self.m
        self.assertEqual(m.nodes["don"].store.leave(), GrangeEntry(self.I3, 5, True))
        m.push_own("don")
        m.stop("don")
        for peer in ("alice", "bob"):
            self.assertEqual((held(m, peer), remembered(m, peer)), (None, (self.I3, 5)))
        removed = {"alice": m.t, "bob": m.t}
        m.run_to(at("09:00:47"))
        self.passed_over_until_ten_minutes_after_the_removal(self.restart(), removed)


@needs_openssl
class TwoGrangesOneIdTest(unittest.TestCase):
    """Step 8: Bob copies Don's `.env` by mistake and starts a second `djp3`."""

    def test_two_granges_with_one_id(self):
        """4.3 step 8, R4.8: each corrects once, to its own clock reading; Don's second trigger within ten
        minutes sets his flag, and Bob's never sets. The mesh lists Bob's grange under `djp3`, and no board is
        wrong: a statement put to either of the two crosses the mesh. When Bob's grange is gone, peers
        remember its last version for ten minutes, after which Don's entry is taken again. Frolic on Alice's
        machine notices none of it."""
        superuser = Signer()
        m = Mesh(superuser.public, start=at("09:29:00"))
        m.hop = 1                                                   # a push takes a second to arrive
        alice, don = m.start("alice", "alice"), m.start("don", "djp3")
        m.startup_repairs("don", ["alice"])
        alice_web = Lead(superuser, "alice-web")
        m.put_key("don", alice_web.entry)
        m.run_to(at("09:29:30"))
        m.put("alice", alice_web.statement(alice.store.now_ms() + DAY_MS, two_sessions()))
        m.run_to(at("09:30:00"))
        self.assertEqual(alice.moved, [at("09:29:30")])             # the statement, before the step begins

        bob = m.start("bob", "djp3")                                # the second `djp3`
        I5 = bob.store.incarnation
        self.assertGreater(I5, don.store.incarnation)               # greater than Don's current one
        m.rota_on = False                                           # the first hops, as the text tells them
        m.startup_repairs("bob", ["alice"])
        self.assertEqual(held(m, "alice"), (I5, 1))
        m.run_to(at("09:30:01"))                                    # Don sees I5 in a list and corrects
        self.assertEqual(don.store.corrections, 1)
        self.assertEqual(don.store.own_entry(), GrangeEntry(don.store.now_ms(), 1, False))   # his clock reading,
        self.assertGreater(don.store.incarnation, I5)               # already later than I5
        m.run_to(at("09:30:02"))                                    # Bob sees that and corrects in turn
        self.assertEqual(bob.store.corrections, 1)
        self.assertEqual(bob.store.own_entry(), GrangeEntry(bob.store.now_ms(), 1, False))  # his own reading,
        self.assertGreater(bob.store.incarnation, don.store.incarnation)            # later still
        self.assertFalse(don.store.duplicate_id)
        m.run_to(at("09:30:04"))                                    # Don sees that too: his second trigger
        self.assertTrue(don.store.duplicate_id)
        self.assertTrue(don.store.health()["duplicate_id"])
        source = don.store.mesh_view(GROUP)["duplicate_source"]     # the address it came from, which may be
        self.assertIn(source, ("alice", "bob"))                     # a relaying peer and not Bob's machine
        self.assertTrue(any(repr(source) in line or f" {source} " in line for line in don.store.log), don.store.log)

        m.rota_on = True
        boards = (alice.store, don.store, bob.store)
        m.run_to(at("09:31:00"))
        m.put("don", alice_web.statement(don.store.now_ms() + DAY_MS, two_sessions()))      # signed again, and put
        m.run_to(at("09:32:00"))                                    # to Don's grange: every board has it
        self.assertEqual([board(store)["alice-web"]["statement_serial"] for store in boards], [2, 2, 2])
        m.put("bob", alice_web.statement(bob.store.now_ms() + DAY_MS, two_sessions()))      # and again, to Bob's
        m.run_to(at("09:33:00"))
        self.assertEqual([board(store)["alice-web"]["statement_serial"] for store in boards], [3, 3, 3])
        m.run_to(at("09:35:00"))
        self.assertEqual((don.store.corrections, bob.store.corrections), (1, 1))    # he stops correcting
        self.assertEqual((don.store.duplicate_id, bob.store.duplicate_id), (True, False))   # Bob's never sets
        self.assertEqual(held(m, "alice")[0], bob.store.incarnation)                # the mesh lists Bob's grange
        self.assertEqual(don.store.picture()["grange"], "djp3")     # Don's own local API still works
        self.assertEqual([store.picture()["groups"] for store in boards[1:]],      # no board is wrong: either
                         [alice.store.picture()["groups"]] * 2)     # grange carries the statements

        last = bob.store.leave()                                    # Bob fixes his `.env` and restarts
        m.push_own("bob")
        m.stop("bob")
        gone = m.t
        m.start("bob", "bob")
        m.startup_repairs("bob", ["alice", "don"])
        self.assertEqual((held(m, "alice"), remembered(m, "alice")), (None, last.version()))
        m.run_to(gone + TEN_MINUTES - 1)                            # peers remember Bob's last version
        self.assertEqual((held(m, "alice"), remembered(m, "alice")), (None, last.version()))
        m.run_to(gone + TEN_MINUTES + 5)                            # after which Don's entry is taken again
        self.assertEqual(held(m, "alice"), (don.store.incarnation, don.store.counter))
        self.assertEqual(don.store.corrections, 1)
        self.assertFalse(don.store.duplicate_id)                    # and his flag has cleared (R4.8)
        self.assertEqual(board(alice.store)["alice-web"]["statement_serial"], 3)
        self.assertEqual(alice.moved, [at("09:29:30")])             # frolic on Alice's machine: nothing


if __name__ == "__main__":
    unittest.main()
