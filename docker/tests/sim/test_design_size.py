"""The simulation at design size (R10.5): 100 granges in one group, and 100
lead agents of 10 agents each, every one signing again each 300 seconds, for
900 seconds each time. Every grange is the real Store, gossip core, gossip
handler, and ticker, and every key entry and statement is really signed.

`make test` runs only the short all-alive run, a few simulated minutes.
`make test-sim` sets GRANGE_SIM=long and runs the five hour-long runs.
No assertion is weakened to fit a time limit.

Bounds, from the requirements:
  convergence      a change in a lead agent's agents is on every live grange
                   within 5 s (R6.14)
  no false expiry  no live grange is ever expired by another live grange (R6.4)
  statements       no statement is off a board before its time, and a lead
                   agent that stops is off every board within 5 s of the time
                   its last statement expires at (R4.20)
  traffic          under 10 KB/s per grange, sent plus received, averaged over
                   each minute, with no change in any list (R6.15). It is
                   measured after the first minutes, over minutes in which
                   lead agents sign again and nothing else happens. The
                   harness adds 150 bytes of HTTP overhead to every request
                   and response; the bodies alone are printed beside it.
  rejoin           DISCOVERY_SECONDS plus 15 s after a partition heals
  return           a grange silent past EXPIRE_SECONDS regains the full picture
                   within 10 s and is back in every other list within 10 s;
                   a fresh start has the full picture within 10 s
  duplicate id     a bounded number of corrections and floods, and the mesh
                   settles on one of the two (R4.8)

Each run prints what it measured on a line that starts with `[sim]`.
"""
from __future__ import annotations

import heapq
import itertools
import os
import time
import unittest
from collections import defaultdict

from grange.state import GRANGE

from keysupport import needs_openssl
from sim.harness import GROUP, HTTP_OVERHEAD, WALL0, Sim

N = 100
LATENCY = 0.05                    # per hop, seconds
BUDGET = 10_000                   # bytes per second (R6.15)
HOUR = 3600.0
WARMUP = 120.0                    # startup brings every key entry and statement once; the budget is for after it
LONG = os.environ.get("GRANGE_SIM") == "long"


class Measured(Sim):
    """The harness, counting the bodies alone as well: `bytes` has the 150
    bytes of HTTP overhead the harness adds to each request and response."""

    def __init__(self, *args, **kw):
        self.bodies = defaultdict(lambda: defaultdict(int))      # addr -> minute -> body bytes
        super().__init__(*args, **kw)

    def count(self, node, n: int) -> None:
        self.bodies[node.addr][int(self.now // 60)] += n
        super().count(node, n)


def whole_minutes(t_from: float, t_to: float) -> list:
    """The minutes that lie wholly inside the span."""
    return list(range(int(-(-t_from // 60)), int(t_to // 60)))


def traffic(sim: Measured, nodes, minutes) -> dict:
    """Bytes per second, sent plus received: the worst grange in its worst
    minute, and the mean over granges and minutes; with HTTP overhead, and the
    bodies alone."""
    with_http = [sim.bytes[n.addr].get(m, 0) / 60.0 for n in nodes for m in minutes]
    bodies = [sim.bodies[n.addr].get(m, 0) / 60.0 for n in nodes for m in minutes]
    return {"worst": max(with_http), "mean": sum(with_http) / len(with_http),
            "worst_bodies": max(bodies), "mean_bodies": sum(bodies) / len(bodies),
            "minutes": (minutes[0], minutes[-1])}


def expires(node, lead: str) -> float:
    """The simulated time at which the statement `node` holds of `lead` expires."""
    return node.store.statement(GROUP, lead).expires_at / 1000.0 - WALL0


class Timeline:
    """Things to do at set times, while the simulation runs between them."""

    def __init__(self, sim):
        self.sim = sim
        self._due = []
        self._seq = itertools.count()

    def at(self, t: float, fn) -> None:
        heapq.heappush(self._due, (t, next(self._seq), fn))

    def run_until(self, t_end: float) -> None:
        while self._due and self._due[0][0] <= t_end:
            t, _, fn = heapq.heappop(self._due)
            self.sim.run_until(t)
            fn()
        self.sim.run_until(t_end)


class DesignSizeMixin:
    def build(self, seed=1, **kw):
        self.wall_started = time.monotonic()
        sim = Measured(N, latency=LATENCY, seed=seed, **kw)
        self.assertEqual((sim.agents_per, sim.sign_every, sim.stands_for), (10, 300.0, 900.0))     # R10.5
        sim.run_for(WARMUP)
        nodes = list(sim.nodes.values())
        self.assertEqual({len(n.listed()) for n in nodes}, {N - 1})
        self.assertEqual({len(n.board()) for n in nodes}, {N})
        self.assertEqual({len(n.agents) for n in nodes}, {10})
        self.assertEqual({len(n.store.statement(GROUP, n.lead.id).agents) for n in nodes}, {10})
        return sim

    def report(self, name: str, sim, text: str) -> None:
        wall = time.monotonic() - self.wall_started
        print(f"\n[sim] {name}: {text}; {sim.now:.0f} s simulated in {wall:.1f} s wall", flush=True)

    def report_traffic(self, name: str, figures: dict) -> None:
        first, last = figures["minutes"]
        print(f"\n[sim] {name}: MEASURED TRAFFIC with no change in any list, minutes {first} to {last}: "
              f"worst grange in its worst minute {figures['worst']:.0f} B/s, mean over granges "
              f"{figures['mean']:.0f} B/s, sent plus received, with {HTTP_OVERHEAD} B of HTTP overhead for each "
              f"request and response (bodies alone: worst {figures['worst_bodies']:.0f} B/s, mean "
              f"{figures['mean_bodies']:.0f} B/s); the budget of R6.15 is {BUDGET} B/s", flush=True)

    def changes(self, sim, line: Timeline, since: float, until: float, every: float, pool) -> list:
        """A change in one lead agent's agents every `every` seconds, on a
        random grange of `pool()`. Each is looked at 10 s later: how long it
        took to be on every grange that was up at both moments."""
        out = []

        def change():
            alive = pool()
            ch = sim.change(sim.rng.choice(alive))
            line.at(sim.now + 10, lambda: out.append(
                (ch, sim.convergence(ch, [n for n in alive if n.state == "up"]))))
        t = since + every
        while t + 10 <= until:
            line.at(t, change)
            t += every
        return out

    def assert_converged(self, results, bound=5.0) -> float:
        self.assertTrue(results)
        for ch, took in results:
            self.assertIsNotNone(took, f"the change {ch} never reached every live grange")
        worst = max(took for _, took in results)
        self.assertLessEqual(worst, bound)
        return worst

    def watch_boards(self, sim, line: Timeline, since: float, until: float, every: float, nodes, leads) -> list:
        """Every `every` seconds: the granges of `nodes()` whose board lacks a
        lead agent of `leads()`, as (time, grange, what is missing)."""
        missing = []

        def look():
            want = leads()
            for n in nodes():
                lacks = want - n.board()
                if lacks:
                    missing.append((sim.now, n.gid, sorted(lacks)))
        t = since
        while t <= until:
            line.at(t, look)
            t += every
        return missing

    def watch_a_stopped_lead(self, sim, line: Timeline, lead: str, nodes, settle: float = 90.0) -> dict:
        """A lead agent has just stopped signing. `settle` seconds on, every
        grange holds its last statement; from then until a second before that
        expires it is on every board, and 5 seconds after, on none."""
        seen = {"early": [], "late": [], "expires": None, "same": None}

        def off_boards():
            return [n.gid for n in nodes() if n.store.statement(GROUP, lead) is None]

        def settled():
            held = {n.store.statement(GROUP, lead) for n in nodes()}
            seen["same"] = len(held) == 1 and None not in held
            seen["expires"] = max(expires(n, lead) for n in nodes() if n.store.statement(GROUP, lead) is not None)
            t = sim.now
            while t < seen["expires"] - 1:
                line.at(t, lambda: seen["early"].extend((sim.now, gid) for gid in off_boards()))
                t += 30
            line.at(seen["expires"] - 1, lambda: seen["early"].extend((sim.now, gid) for gid in off_boards()))
            line.at(seen["expires"] + 5, lambda: seen["late"].extend(
                n.gid for n in nodes() if n.store.statement(GROUP, lead) is not None or lead in n.board()))
            line.at(seen["expires"] + 5, lambda: seen.update(checked=True))
        line.at(sim.now + settle, settled)
        return seen

    def assert_stopped_lead(self, seen: dict) -> None:
        self.assertTrue(seen["same"], "its last statement had not reached every grange")
        self.assertTrue(seen.get("checked"), "the run ended before its statement expired")
        self.assertEqual(seen["early"], [])                  # no statement off a board before its time
        self.assertEqual(seen["late"], [])                   # and off every board within 5 s of that time


@needs_openssl
class ShortRunTest(DesignSizeMixin, unittest.TestCase):
    """A few simulated minutes, all alive: the smoke test in `make test`."""

    def test_all_alive_short(self):
        sim = self.build()
        nodes = list(sim.nodes.values())
        line = Timeline(sim)
        quiet_until = WARMUP + 120                           # minutes 2 and 3: lead agents sign again, no more
        cursors = [n.store.cursor for n in nodes]
        line.run_until(quiet_until)
        quiet_cursors = [n.store.cursor for n in nodes]
        results = self.changes(sim, line, quiet_until, quiet_until + 130, 15, sim.up_nodes)
        missing = self.watch_boards(sim, line, WARMUP, quiet_until + 130, 10, sim.up_nodes,
                                    lambda: {n.lead.id for n in nodes})
        line.run_until(quiet_until + 130)
        figures = traffic(sim, nodes, whole_minutes(WARMUP, quiet_until))
        self.report_traffic("short all-alive", figures)
        with self.subTest("a change is on every grange within 5 s (R6.14)"):
            worst = self.assert_converged(results)
            self.report("short all-alive", sim, f"{len(results)} changes, worst convergence {worst:.2f} s")
        with self.subTest("no false expiry of a grange (R6.4)"):
            self.assertEqual(sim.false_expiries(sim.up_nodes()), [])
            self.assertEqual({len(n.listed()) for n in nodes}, {N - 1})
        with self.subTest("no statement off a board before its time (R4.20)"):
            self.assertEqual(missing, [])
            self.assertEqual(quiet_cursors, cursors)         # R5.6: nothing but refreshes, and no cursor moved
        with self.subTest("traffic within the budget of R6.15"):
            self.assertLess(figures["worst"], BUDGET,
                            f"measured {figures['worst']:.0f} B/s for the worst grange in its worst minute, "
                            f"{figures['mean']:.0f} B/s on average")


@needs_openssl
@unittest.skipUnless(LONG, "hour-long simulation; run with `make test-sim`")
class HourLongTest(DesignSizeMixin, unittest.TestCase):

    def test_all_alive(self):
        """Minutes 2 to 19 have no change in any list: the traffic of R6.15 is
        measured there. Then one lead agent stops, and a change is made on a
        random grange every 60 s for the rest of the hour."""
        sim = self.build(seed=11)
        nodes = list(sim.nodes.values())
        line = Timeline(sim)
        quiet_until = 1200.0
        stopped = nodes[41]
        signing = {n.lead.id for n in nodes if n is not stopped}
        cursors = [n.store.cursor for n in nodes]
        missing = self.watch_boards(sim, line, WARMUP, HOUR, 60, sim.up_nodes, lambda: signing)
        line.run_until(quiet_until)
        quiet_cursors = [n.store.cursor for n in nodes]
        figures = traffic(sim, nodes, whole_minutes(WARMUP + 60, quiet_until))
        self.report_traffic("all alive", figures)
        stopped.lead_alive = False                           # it signs no more; its grange runs on
        seen = self.watch_a_stopped_lead(sim, line, stopped.lead.id, sim.up_nodes)
        results = self.changes(sim, line, quiet_until, HOUR, 60, lambda: [n for n in nodes if n is not stopped])
        line.run_until(HOUR)
        busy = traffic(sim, nodes, whole_minutes(quiet_until, HOUR))
        with self.subTest("a change is on every grange within 5 s (R6.14)"):
            worst = self.assert_converged(results)
            self.report("all alive", sim, f"{len(results)} changes, worst convergence {worst:.2f} s; with a change "
                        f"a minute the worst grange-minute carried {busy['worst']:.0f} B/s, mean {busy['mean']:.0f}")
        with self.subTest("no false expiry of a grange (R6.4)"):
            self.assertEqual(sim.false_expiries(nodes), [])
            self.assertEqual({len(n.listed()) for n in nodes}, {N - 1})
        with self.subTest("no statement off a board before its time (R4.20)"):
            self.assertEqual(missing, [])
            self.assertEqual(quiet_cursors, cursors)         # R5.6: eighteen minutes of refreshes moved no cursor
            self.assertEqual({len(n.board()) for n in nodes}, {N - 1})
        with self.subTest("a lead agent that stops is off every board within 5 s of its statement's expiry"):
            self.assert_stopped_lead(seen)
        with self.subTest("traffic within the budget of R6.15"):
            self.assertLess(figures["worst"], BUDGET,
                            f"measured {figures['worst']:.0f} B/s for the worst grange in its worst minute, "
                            f"{figures['mean']:.0f} B/s on average")

    def test_half_dead(self):
        """Half of the discovered peers are killed, and their lead agents with
        them. The assertions of the all-alive run, over the live half."""
        sim = self.build(seed=12, hint_lag=120)
        nodes = list(sim.nodes.values())
        line = Timeline(sim)
        dead = sim.rng.sample(nodes, N // 2)
        live = [n for n in nodes if n not in dead]
        live_leads = {n.lead.id for n in live}
        last = {n.lead.id: max(expires(m, n.lead.id) for m in live) for n in dead}       # as far as they got
        for n in dead:
            sim.kill(n)
        killed = sim.now
        missing = self.watch_boards(sim, line, killed, HOUR, 60, lambda: live, lambda: live_leads)
        early, late = [], []
        for lead in last:                                    # each dead lead agent's statement, to its time
            def before(lead=lead):
                held = max((expires(m, lead) for m in live if m.store.statement(GROUP, lead) is not None), default=0)
                if sim.now < held - 1:
                    early.extend((sim.now, m.gid, lead) for m in live if m.store.statement(GROUP, lead) is None)
            for t in (killed + 90, killed + 300):
                line.at(t, before)
        line.run_until(killed + 180)                         # the dead expire everywhere; their hints turn offline
        self.assertTrue(all(m.gid not in n.listed() for n in live for m in dead))
        final = {lead: max((expires(m, lead) for m in live if m.store.statement(GROUP, lead) is not None), default=0)
                 for lead in last}
        for lead, at in final.items():
            line.at(at - 1, lambda lead=lead: early.extend(
                (sim.now, m.gid, lead) for m in live if m.store.statement(GROUP, lead) is None))
            line.at(at + 5, lambda lead=lead: late.extend(
                (sim.now, m.gid, lead) for m in live if m.store.statement(GROUP, lead) is not None))
        quiet_from, quiet_until = 1200.0, 1800.0             # the dead lead agents' statements have all expired
        self.assertLess(max(final.values()) + 5, quiet_from)
        before = self.changes(sim, line, killed + 180, quiet_from - 60, 60, lambda: live)
        after = self.changes(sim, line, quiet_until, HOUR, 60, lambda: live)
        line.run_until(quiet_from)
        cursors = [n.store.cursor for n in live]
        line.run_until(quiet_until)
        quiet_cursors = [n.store.cursor for n in live]
        figures = traffic(sim, live, whole_minutes(quiet_from, quiet_until))
        self.report_traffic("half dead, the live half", figures)
        line.run_until(HOUR)
        results = before + after
        with self.subTest("a change is on every live grange within 5 s (R6.14)"):
            self.assertGreater(len(after), 25)
            worst = self.assert_converged(results)
            self.report("half dead", sim, f"{len(results)} changes, worst convergence {worst:.2f} s")
        with self.subTest("no false expiry of a live grange (R6.4)"):
            self.assertEqual(sim.false_expiries(live), [])
            self.assertEqual({len(n.listed()) for n in live}, {N // 2 - 1})
        with self.subTest("no statement off a board before its time (R4.20)"):
            self.assertEqual(missing, [])
            self.assertEqual(early, [])
            self.assertEqual(quiet_cursors, cursors)
        with self.subTest("a lead agent that stops is off every board within 5 s of its statement's expiry"):
            self.assertEqual(late, [])
            self.assertEqual({frozenset(n.board()) for n in live}, {frozenset(live_leads)})
        with self.subTest("traffic within the budget of R6.15"):
            self.assertLess(figures["worst"], BUDGET,
                            f"measured {figures['worst']:.0f} B/s for the worst grange in its worst minute, "
                            f"{figures['mean']:.0f} B/s on average")

    def test_partition_and_rejoin(self):
        """Two halves cut off from each other past EXPIRE_SECONDS, then
        rejoined. The full picture is every other grange in every list, and on
        every grange every statement that stood on any grange when the path
        healed: the changes of both sides, and the refreshes signed meanwhile."""
        sim = self.build(seed=13)
        nodes = list(sim.nodes.values())
        worst, rounds = 0.0, 0
        while sim.now + 600 <= HOUR:
            order = sim.rng.sample(nodes, N)
            a, b = order[: N // 2], order[N // 2:]
            sim.cut(a, b)
            sim.run_for(1)                   # what was on its way across when the path went has arrived
            changed = [sim.change(sim.rng.choice(a)), sim.change(sim.rng.choice(b))]     # one on each side
            sim.run_for(119)                 # past EXPIRE_SECONDS: each half expired the other
            for half in (a, b):
                for n in half:
                    self.assertEqual(n.listed(), {m.gid for m in half if m is not n})
                    self.assertEqual(len(n.board()), N)      # a statement stands until it expires (R6.4)
            self.assertFalse(any(n.holds(changed[0][0], changed[0][1:3]) for n in b))
            self.assertFalse(any(n.holds(changed[1][0], changed[1][1:3]) for n in a))
            healed = sim.now
            newest = {n.lead.id: n.store.statement(GROUP, n.lead.id).version() for n in nodes}
            behind = sum(1 for lead, version in newest.items() for n in nodes if not n.holds(lead, version))
            self.assertGreater(behind, 1000)                 # about twenty refreshes on each side did not cross
            sim.heal()
            done = None
            while sim.now < healed + sim.cfg.discovery_s + 15:
                sim.run_for(1)
                if all(len(n.listed()) == N - 1 for n in nodes) and all(
                        n.holds(lead, version) for lead, version in newest.items() for n in nodes):
                    done = sim.now - healed
                    break
            self.assertIsNotNone(done, "the halves did not converge within DISCOVERY_SECONDS plus 15")
            self.assertTrue(all(n.holds(ch[0], ch[1:3]) for ch in changed for n in nodes))
            worst = max(worst, done)
            rounds += 1
            sim.run_for(600 - 120 - done)
            self.assertEqual({len(n.board()) for n in nodes}, {N})
        sim.run_until(HOUR)
        self.assertEqual(rounds, 5)
        self.assertEqual(({len(n.listed()) for n in nodes}, {len(n.board()) for n in nodes}), ({N - 1}, {N}))
        self.report("partition and rejoin", sim, f"{rounds} partitions, worst rejoin {worst:.0f} s")

    def test_return_and_fresh_start(self):
        sim = self.build(seed=14)
        worst_back = worst_full = worst_fresh = 0.0
        paused = set()
        rounds = 0
        while sim.now + 300 <= HOUR:
            node = sim.rng.choice(sim.up_nodes())
            paused.add(node.gid)
            sim.pause(node)
            sim.run_for(90)                  # silent past EXPIRE_SECONDS
            others = [n for n in sim.up_nodes() if n is not node]
            self.assertTrue(all(node.gid not in n.listed() for n in others))
            leads = {n.lead.id for n in sim.nodes.values()}
            t0 = sim.now
            sim.unpause(node)
            full = back = None
            while sim.now < t0 + 10:
                sim.run_for(0.25)
                if full is None and node.listed() == {n.gid for n in others} and node.board() == leads:
                    full = sim.now - t0
                if back is None and all(node.gid in n.listed() for n in others):
                    back = sim.now - t0
                if full is not None and back is not None:
                    break
            self.assertIsNotNone(full, "the returning grange did not regain the full picture within 10 s")
            self.assertIsNotNone(back, "the returning grange is not back in every list within 10 s")
            worst_back, worst_full = max(worst_back, back), max(worst_full, full)

            fresh = sim.add()                # a freshly started grange, with a lead agent of its own
            t1 = sim.now
            want_listed = {n.gid for n in sim.up_nodes() if n is not fresh}
            want_board = leads | {fresh.lead.id}
            got = None
            while sim.now < t1 + 10:
                sim.run_for(0.25)
                if fresh.listed() == want_listed and fresh.board() == want_board:
                    got = sim.now - t1
                    break
            self.assertIsNotNone(got, "the fresh start did not have the full picture within 10 s")
            worst_fresh = max(worst_fresh, got)
            rounds += 1
            sim.run_for(200)
            self.assertTrue(all(fresh.lead.id in n.board() for n in sim.up_nodes()))
            self.assertTrue(all(fresh.gid in n.listed() for n in sim.up_nodes() if n is not fresh))
        sim.run_until(HOUR)
        steady = [n for n in sim.up_nodes() if n.gid not in paused]     # the paused ones were meant to expire
        self.assertEqual(sim.false_expiries(steady), [])
        self.assertEqual({len(n.board()) for n in sim.up_nodes()}, {N + rounds})
        self.report("return and fresh start", sim, f"{rounds} rounds, worst full picture {worst_full:.2f} s, back "
                    f"in every list {worst_back:.2f} s, fresh start {worst_fresh:.2f} s")

    def test_duplicate_id(self):
        """Two granges configured with one id (R4.8). A flood is a new
        incarnation of the shared id spreading across the mesh. No board is
        wrong in the meantime: what a board shows comes from lead agents'
        statements, and either grange carries those (4.3 step 8)."""
        sim = self.build(seed=15)
        nodes = list(sim.nodes.values())
        original = nodes[17]
        gid = original.gid
        others = [n for n in nodes if n is not original]
        floods = defaultdict(list)                           # incarnation of the shared id -> when a grange took it

        def note(ev):
            if ev.kind == GRANGE and ev.grange == gid:
                floods[ev.entry.incarnation].append(sim.now)
        for n in others:
            n.store.subscribe(note)
        started = sim.now
        sim.agents_per = None                                # a copied .env, and no second lead agent of that id
        dup = sim.add(gid=gid, wall_offset=30.0)             # its clock reads later
        sim.agents_per = 10
        line = Timeline(sim)
        leads = {n.lead.id for n in nodes}
        missing = self.watch_boards(sim, line, started + 10, HOUR, 60, lambda: nodes + [dup], lambda: leads)
        results = self.changes(sim, line, started, HOUR, 300, lambda: nodes)
        through = []
        line.at(started + 900, lambda: through.append(sim.change(original)))     # put to the flagged or the listed
        line.run_until(HOUR)
        corrections = original.store.corrections + dup.store.corrections
        flags = [original.store.duplicate_id, dup.store.duplicate_id]
        with self.subTest("a bounded number of corrections, and one of the two is flagged"):
            self.assertGreaterEqual(corrections, 1)
            self.assertLessEqual(corrections, 3)
            self.assertEqual(sorted(flags), [False, True])
        winner = dup if flags[1] is False else original
        with self.subTest("the mesh settles on one of them"):
            held = {n.store.incarnation_of(GROUP, gid) for n in others}
            self.assertEqual(held, {winner.store.incarnation})
            self.assertEqual(sim.false_expiries(others), [])
        with self.subTest("a bounded number of floods"):
            self.assertLessEqual(len(floods), corrections + 1)                   # the duplicate's start, and one each
            self.assertLessEqual(max(max(times) for times in floods.values()), started + 60)
        with self.subTest("no board is wrong in the meantime"):
            self.assertEqual(missing, [])
            self.assert_converged(results)
            self.assertIsNotNone(sim.convergence(through[0], nodes + [dup]))
            self.assertLessEqual(sim.convergence(through[0], nodes + [dup]), 5.0)
        settled = max(max(times) for times in floods.values()) - started
        self.report("duplicate id", sim, f"{corrections} corrections, {len(floods)} floods, settled within "
                    f"{settled:.0f} s on the grange with the {'later' if winner is dup else 'earlier'} clock")


if __name__ == "__main__":
    unittest.main()
