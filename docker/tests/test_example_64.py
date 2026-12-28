"""Replay of the nine examples at the end of requirements 6.4, peer discovery
and topology.

A team of twelve at 100.64.0.1 to 100.64.0.12, Don (djp3) at .5 and Alice at
.6; Carol joins at .13. Defaults apply: FANOUT 5, discovery every 30 seconds,
repair every 3 seconds, expiry at 60 seconds. Each grange is the real Store,
gossip core, gossip handler, and ticker in the simulation harness, with a lead
agent beside it whose statements are really signed.

A list of granges is `node.listed()`, the other granges this one holds an
entry for; a board is `node.board()`, the lead agents it holds a statement of.
A claim this replay contradicts is to be corrected in the requirements or in
the code, not here.
"""
from __future__ import annotations

import unittest

from grange.api_gossip import GossipApp
from grange.gossip import choose_neighbours
from grange.model import encode_json

from keysupport import needs_openssl
from sim.harness import GROUP, WALL0, Sim

NAMES = {1: "bob", 2: "erin", 3: "gus", 4: "hana", 5: "djp3", 6: "alice", 7: "ivan", 8: "judy",
         9: "ken", 10: "lena", 11: "mia", 12: "noor"}
DON, ALICE, CAROL = 5, 6, 13


def ip(i: int) -> str:
    return f"100.64.0.{i}:7789"


def last_octet(addr: str) -> int:
    return int(addr.rpartition(":")[0].rpartition(".")[2])


def franks_place() -> int:
    """Example 5 has Don pushing to Frank, so Frank is one of Don's four
    ranked neighbours, in the twelve and in the thirteen. The requirements
    give no address for him in 6.4; .9 is taken when it will do, since 5.5
    puts him there."""
    twelve = set(choose_neighbours("djp3", ip(DON), [ip(i) for i in range(1, 13) if i != DON], 5)[1:])
    thirteen = set(choose_neighbours("djp3", ip(DON), [ip(i) for i in range(1, 14) if i != DON], 5)[1:])
    both = sorted(last_octet(a) for a in twelve & thirteen if last_octet(a) != CAROL)
    return 9 if 9 in both else both[0]


def team(hint_lag: float = 180.0, **cfg):
    """The twelve, settled: every one started, and past its first discovery
    refresh. Returns the simulation and its granges by id."""
    names = dict(NAMES)
    frank = franks_place()
    names[9], names[frank] = names[frank], "frank"
    sim = Sim(0, hint_lag=hint_lag, **cfg)
    for i in range(1, 13):
        sim.add(names[i], ip(i), start=False)
    for i in range(1, 13):
        sim.start(sim.nodes[ip(i)])
    sim.run_for(35)
    return sim, {n.gid: n for n in sim.nodes.values()}


def view(node, addr: str) -> dict:
    """What `node` shows of one discovered address in /v1/mesh."""
    return {p["address"]: p for p in node.core.mesh_view(GROUP)["peers"]}[addr]


def sent_by(sim, node, since: float = 0.0, to=None) -> list:
    """(time, to, kind, ok) of every request `node` sent from `since` on."""
    return [(t, dst, kind, ok) for (t, src, dst, kind, ok) in sim.attempts
            if src == node.addr and t >= since and (to is None or dst == to)]


@needs_openssl
class TheTwelveTest(unittest.TestCase):
    """The team the examples start from."""

    def test_every_grange_lists_the_other_eleven_and_every_board_has_twelve_lead_agents(self):
        sim, g = team()
        self.assertEqual(len(g), 12)
        for n in g.values():
            self.assertEqual(len(n.listed()), 11, n.gid)
            self.assertEqual(len(n.board()), 12, n.gid)
            self.assertEqual(len(n.core.neighbours(GROUP)), 5, n.gid)          # FANOUT 5


@needs_openssl
class Example1CarolJoinsTest(unittest.TestCase):
    """Example 1: a new teammate joins."""

    def setUp(self):
        self.sim, self.g = team()
        self.before = {n.gid: n.core.neighbours(GROUP) for n in self.sim.nodes.values()}
        self.joined = self.sim.now
        self.carol = self.sim.add("carol", ip(CAROL))

    def test_she_discovers_the_twelve_and_repairs_with_five_of_them_in_parallel(self):
        self.assertEqual(len(self.carol.core.discovered), 12)
        self.sim.run_for(0.5)
        first = sent_by(self.sim, self.carol, self.joined)
        self.assertEqual([kind for _, _, kind, _ in first if kind == "repair"], ["repair"] * 5)
        self.assertEqual({t for t, _, kind, _ in first if kind == "repair"}, {self.joined})   # in parallel
        self.assertEqual(len({dst for _, dst, kind, _ in first if kind == "repair"}), 5)

    def test_she_has_the_full_board_within_a_few_seconds(self):
        self.sim.run_for(3)
        self.assertEqual(len(self.carol.listed()), 12)
        self.assertEqual(len(self.carol.board()), 13)                         # the twelve, and her own lead agent

    def test_within_thirty_seconds_every_grange_discovers_her_online_and_she_is_live_everywhere(self):
        self.sim.run_for(30)
        unbound = []
        for n in self.g.values():
            self.assertIs(n.core.discovered.get(self.carol.addr), True, n.gid)
            self.assertIn(self.carol.addr, n.core.live(GROUP), n.gid)
            self.assertIn("carol", n.listed(), n.gid)
            if view(n, self.carol.addr)["id"] is None:
                unbound.append(n.gid)
        # Nobody edited anything; and on a grange that has not yet exchanged with her address,
        # the online hint alone makes that address live (case b).
        self.assertTrue(unbound)
        for gid in unbound:
            self.assertEqual(view(self.g[gid], self.carol.addr)["hint"], True)

    def test_she_becomes_the_successor_of_12_and_displaces_at_most_one_neighbour_anywhere(self):
        self.sim.run_for(31)
        self.assertEqual(self.sim.nodes[ip(12)].core.neighbours(GROUP)[0], self.carol.addr)
        displaced = 0
        for gid, old in self.before.items():
            new = self.g[gid].core.neighbours(GROUP)
            self.assertEqual(len(new), 5, gid)
            gone = set(old) - set(new)
            if self.carol.addr in new:
                self.assertEqual(len(gone), 1, gid)                          # she displaces exactly one
                self.assertEqual(set(new) - set(old), {self.carol.addr}, gid)
                displaced += 1
            else:
                self.assertEqual(new, old, gid)                              # the rest keep theirs
        self.assertGreaterEqual(displaced, 1)                                # at the least on 100.64.0.12

    def test_the_team_is_now_thirteen(self):
        self.sim.run_for(31)
        for n in self.sim.nodes.values():
            self.assertEqual(len(n.listed()), 12, n.gid)
            self.assertEqual(len(n.board()), 13, n.gid)


@needs_openssl
class Example2BindingTest(unittest.TestCase):
    """Example 2: binding an address to a name (R6.19)."""

    def setUp(self):
        self.sim, self.g = team()
        self.don = self.g["djp3"]

    def test_the_answer_to_a_repair_binds_the_address_to_carol(self):
        carol = self.sim.add("carol", ip(CAROL), start=False)                # there, and not yet talking
        self.sim.hostnames[carol.addr] = "grange-carol"
        self.don.core.refresh_discovery()
        self.assertIsNone(view(self.don, carol.addr)["id"])                  # nothing has bound it yet
        self.don.core.repair(carol.addr, GROUP)                              # Don's grange first talks to .13
        self.sim.run_for(0.2)
        self.assertEqual(view(self.don, carol.addr)["id"], "carol")
        self.assertIn("carol", self.don.listed())                            # and carol is the id of her entry
        self.assertEqual([m for _, m in self.don.logs if "grange-carol" in m], [])   # the hostname agrees

    def test_the_latest_successful_exchange_decides_in_either_direction(self):
        bob = self.g["bob"]
        self.assertEqual(view(self.don, bob.addr)["id"], "bob")
        bob.gid = "robert"                                                   # another grange at Bob's address
        self.sim.restart(bob)
        self.sim.run_for(40)
        for n in self.g.values():
            if n is not bob and view(n, bob.addr)["last_ok_age_s"] is not None:
                self.assertEqual(view(n, bob.addr)["id"], "robert", n.gid)
        self.assertEqual(view(self.don, bob.addr)["id"], "robert")
        said = [m for _, m in self.don.logs if "robert" in m and bob.addr in m]
        self.assertEqual(len(said), 1, said)                                 # a binding that changes is logged once

    def test_a_sidecar_renamed_grange_robert_is_logged_once_and_bob_it_stays(self):
        bob = self.g["bob"]
        self.sim.hostnames[bob.addr] = "grange-robert"
        self.sim.run_for(120)
        self.assertEqual(view(self.don, bob.addr)["id"], "bob")              # what his messages say
        self.assertEqual(view(self.don, bob.addr)["hostname"], "grange-robert")
        self.assertIn("bob", self.don.listed())
        said = [m for _, m in self.don.logs if "robert" in m]
        self.assertEqual(len(said), 1, said)                                 # the disagreement, once


class Example3DonsNeighboursTest(unittest.TestCase):
    """Example 3: how Don's neighbours are chosen (R6.10)."""

    def setUp(self):
        self.live = [ip(i) for i in range(1, 13) if i != DON]
        self.nbrs = choose_neighbours("djp3", ip(DON), self.live, 5)

    def test_alice_is_his_successor_and_he_has_four_more(self):
        self.assertEqual(self.nbrs[0], ip(ALICE))
        self.assertEqual(len(self.nbrs), 5)
        self.assertEqual(len(set(self.nbrs)), 5)
        self.assertNotIn(ip(DON), self.nbrs)

    def test_every_successor_edge_together_makes_one_ring(self):
        everyone = [ip(i) for i in range(1, 13)]
        ids = {ip(i): NAMES[i] for i in range(1, 13)}
        cur, seen = ip(DON), []
        for _ in everyone:
            seen.append(cur)
            cur = choose_neighbours(ids[cur], cur, [a for a in everyone if a != cur], 5)[0]
        self.assertEqual(sorted(seen), sorted(everyone))                     # nobody is unreachable
        self.assertEqual(cur, ip(DON))

    def test_alice_ranks_the_same_addresses_differently(self):
        hers = choose_neighbours("alice", ip(ALICE), [ip(i) for i in range(1, 13) if i != ALICE], 5)
        self.assertNotEqual(set(self.nbrs[1:]), set(hers[1:]))
        every = {NAMES[i]: frozenset(choose_neighbours(NAMES[i], ip(i), [ip(j) for j in range(1, 13) if j != i], 5))
                 for i in range(1, 13)}
        self.assertGreater(len(set(every.values())), 6)                      # not the same few machines

    def test_the_choice_is_the_same_tomorrow(self):
        self.assertEqual(choose_neighbours("djp3", ip(DON), list(reversed(self.live)), 5), self.nbrs)
        self.assertEqual(choose_neighbours("djp3", ip(DON), self.live, 5), self.nbrs)

    def test_one_of_his_four_leaves_and_the_fifth_ranked_moves_up(self):
        for frank in self.nbrs[1:]:
            after = choose_neighbours("djp3", ip(DON), [a for a in self.live if a != frank], 5)
            self.assertEqual(after[0], ip(ALICE))
            self.assertEqual([a for a in self.nbrs if a != frank], after[:4])    # the other three stay, in place
            self.assertNotIn(after[4], self.nbrs)                            # and one address moves up

    def test_his_successor_leaves_and_the_next_address_in_order_takes_over(self):
        after = choose_neighbours("djp3", ip(DON), [a for a in self.live if a != ip(ALICE)], 5)
        self.assertEqual(after[0], ip(7))

    def test_in_the_running_team(self):
        sim, g = team()
        self.assertEqual(g["djp3"].core.neighbours(GROUP), self.nbrs)
        frank = g["frank"]
        self.assertIn(frank.addr, self.nbrs[1:])
        sim.kill(frank)
        sim.change(g["djp3"])                                                # a push to him fails
        sim.run_for(1.5)
        after = g["djp3"].core.neighbours(GROUP)
        self.assertEqual([a for a in self.nbrs if a != frank.addr], after[:4])
        self.assertEqual(len(after), 5)


@needs_openssl
class Example4RepairsTest(unittest.TestCase):
    """Example 4: who gets the repairs (R6.10, R6.13): one peer at random
    from the twelve live ones, his five neighbours among them."""

    def setUp(self):
        self.sim, self.g = team()
        self.sim.add("carol", ip(CAROL))
        self.sim.run_for(35)
        self.don = self.g["djp3"]

    def test_twelve_are_live_and_five_of_them_are_his_neighbours(self):
        live, nbrs = set(self.don.core.live(GROUP)), set(self.don.core.neighbours(GROUP))
        self.assertEqual((len(live), len(nbrs), len(live & nbrs)), (12, 5, 5))

    def test_one_repair_every_three_seconds_to_one_of_the_twelve(self):
        live, nbrs = set(self.don.core.live(GROUP)), set(self.don.core.neighbours(GROUP))
        since = self.sim.now
        self.sim.run_for(1800)
        repairs = [(t, dst) for t, dst, kind, _ in sent_by(self.sim, self.don, since) if kind == "repair"]
        self.assertEqual(len(repairs), 600)                                  # every 3 seconds
        gaps = {round(b[0] - a[0], 6) for a, b in zip(repairs, repairs[1:])}
        self.assertEqual(gaps, {3.0})
        self.assertEqual({dst for _, dst in repairs}, live)                  # all twelve,
        counts = {a: sum(1 for _, dst in repairs if dst == a) for a in live}
        self.assertGreater(min(counts.values()), 25)                         # at random: about 50 each,
        self.assertLess(max(counts.values()), 80)
        to_neighbours = sum(counts[a] for a in nbrs)                         # a neighbour as much as anyone else
        self.assertTrue(190 < to_neighbours < 310, to_neighbours)

    def test_repairs_carry_his_heartbeats_to_everyone(self):
        counter = self.don.store.counter
        self.sim.run_for(60)
        self.assertEqual(self.don.store.counter, counter + 6)
        for n in self.sim.nodes.values():
            if n is not self.don:
                held = n.store.mesh_view(GROUP)["entries"]["djp3"]
                self.assertGreaterEqual(held["counter"], counter + 4, n.gid)
                self.assertLess(held["seen_age_s"], 25, n.gid)

    def test_pushes_carry_a_change_to_the_five_neighbours(self):
        nbrs = set(self.don.core.neighbours(GROUP))
        since = self.sim.now
        self.sim.change(self.don)
        self.sim.run_for(1)
        pushes = [dst for t, dst, kind, _ in sent_by(self.sim, self.don, since) if kind == "push" and t == since]
        self.assertEqual(sorted(pushes), sorted(nbrs))


@needs_openssl
class Example5LaptopClosesTest(unittest.TestCase):
    """Example 5: a laptop closes; the control server reports it online a few
    minutes more. Frank is one of Don's four, so what Don sends him is a push, and Don
    has something to push every few seconds here: his lead agent's agents keep
    changing."""

    @classmethod
    def setUpClass(cls):
        cls.sim, cls.g = team(hint_lag=180)
        sim = cls.sim
        sim.add("carol", ip(CAROL))
        sim.run_for(35)
        cls.don, cls.frank = cls.g["djp3"], cls.g["frank"]
        cls.was_neighbour = cls.frank.addr in cls.don.core.neighbours(GROUP)
        expires = cls.don.store.statement(GROUP, cls.frank.lead.id).expires_at / 1000.0 - WALL0
        cls.t0 = sim.now
        sim.kill(cls.frank)                                                  # 17:30: Frank shuts his lid
        sim.change(cls.don)                                                  # Don's next push to him
        sim.run_for(1.01)
        cls.after_one_second = {
            "attempts": sent_by(sim, cls.don, cls.t0, cls.frank.addr),
            "view": view(cls.don, cls.frank.addr),
            "live": cls.don.core.live(GROUP), "neighbours": cls.don.core.neighbours(GROUP)}
        cls.listed_at, cls.board_at, cls.roles = {}, {}, set()
        for at in range(8, 171, 7):                                          # the hint still says online
            sim.run_until(cls.t0 + at)
            cls.roles.add(view(cls.don, cls.frank.addr)["role"])
            sim.change(cls.don)
            if at in (43, 78):
                cls.listed_at[at] = {n.gid: "frank" in n.listed() for n in sim.up_nodes()}
                cls.board_at[at] = {n.gid: cls.frank.lead.id in n.board() for n in sim.up_nodes()}
        cls.while_hinted = sent_by(sim, cls.don, cls.t0 + 2, cls.frank.addr)
        sim.run_until(cls.t0 + 215)                                          # the control server has noticed
        cls.view_offline = view(cls.don, cls.frank.addr)
        cls.live_offline = cls.don.core.live(GROUP)
        cls.t1 = sim.now
        sim.run_until(cls.t0 + 335)
        cls.once_offline = sent_by(sim, cls.don, cls.t1, cls.frank.addr)
        cls.probes_offline = view(cls.don, cls.frank.addr)["sent"]["probe"] - cls.view_offline["sent"]["probe"]
        cls.expires_in = expires - sim.now
        sim.run_until(expires - 1)
        cls.on_boards_before = [cls.frank.lead.id in n.board() for n in sim.up_nodes()]
        sim.run_until(expires + 2)
        cls.on_boards_after = [cls.frank.lead.id in n.board() for n in sim.up_nodes()]

    def test_the_push_waits_one_second_gives_up_and_marks_the_address_failed(self):
        self.assertTrue(self.was_neighbour)
        self.assertEqual([(kind, ok) for _, _, kind, ok in self.after_one_second["attempts"]], [("push", False)])
        seen = self.after_one_second["view"]
        self.assertEqual((seen["failed"], seen["role"], seen["fails"], seen["last_error"], seen["last_fail_status"]),
                         (True, "outside", 1, "timeout", None))
        self.assertEqual(seen["last_fail_age_s"], 0.0)                       # it gave up after the one second
        self.assertNotIn(self.frank.addr, self.after_one_second["live"])
        self.assertNotIn(self.frank.addr, self.after_one_second["neighbours"])
        self.assertEqual(len(self.after_one_second["neighbours"]), 5)        # recomputed without it

    def test_at_most_one_wasted_second_per_thirty_while_it_is_still_hinted_online(self):
        self.assertEqual(self.roles, {"outside", "neighbour"})               # the mark clears, and he re-enters
        self.assertTrue(all(not ok for *_, ok in self.while_hinted))         # the next attempt fails again
        refreshes = [t for t in range(30, 600, 30) if self.t0 + 2 < t < self.t0 + 169]    # Don started at 0
        self.assertGreaterEqual(len(refreshes), 5)
        for refresh in refreshes:
            tries = [t for t, *_ in self.while_hinted if refresh <= t < refresh + 30]
            self.assertTrue(tries, refresh)                                  # he re-entered, and was tried again,
            self.assertLessEqual(max(tries) - min(tries), 1.0, tries)        # until the mark, one second on
        self.assertEqual([t for t, *_ in self.while_hinted if t < refreshes[0]], [])     # marked: not tried

    def test_his_entry_expires_after_sixty_seconds_and_the_granges_drop_him(self):
        """Sixty seconds from his last heartbeat, which was up to ten before the lid closed."""
        self.assertTrue(all(self.listed_at[43].values()), self.listed_at[43])
        self.assertFalse(any(self.listed_at[78].values()), self.listed_at[78])

    def test_his_lead_agents_agents_leave_the_boards_when_its_statement_expires(self):
        self.assertTrue(all(self.board_at[78].values()), self.board_at[78])  # R6.4: no board changes for that
        self.assertGreater(self.expires_in, 60)
        self.assertTrue(all(self.on_boards_before))
        self.assertFalse(any(self.on_boards_after))                          # R4.20

    def test_once_the_hint_turns_offline_only_the_probe_tries_him_every_thirty_seconds(self):
        self.assertEqual((self.view_offline["hint"], self.view_offline["role"]), (False, "outside"))
        self.assertNotIn(self.frank.addr, self.live_offline)
        self.assertEqual(len(self.once_offline), self.probes_offline)        # nothing but probes
        self.assertEqual(self.probes_offline, 4)                             # 120 seconds, one in every 30
        self.assertTrue(all(not ok for *_, ok in self.once_offline))


@needs_openssl
class Example6SplitTest(unittest.TestCase):
    """Example 6: the team splits in two, while both halves reach the control server."""

    def split(self, one_half_loses_its_hints: bool = False):
        sim, g = team()
        sim.kill(g["frank"])                                                 # Frank's laptop is still closed
        g["carol"] = sim.add("carol", ip(CAROL))
        sim.run_for(240)                                                     # Frank expired, his hint offline
        running = [n for n in sim.nodes.values() if n.gid != "frank"]
        self.assertEqual(len(running), 12)                                   # twelve granges are running
        for n in running:
            self.assertEqual(len(n.listed()), 11, n.gid)
        office, home = running[:6], running[6:]
        cut_at = sim.now
        sim.cut(office, home)
        if one_half_loses_its_hints:
            for n in home:
                n.hints_withheld = True
        changed = sim.change(office[0])                                      # a change the far half cannot see
        sim.run_for(80)
        for half in (office, home):
            for n in half:
                self.assertEqual(n.listed(), {m.gid for m in half if m is not n}, n.gid)    # six granges in all
                # Each half's boards keep the other half's lead agents: a statement stands until it expires.
                self.assertEqual(len(n.board() - {"lead-frank"}), 12, n.gid)
        self.assertTrue(all(n.holds(changed[0], changed[1:3]) for n in office))
        self.assertFalse(any(n.holds(changed[0], changed[1:3]) for n in home))
        return sim, office, home, cut_at, changed

    def heal(self, sim, running, changed) -> float:
        healed = sim.now
        sim.heal()
        while sim.now < healed + 45:
            sim.run_for(0.5)
            if all(len(n.listed()) == 11 and n.holds(changed[0], changed[1:3]) for n in running):
                return sim.now - healed
        self.fail("the halves did not have the full picture within 30 plus 15 seconds")

    def test_each_half_expires_the_other_and_the_hints_keep_the_far_half_being_tried(self):
        sim, office, home, cut_at, changed = self.split()
        don = office[0]
        far = {n.addr for n in home}
        tries = [(t, dst, ok) for t, dst, kind, ok in sent_by(sim, don, cut_at + 1) if dst in far]
        self.assertTrue(tries)                                               # far addresses stay in the live set,
        self.assertTrue(all(not ok for *_, ok in tries))                     # fail, and get marked,
        refreshes = {int((t - don.core.discovery_at) // 30) for t, _, _ in tries}
        self.assertGreaterEqual(len(refreshes), 2)                           # and re-enter at each refresh
        took = self.heal(sim, office + home, changed)
        self.assertLessEqual(took, 45)

    def test_one_half_whose_hints_went_stale_is_found_by_the_probe(self):
        sim, office, home, cut_at, changed = self.split(one_half_loses_its_hints=True)
        for n in home:
            self.assertEqual([p["hint"] for p in n.core.mesh_view(GROUP)["peers"]], [False] * 12, n.gid)
        took = self.heal(sim, office + home, changed)
        self.assertLessEqual(took, 45)


@needs_openssl
class Example7CutOffTest(unittest.TestCase):
    """Example 7: Don's network drops for ten minutes."""

    @classmethod
    def setUpClass(cls):
        cls.sim, cls.g = sim, g = team()
        cls.don = don = g["djp3"]
        cls.others = [n for n in sim.nodes.values() if n is not don]
        cls.t0 = sim.now
        sim.cut([don], cls.others)
        sim.run_for(75)
        cls.listed_cut_off = set(don.listed())
        cls.board_cut_off = set(don.board())
        mark = sim.now
        cls.changed = sim.change(cls.others[0])                              # something he misses meanwhile
        sim.run_until(cls.t0 + 600)
        sim.run_for(1.5)                                                     # the last attempts time out
        cls.tries = [a for a in sent_by(sim, don, mark) if a[0] < cls.t0 + 600]
        cls.span = cls.t0 + 600 - mark
        cls.back = None
        cls.healed = sim.now
        sim.heal()
        while sim.now < cls.healed + 10:
            sim.run_for(0.25)
            if (len(don.listed()) == 11 and don.holds(cls.changed[0], cls.changed[1:3])
                    and all(don.gid in n.listed() for n in cls.others)):
                cls.back = sim.now - cls.healed
                break

    def test_every_attempt_fails_and_everyone_in_his_list_expires(self):
        self.assertEqual(self.listed_cut_off, set())
        self.assertTrue(self.tries)
        self.assertTrue(all(not ok for *_, ok in self.tries))

    def test_no_board_changes_for_that(self):
        self.assertEqual(len(self.board_cut_off), 12)                        # R6.4: statements stand

    def test_one_attempt_goes_out_every_three_seconds_either_way(self):
        repairs = [t for t, _, kind, _ in self.tries if kind == "repair"]    # a probe is a repair attempt too
        self.assertAlmostEqual(len(repairs) / self.span, 1 / 3, delta=0.07)
        gaps = [round(b - a, 6) for a, b in zip(repairs, repairs[1:])]
        self.assertLessEqual(max(gaps), 3.0)

    def test_his_list_and_his_board_refill_within_a_few_seconds_of_the_network_returning(self):
        self.assertIsNotNone(self.back)
        self.assertLessEqual(self.back, 5)
        self.assertEqual(len(self.don.listed()), 11)                         # the eleven others still running
        self.assertEqual(len(self.don.board()), 12)


@needs_openssl
class Example8NotAGrangeTest(unittest.TestCase):
    """Example 8: a device that is not a grange. No grange discovers it, since
    discovery keeps tagged devices only (test_discovery.py); the ACL is
    the control server's. What is left for the harness is the identity check (R5.13)."""

    def test_the_identity_check_refuses_its_exchange_and_nothing_is_merged(self):
        sim, g = team()
        don = g["djp3"]
        stranger = sim.add("zed", "100.64.0.40:7789", start=False)
        del sim.nodes[stranger.addr]                                         # in no tagged peer list
        don.core.refresh_discovery()
        self.assertNotIn(stranger.addr, don.core.discovered)
        don.app = GossipApp(don.store, don.core, None, don.cfg, allow_source=lambda source: True,
                            identity=lambda source: source != stranger.ip, log=don.logline)
        before = (set(don.listed()), don.store.cursor)
        status, body = don.app.handle(stranger.ip, encode_json(stranger.store.repair_request(GROUP).to_json()))
        self.assertEqual(status, 403)
        self.assertEqual((set(don.listed()), don.store.cursor), before)
        (refusal,) = don.app.refusals("default")
        self.assertEqual((refusal["source"], refusal["address"], refusal["kind"], refusal["status"]),
                         (stranger.ip, None, "identity", 403))
        sim.run_for(40)
        self.assertEqual(len(don.listed()), 11)                              # and the team gossips on
        self.assertTrue(all("zed" not in n.listed() for n in g.values()))


@needs_openssl
class Example9PlainModeTest(unittest.TestCase):
    """Example 9: local testing without a tailnet. Every listed address counts
    as online, so the hint never turns offline."""

    def test_a_killed_container_fails_is_marked_re_enters_and_expires(self):
        sim, g = team(hint_lag=10 ** 9)
        don, dead = g["djp3"], g["noor"]
        t0 = sim.now
        sim.kill(dead)
        marked = re_entered = 0
        was_failed = False
        listed_at = {}
        while sim.now < t0 + 600:
            sim.run_for(0.5)
            seen = view(don, dead.addr)
            self.assertIs(seen["hint"], True)                                # every listed address counts as online
            self.assertEqual(seen["failed"], dead.addr not in don.core.live(GROUP))
            marked += seen["failed"] and not was_failed                      # fails, and is marked;
            re_entered += was_failed and not seen["failed"]                  # re-enters at the next refresh;
            was_failed = seen["failed"]
            listed_at[round(sim.now - t0, 1)] = {n.gid for n in sim.up_nodes() if dead.gid in n.listed()}
        self.assertEqual(len(listed_at[43.0]), 11)                           # not yet expired
        self.assertEqual(listed_at[78.0], set())                             # its entry expires after 60 seconds
        self.assertEqual(listed_at[600.0], set())
        tries = sent_by(sim, don, t0, dead.addr)
        self.assertTrue(all(not ok for *_, ok in tries))                     # fails again,
        self.assertGreaterEqual(marked, 8)                                   # in most of the twenty refreshes,
        self.assertGreaterEqual(re_entered, marked - 1)
        by_refresh = {}
        for t, *_ in tries:
            by_refresh.setdefault(int(t // 30), []).append(t)
        for times in by_refresh.values():
            self.assertLessEqual(max(times) - min(times), 1.0, times)        # and costs one second each time
        self.assertEqual(view(don, dead.addr)["sent"]["probe"], 0)           # by the live set, not by the probe


if __name__ == "__main__":
    unittest.main()
