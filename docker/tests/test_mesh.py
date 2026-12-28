"""Small meshes, end to end, in the simulation harness: every grange is the
real Store, gossip core, gossip handler, and ticker, and every key entry and
statement is really signed.

  R6.14  a statement put to one grange is on every board within 5 seconds
  R5.3, R5.40  a refresh reaches every grange by repair, and no cursor moves
  R3.12  a lead agent has no grange of its own
  R4.14  a key entry with a higher serial takes the old statement off every board
  R4.24  a read-only agent's entry, and its removal, reach every grange, and no board changes
  R5.1, R5.41  a forged statement is refused and reaches no board
  R4.20  a lead agent that stops signing leaves every board when its statement expires
  R6.4   a killed grange leaves every list, and no board changes for that
  R5.31  a restarted grange has every key entry and statement back by repair
  R6.5, R6.7, R6.22  leaving, a restart, and a resume
  R5.39  a second group stays with the granges that carry it

Times are simulated seconds. The scenarios are those of R10.2, which the
plain-network test runs over real sockets, and of 4.6 and 6.4.
"""
from __future__ import annotations

import unittest
from typing import Optional

from grange import keys
from grange.config import PROTO
from grange.model import GossipMessage, encode_json
from grange.state import Refusal

from keysupport import Lead, Reader, Signer, agent, needs_openssl
from sim.harness import GROUP, WALL0, Sim

STAGING = "staging"
TWO_AGENTS = (agent("acme-web-pr-98 fix tests", account="alice"),
              agent("acme-web-pr-102 review", "waiting", account="alice"))


def within(sim, seconds: float, done, step: float = 0.05) -> Optional[float]:
    """Simulated seconds until `done()` holds, or None when it does not
    within `seconds`."""
    start = sim.now
    while True:
        if done():
            return sim.now - start
        if sim.now >= start + seconds - 1e-9:
            return None
        sim.run_for(step)


def lead_on(node, lead: str, group: str = GROUP) -> Optional[dict]:
    """What one grange's board shows of a lead agent, or None."""
    for g in node.store.picture()["groups"]:
        if g["name"] == group:
            for entry in g["lead_agents"]:
                if entry["lead_agent"] == lead:
                    return entry
    return None


def sim_time(expires_at: int) -> float:
    """The simulated time at which a grange with a right clock reaches `expires_at`."""
    return expires_at / 1000.0 - WALL0


@needs_openssl
class OneLeadAgentTest(unittest.TestCase):
    """Eight granges with no lead agent beside them, and one lead agent,
    `alice-web`, that the test signs for (4.6)."""

    N, CFG = 8, {}

    def setUp(self):
        self.sim = Sim(self.N, agents=None, **self.CFG)
        self.sim.run_for(35)                                 # past everyone's first discovery refresh
        self.nodes = list(self.sim.nodes.values())
        for n in self.nodes:
            self.assertEqual(len(n.listed()), self.N - 1, n.gid)
        self.lead = Lead(self.sim.superuser, "alice-web")

    def cursors(self) -> list:
        return [n.store.cursor for n in self.nodes]

    def put_key(self, to=0, entry=None) -> None:
        self.nodes[to].store.put_key(entry or self.lead.entry)

    def everyone_remembers(self, entry) -> bool:
        """Every grange remembers this entry for its agent, among the agents of its kind (R4.24)."""
        return all(n.store.key_entry(GROUP, entry.agent_id, entry.kind) == entry for n in self.nodes)

    def sign(self, to=0, agents=TWO_AGENTS, seconds=300, serial=None):
        """The lead agent signs, and puts the statement to one grange."""
        stmt = self.lead.statement(self.nodes[to].store.now_ms() + seconds * 1000, agents, serial)
        self.nodes[to].store.put_statement(stmt)
        return stmt

    def everyone_holds(self, stmt) -> bool:
        return all(n.store.statement(GROUP, stmt.lead_agent) == stmt for n in self.nodes)

    def start_with_statement_12(self):
        self.put_key()
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(self.lead.entry)))
        stmt = self.sign(to=1, serial=12)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(stmt)))
        return stmt

    # ------------------------------------------------------------------ key entry
    def test_a_key_entry_put_to_one_grange_is_remembered_by_every_grange_within_5_seconds(self):
        """4.6 step 1, R6.23: and no board changes, since a lead agent with a
        key and no statement is on no board."""
        cursors = self.cursors()
        self.put_key(to=2)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(self.lead.entry)))
        self.assertEqual(self.cursors(), cursors)
        for n in self.nodes:
            self.assertEqual(n.board(), set())
            self.assertEqual(n.store.mesh_view(GROUP)["lead_agents"],
                             [{"lead_agent": "alice-web", "key_serial": 1,
                               "public_key_hash": self.lead.entry.public_key_hash(), "statement_serial": 0,
                               "expires_at": None, "agents": None}])

    # ------------------------------------------------------------------ statement
    def test_a_statement_put_to_one_grange_is_on_every_board_within_5_seconds(self):
        """R6.14, 4.6 step 2."""
        self.put_key()
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(self.lead.entry)))
        cursors = self.cursors()
        stmt = self.sign(to=3, serial=12)
        took = within(self.sim, 5, lambda: self.everyone_holds(stmt))
        self.assertIsNotNone(took)
        for n, before in zip(self.nodes, cursors):
            shown = lead_on(n, "alice-web")
            self.assertEqual((shown["key_serial"], shown["statement_serial"], shown["expires_at"]),
                             (1, 12, stmt.expires_at))
            self.assertEqual(shown["agents"], [a.to_json() for a in TWO_AGENTS])
            self.assertEqual(shown["key"], self.lead.entry.to_json())        # the entry it was checked against
            self.assertGreater(n.store.cursor, before)                       # R5.6: a change moves the cursor

    def test_a_changed_statement_is_on_every_board_within_5_seconds_again(self):
        """4.6 step 4: one agent finishes, and it is gone from every board."""
        self.start_with_statement_12()
        cursors = self.cursors()
        changed = self.sign(to=1, agents=TWO_AGENTS[:1])
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(changed)))
        for n, before in zip(self.nodes, cursors):
            self.assertEqual(lead_on(n, "alice-web")["agents"], [TWO_AGENTS[0].to_json()])
            self.assertGreater(n.store.cursor, before)

    def test_a_lead_agent_that_is_stopping_signs_an_empty_list_and_shows_with_no_agents(self):
        """R4.20: until that statement expires."""
        self.start_with_statement_12()
        last = self.sign(to=4, agents=(), seconds=30)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(last)))
        for n in self.nodes:
            self.assertEqual(lead_on(n, "alice-web")["agents"], [])
        self.sim.run_until(sim_time(last.expires_at) + 2)
        self.assertTrue(all(lead_on(n, "alice-web") is None for n in self.nodes))

    def test_a_refresh_reaches_every_grange_by_repair_and_moves_no_cursor(self):
        """R5.3, R5.40, 4.6 step 3: the same agents signed again, to stand for
        longer. Nothing is pushed for it."""
        first = self.start_with_statement_12()
        self.sim.run_for(3)
        cursors = self.cursors()
        sent = self.nodes[1].core.sent
        again = self.sign(to=1, seconds=400)
        self.assertEqual(again.statement_serial, 13)
        self.assertEqual(self.nodes[1].core.sent, sent)                      # nothing goes out for it at once
        self.assertFalse(self.everyone_holds(again))
        took = within(self.sim, 30, lambda: self.everyone_holds(again), step=0.5)
        self.assertIsNotNone(took, "a refresh did not reach every grange within ten repair ticks")
        self.assertEqual(self.cursors(), cursors)
        for n in self.nodes:
            shown = lead_on(n, "alice-web")
            self.assertEqual((shown["statement_serial"], shown["expires_at"]), (13, again.expires_at))
            self.assertGreater(shown["expires_at"], first.expires_at)

    def test_the_same_lead_agent_puts_its_next_statement_to_another_grange(self):
        """R3.12, 4.6 step 5: a lead agent has no grange of its own."""
        self.start_with_statement_12()
        fourteen = self.sign(to=1, agents=TWO_AGENTS[:1], serial=14)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(fourteen)))
        fifteen = self.sign(to=6, agents=TWO_AGENTS, serial=15)              # now from her desk
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(fifteen)))
        self.assertEqual(lead_on(self.nodes[1], "alice-web")["statement_serial"], 15)
        with self.assertRaises(Refusal) as refused:                          # 14 again, to the first grange
            self.nodes[1].store.put_statement(fourteen)
        self.assertEqual(refused.exception.status, 409)
        self.assertTrue(self.everyone_holds(fifteen))

    # -------------------------------------------------------------------- new key
    def test_a_new_key_entry_with_a_higher_serial_takes_the_old_statement_off_every_board(self):
        """R4.14, 4.6 step 8."""
        self.start_with_statement_12()
        first_entry = self.lead.entry
        late = self.lead.statement(self.nodes[0].store.now_ms() + 300_000, TWO_AGENTS, serial=99)   # the first key
        cursors = self.cursors()
        second_entry = self.lead.new_key()
        self.put_key(to=5, entry=second_entry)
        took = within(self.sim, 5, lambda: self.everyone_remembers(second_entry)
                      and all("alice-web" not in n.board() for n in self.nodes))
        self.assertIsNotNone(took)
        for n, before in zip(self.nodes, cursors):
            self.assertIsNone(n.store.statement(GROUP, "alice-web"))
            self.assertGreater(n.store.cursor, before)                       # R5.6: the drop moves the cursor
        # From then on a statement the first key signed is passed over, whatever its statement serial.
        with self.assertRaises(Refusal) as refused:
            self.nodes[3].store.put_statement(late)
        self.assertEqual(refused.exception.status, 409)
        push = GossipMessage(proto=PROTO, group=GROUP, sender="judy", granges={}, statements=(late,),
                             superuser_hash=self.nodes[3].cfg.superuser_hash(GROUP))
        self.assertEqual(self.nodes[3].app.handle("100.64.0.40", encode_json(push.to_json())), (204, None))
        with self.assertRaises(Refusal) as refused:                          # and the first entry, put again
            self.nodes[5].store.put_key(first_entry)
        self.assertEqual(refused.exception.status, 409)
        self.sim.run_for(5)
        self.assertTrue(all(n.board() == set() for n in self.nodes))
        # The lead agent signs with the new key: newer than anything the first key signed.
        fresh = self.sign(to=6)
        self.assertEqual((fresh.key_serial, fresh.statement_serial), (2, 1))
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(fresh)))

    # ------------------------------------------------------------ read-only agents
    def test_a_read_only_agents_entry_put_to_one_grange_is_remembered_by_every_grange_within_5_seconds(self):
        """R4.24, with its example, and R6.23: Don signs a key for Alice's
        frolic as `alice-frolic`, serial 1, and puts the entry to one grange.
        Every grange remembers it, `/v1/mesh` on each lists it under
        `read_only_agents`, and no board changes."""
        self.start_with_statement_12()
        reader = Reader(self.sim.superuser, "alice-frolic")
        boards = [n.store.picture(GROUP) for n in self.nodes]
        self.put_key(to=2, entry=reader.entry)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(reader.entry)))
        for n, before in zip(self.nodes, boards):
            self.assertEqual(n.store.picture(GROUP), before)                 # the cursor included
            view = n.store.mesh_view(GROUP)
            self.assertEqual(view["read_only_agents"],
                             [{"read_only_agent": "alice-frolic", "key_serial": 1,
                               "public_key_hash": reader.entry.public_key_hash()}])
            self.assertEqual([row["lead_agent"] for row in view["lead_agents"]], ["alice-web"])
            self.assertIsNone(n.store.key_entry(GROUP, "alice-frolic"))      # no lead agent of that id

    def test_a_newer_key_and_then_a_removal_of_a_read_only_agent_reach_every_grange_within_5_seconds(self):
        """R4.24, R4.14, R4.23: so a read-only agent can call any of them,
        and a removal reaches them all. Each is put to another grange than
        the last, and nothing on a board moves for any of them."""
        stmt = self.start_with_statement_12()
        reader = Reader(self.sim.superuser, "alice-frolic")
        first = reader.entry
        boards = [n.store.picture(GROUP) for n in self.nodes]
        self.put_key(to=0, entry=first)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(first)))
        second = reader.new_key()
        self.put_key(to=3, entry=second)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(second)))
        with self.assertRaises(Refusal) as refused:                          # the first entry, put again
            self.nodes[6].store.put_key(first)
        self.assertEqual((refused.exception.status, refused.exception.reason), (409, "key_serial_lower"))
        gone = reader.removal()
        self.nodes[5].store.remove_key(gone)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(gone)))
        for n, before in zip(self.nodes, boards):
            self.assertEqual(n.store.mesh_view(GROUP)["read_only_agents"],
                             [{"read_only_agent": "alice-frolic", "key_serial": 3, "public_key_hash": None}])
            self.assertEqual(n.store.picture(GROUP), before)
        self.assertTrue(self.everyone_holds(stmt))
        self.sim.run_for(10)                                                 # and it stays removed
        self.assertTrue(self.everyone_remembers(gone))

    def test_a_read_only_agent_with_the_id_of_a_lead_agent_takes_nothing_from_it(self):
        """R4.24: an id means one thing among lead agents and another among
        read-only agents. An entry and then a removal for the read-only agent
        `alice-web` cross the mesh, and the lead agent `alice-web` keeps its
        key and its place on every board."""
        stmt = self.start_with_statement_12()
        cursors = self.cursors()
        namesake = Reader(self.sim.superuser, "alice-web", key_serial=5)
        self.put_key(to=4, entry=namesake.entry)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(namesake.entry)))
        gone = namesake.removal()
        self.nodes[1].store.remove_key(gone)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(gone)))
        self.assertTrue(self.everyone_remembers(self.lead.entry))
        self.assertTrue(self.everyone_holds(stmt))
        self.assertEqual(self.cursors(), cursors)
        for n in self.nodes:
            self.assertEqual(lead_on(n, "alice-web")["key"], self.lead.entry.to_json())
            self.assertEqual(n.store.key_entry(GROUP, "alice-web", keys.READ_ONLY_AGENT), gone)
        following = self.sign(to=7, agents=TWO_AGENTS[:1])                   # and the lead agent goes on signing
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(following)))

    # -------------------------------------------------------------------- forgery
    def test_a_forged_statement_is_refused_and_reaches_no_board(self):
        """R5.1, R5.41, 4.6 steps 6 and 7: signed with a key that is not the lead agent's."""
        true = self.start_with_statement_12()
        cursors = self.cursors()
        crook = Signer()
        forged = crook.statement("alice-web", 16, self.nodes[0].store.now_ms() + 300_000, [agent("its own")])
        with self.assertRaises(Refusal) as refused:                          # put on the same machine
            self.nodes[2].store.put_statement(forged)
        self.assertEqual(refused.exception.status, 403)
        push = GossipMessage(proto=PROTO, group=GROUP, sender="judy", granges={}, statements=(forged,),
                             superuser_hash=self.nodes[2].cfg.superuser_hash(GROUP))
        status, body = self.nodes[2].app.handle("100.64.0.40", encode_json(push.to_json()))    # a tagged device
        self.assertEqual(status, 403)
        counted = [(r["source"], r["kind"], r["status"], r["count"]) for r in self.nodes[2].app.refusals("default")]
        self.assertEqual(counted, [("100.64.0.40", "statement", 403, 1)])
        self.sim.run_for(10)
        self.assertTrue(self.everyone_holds(true))
        self.assertEqual(self.cursors(), cursors)

    def test_a_statement_signed_with_another_lead_agents_key_is_refused(self):
        """4.6 step 7: under the id of `alice-web`, with the key of `bob-docs`."""
        true = self.start_with_statement_12()
        bob = Lead(self.sim.superuser, "bob-docs")
        self.put_key(to=0, entry=bob.entry)
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(bob.entry)))
        forged = bob.signer.statement("alice-web", 16, self.nodes[0].store.now_ms() + 300_000, [agent("x")])
        for n in (self.nodes[0], self.nodes[4]):
            with self.assertRaises(Refusal) as refused:
                n.store.put_statement(forged)
            self.assertEqual(refused.exception.status, 403)
        self.sim.run_for(5)
        self.assertTrue(self.everyone_holds(true))
        self.assertTrue(all(n.board() == {"alice-web"} for n in self.nodes))

    def test_an_old_true_statement_sent_again_is_passed_over(self):
        """4.6 step 6: it has only come late."""
        twelve = self.start_with_statement_12()
        thirteen = self.sign(to=1, agents=TWO_AGENTS[:1])
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_holds(thirteen)))
        cursors = self.cursors()
        push = GossipMessage(proto=PROTO, group=GROUP, sender="judy", granges={}, statements=(twelve,),
                             superuser_hash=self.nodes[2].cfg.superuser_hash(GROUP))
        self.assertEqual(self.nodes[2].app.handle("100.64.0.40", encode_json(push.to_json())), (204, None))
        self.assertEqual(self.nodes[2].app.refusals("default"), [])                   # no refusal and no count
        self.sim.run_for(5)
        self.assertTrue(self.everyone_holds(thirteen))
        self.assertEqual(self.cursors(), cursors)

    # -------------------------------------------------------------------- restart
    def test_a_restarted_grange_has_every_key_entry_and_statement_back_with_nobody_putting_them(self):
        """R5.31: its first repair lists no lead agent, so the answer brings
        all the other grange has, as a rule within a second."""
        statements = [self.start_with_statement_12()]
        for k, name in enumerate(("bob-docs", "carol-api")):
            lead = Lead(self.sim.superuser, name)
            self.nodes[k + 2].store.put_key(lead.entry)
            stmt = lead.statement(self.nodes[k + 2].store.now_ms() + 300_000, [agent(f"{name} task", account=name)])
            self.nodes[k + 2].store.put_statement(stmt)
            statements.append(stmt)
        reader = Reader(self.sim.superuser, "alice-frolic")                  # and a read-only agent's entry (R4.24)
        self.put_key(to=4, entry=reader.entry)
        self.sim.run_for(5)
        node = self.nodes[1]                                                 # the grange alice-web put to
        first = node.store
        self.sim.restart(node)
        self.assertIsNot(node.store, first)
        self.assertEqual((node.board(), node.store.mesh_view(GROUP)["lead_agents"]), (set(), []))   # nothing kept
        self.assertEqual(node.store.mesh_view(GROUP)["read_only_agents"], [])
        took = within(self.sim, 1, lambda: all(node.store.statement(GROUP, s.lead_agent) == s for s in statements))
        self.assertIsNotNone(took)
        self.assertEqual(node.board(), {"alice-web", "bob-docs", "carol-api"})
        self.assertEqual([lead["key_serial"] for lead in node.store.mesh_view(GROUP)["lead_agents"]], [1, 1, 1])
        self.assertEqual(node.store.key_entry(GROUP, "alice-frolic", keys.READ_ONLY_AGENT), reader.entry)
        self.assertEqual(node.store.statements_put, 0)                       # nobody put one
        self.assertEqual(len(node.listed()), self.N - 1)


@needs_openssl
class TwoHopsTest(OneLeadAgentTest):
    """The same with twelve granges and FANOUT 2, so that what is pushed has
    to be pushed on (R6.12, R6.23; the last scenario of R10.2)."""

    N, CFG = 12, {"fanout": 2}

    def test_it_takes_more_than_one_hop(self):
        self.put_key()
        self.assertIsNotNone(within(self.sim, 5, lambda: self.everyone_remembers(self.lead.entry)))
        stmt = self.sign(to=0)
        took = within(self.sim, 5, lambda: self.everyone_holds(stmt), step=0.01)
        self.assertIsNotNone(took)
        self.assertGreater(took, 2 * self.sim.latency - 1e-9)                # further than its two neighbours
        self.assertEqual(len(self.nodes[0].core.neighbours(GROUP)), 2)


@needs_openssl
class LivenessTest(unittest.TestCase):
    """Six granges, each with a lead agent of two agents beside it that signs
    again every 20 seconds, for 120 seconds each time."""

    def setUp(self):
        self.sim = Sim(6, agents=2, sign_every=20, stands_for=120)
        self.sim.run_for(35)
        self.nodes = list(self.sim.nodes.values())
        for n in self.nodes:
            self.assertEqual((len(n.listed()), len(n.board())), (5, 6), n.gid)

    def others(self, node) -> list:
        return [n for n in self.sim.up_nodes() if n is not node]

    def test_a_killed_grange_leaves_every_list_within_expire_seconds_plus_15(self):
        """R6.4, R10.2."""
        node = self.nodes[2]
        self.sim.kill(node)
        took = within(self.sim, 60 + 15, lambda: all(node.gid not in n.listed() for n in self.others(node)), step=1)
        self.assertIsNotNone(took)
        self.assertGreater(took, 45)                         # and not before its entry could have expired
        for n in self.others(node):
            (gone,) = [f for f in n.store.mesh_view(GROUP)["forgotten"] if f["id"] == node.gid]
            self.assertEqual(gone["why"], "expired")

    def test_its_lead_agents_statement_stays_on_every_board_until_it_expires(self):
        """R6.4: no board changes for a grange that goes; R4.20: the statement
        goes at its own time, on every grange."""
        node = self.nodes[2]
        lead = node.lead.id
        self.sim.kill(node)                                  # and its lead agent with it
        expires = sim_time(self.nodes[0].store.statement(GROUP, lead).expires_at)
        self.sim.run_for(76)
        self.assertTrue(all(node.gid not in n.listed() for n in self.others(node)))
        self.assertLess(self.sim.now, expires - 5)
        cursors = [n.store.cursor for n in self.others(node)]
        while self.sim.now < expires - 1:
            self.sim.run_for(1)
            self.assertTrue(all(lead in n.board() for n in self.others(node)), self.sim.now)
        self.assertEqual([n.store.cursor for n in self.others(node)], cursors)    # a refresh moves no cursor either
        self.sim.run_until(expires + 5)
        self.assertTrue(all(lead not in n.board() for n in self.others(node)))
        self.assertTrue(all(len(n.board()) == 5 for n in self.others(node)))

    def test_a_lead_agent_that_stops_signing_leaves_every_board_when_its_statement_expires(self):
        """R4.20, R10.2: within 5 seconds of that time, and not before it."""
        node = self.nodes[4]
        lead = node.lead.id
        self.sim.run_for(30)
        node.lead_alive = False                              # its grange runs on
        self.sim.run_for(25)                                 # its last refresh has crossed the mesh
        held = {n.store.statement(GROUP, lead).expires_at for n in self.nodes}
        self.assertEqual(len(held), 1)
        expires = sim_time(held.pop())
        cursors = [n.store.cursor for n in self.nodes]
        while self.sim.now < expires - 1:
            self.sim.run_for(1)
            self.assertTrue(all(lead in n.board() for n in self.nodes), self.sim.now)
        self.sim.run_until(expires + 5)
        self.assertTrue(all(lead not in n.board() for n in self.nodes))
        self.assertTrue(all(n.store.cursor > c for n, c in zip(self.nodes, cursors)))     # R5.6
        self.assertTrue(all(len(n.listed()) == 5 for n in self.nodes))       # its grange is still listed

    def test_a_leaving_entry_removes_a_grange_from_every_list_within_3_seconds(self):
        """R6.5, R6.16, R10.2."""
        node = self.nodes[3]
        others = [n for n in self.nodes if n is not node]
        self.sim.leave(node)
        took = within(self.sim, 3, lambda: all(node.gid not in n.listed() for n in others))
        self.assertIsNotNone(took)
        self.assertLess(took, 1.0)
        for n in others:
            (gone,) = [f for f in n.store.mesh_view(GROUP)["forgotten"] if f["id"] == node.gid]
            self.assertEqual(gone["why"], "left")
            self.assertIn(node.lead.id, n.board())           # its lead agent's statement stands

    def test_a_grange_killed_and_serving_again_within_20_seconds_is_never_absent(self):
        """R6.7, R10.2: its new incarnation is in every list within 5 seconds
        of serving, and its own board is whole again with nobody putting the
        other statements (R5.31)."""
        node = self.nodes[1]
        first = node.store.incarnation
        self.sim.kill(node)
        for _ in range(30):
            self.sim.run_for(0.5)
            self.assertTrue(all(node.gid in n.listed() for n in self.others(node)))
        self.sim.restart(node)
        self.assertGreater(node.store.incarnation, first)
        took = within(self.sim, 5, lambda: all(n.store.incarnation_of(GROUP, node.gid) == node.store.incarnation
                                               for n in self.others(node))
                      and len(node.board()) == 6 and len(node.listed()) == 5)
        self.assertIsNotNone(took)                           # the other five by repair: nobody put them to it
        for _ in range(140):                                 # and it is not dropped when the old entry would have gone
            self.sim.run_for(0.5)
            self.assertTrue(all(node.gid in n.listed() for n in self.others(node)))
        for n in self.others(node):
            entry = n.store.mesh_view(GROUP)["entries"][node.gid]
            self.assertEqual((entry["incarnation"], entry["admitted"]), (node.store.incarnation, "restart"))

    def test_a_grange_paused_past_expire_seconds_disappears_and_is_readmitted_within_5_seconds(self):
        """R6.4, R6.22, R10.2."""
        node = self.nodes[5]
        self.sim.pause(node)
        self.sim.run_for(80)
        self.assertTrue(all(node.gid not in n.listed() for n in self.others(node)))
        self.sim.unpause(node)
        took = within(self.sim, 5, lambda: all(node.gid in n.listed() for n in self.others(node))
                      and len(node.listed()) == 5)
        self.assertIsNotNone(took)
        self.sim.run_for(1.5)
        self.assertEqual(node.ticker.resumes, 1)             # the gap was noticed at its ticker's next run
        for n in self.others(node):
            self.assertEqual(n.store.mesh_view(GROUP)["entries"][node.gid]["admitted"], "readmit")

    def test_a_grange_that_starts_fresh_has_the_full_picture_within_seconds(self):
        new = self.sim.add("carol")
        took = within(self.sim, 5, lambda: len(new.listed()) == 6 and len(new.board()) == 7
                      and all("carol" in n.listed() and new.lead.id in n.board() for n in self.nodes))
        self.assertIsNotNone(took)

    def test_no_live_grange_is_ever_expired_and_no_statement_leaves_a_board(self):
        """Ten quiet minutes: thirty refreshes of each lead agent."""
        cursors = [n.store.cursor for n in self.nodes]
        for _ in range(60):
            self.sim.run_for(10)
            for n in self.nodes:
                self.assertEqual((len(n.listed()), len(n.board())), (5, 6), (n.gid, self.sim.now))
        self.assertEqual(self.sim.false_expiries(self.nodes), [])
        self.assertEqual([n.store.cursor for n in self.nodes], cursors)      # R5.6: refreshes move no cursor
        self.assertEqual({n.ticker.resumes for n in self.nodes}, {0})


@needs_openssl
class PartitionTest(unittest.TestCase):
    """Two halves cut off from each other past EXPIRE_SECONDS, then rejoined
    (R10.5, 6.4 example 6)."""

    def test_each_half_expires_the_other_and_they_converge_again_within_discovery_seconds_plus_15(self):
        sim = Sim(8, agents=2)
        sim.run_for(35)
        nodes = list(sim.nodes.values())
        left, right = nodes[:4], nodes[4:]
        sim.cut(left, right)
        seen_left = sim.change(left[0])
        seen_right = sim.change(right[0])
        sim.run_for(80)
        for half in (left, right):
            for n in half:
                self.assertEqual(n.listed(), {m.gid for m in half if m is not n}, n.gid)
                self.assertEqual(len(n.board()), 8, n.gid)   # the far half's statements stand until they expire
        self.assertTrue(all(n.holds(seen_left[0], seen_left[1:3]) for n in left))
        self.assertFalse(any(n.holds(seen_left[0], seen_left[1:3]) for n in right))
        self.assertFalse(any(n.holds(seen_right[0], seen_right[1:3]) for n in left))
        sim.heal()
        took = within(sim, 30 + 15, lambda: all(
            len(n.listed()) == 7 and n.holds(seen_left[0], seen_left[1:3]) and n.holds(seen_right[0], seen_right[1:3])
            for n in nodes), step=0.5)
        self.assertIsNotNone(took, "the halves did not converge within DISCOVERY_SECONDS plus 15")

    def test_a_grange_cut_off_alone_comes_back_within_seconds_of_its_network_returning(self):
        """6.4 example 7."""
        sim = Sim(8, agents=2)
        sim.run_for(35)
        nodes = list(sim.nodes.values())
        don, rest = nodes[3], nodes[:3] + nodes[4:]
        sim.cut([don], rest)
        sim.run_for(200)
        self.assertEqual(don.listed(), set())
        self.assertTrue(all(don.gid not in n.listed() for n in rest))
        missed = sim.change(rest[0])
        sim.run_for(5)
        sim.heal()
        took = within(sim, 5, lambda: len(don.listed()) == 7 and don.holds(missed[0], missed[1:3])
                      and all(don.gid in n.listed() for n in rest), step=0.25)
        self.assertIsNotNone(took)


@needs_openssl
class SevenGrangesTest(unittest.TestCase):
    """R6.10, decision 83: a repair goes to any live peer, neighbours
    included. Seven granges is the smallest group in which a grange has a live
    peer that is not a neighbour: each has five neighbours and one other peer.
    Heartbeats and refreshes travel by repair alone (R6.2, R5.40), so every
    grange has to be reachable from every other along the pairs that repair
    with each other. Under the first rule, which sent every repair to the one
    peer that is no neighbour, these ids at these addresses fell into two
    sides for good, with every grange up and reachable: Alice, Carol, Ivan,
    and Erin chose each other, and so did Bob, Don, and Frank."""

    LAYOUT = ("alice", "bob", "carol", "djp3", "ivan", "erin", "frank")     # at 100.64.0.1 to 100.64.0.7

    def setUp(self):
        self.sim = Sim(0, agents=None)
        for i, gid in enumerate(self.LAYOUT, start=1):
            self.sim.add(gid, f"100.64.0.{i}:7789", start=False)
        self.nodes = list(self.sim.nodes.values())
        for n in self.nodes:
            self.sim.start(n)
        self.sim.run_for(5)
        for n in self.nodes:
            self.assertEqual(len(n.listed()), 6, n.gid)

    def test_no_grange_that_is_running_and_reachable_is_ever_expired(self):
        """R6.4, R10.5: no false expiry of a grange."""
        self.sim.run_for(300)
        self.assertEqual(self.sim.false_expiries(self.nodes), [])
        for n in self.nodes:
            self.assertEqual(len(n.listed()), 6, n.gid)

    def test_a_refresh_reaches_all_seven(self):
        """R5.40, R6.23: it spreads by repair, within a few repair ticks."""
        lead = Lead(self.sim.superuser, "alice-web")
        self.nodes[0].store.put_key(lead.entry)
        first = lead.statement(self.nodes[0].store.now_ms() + 60_000, TWO_AGENTS)
        self.nodes[0].store.put_statement(first)
        self.sim.run_for(5)
        self.assertTrue(all(n.store.statement(GROUP, "alice-web") == first for n in self.nodes))
        again = lead.statement(self.nodes[0].store.now_ms() + 300_000, TWO_AGENTS)
        self.nodes[0].store.put_statement(again)             # a third of the time has not yet passed (R4.20)
        took = within(self.sim, 45, lambda: all(n.store.statement(GROUP, "alice-web") == again for n in self.nodes),
                      step=0.5)
        self.assertIsNotNone(took, "the refresh had not reached every grange after fifteen repair ticks")
        self.sim.run_until(sim_time(first.expires_at) + 5)   # the lead agent signed in time: it stays on every board
        self.assertTrue(all(n.board() == {"alice-web"} for n in self.nodes))


@needs_openssl
class SecondGroupTest(unittest.TestCase):
    """R5.39, R10.2, 4.6 step 11: two of five granges carry `staging` as well."""

    def setUp(self):
        self.staging_boss = Signer()
        self.sim = Sim(0, agents=None)
        both = ((GROUP, self.sim.superuser.public), (STAGING, self.staging_boss.public))
        names = ("alice", "bob", "carol", "djp3", "frank")
        for i, gid in enumerate(names, start=1):
            self.sim.add(gid, f"100.64.0.{i}:7789", start=False, groups=both if gid in ("alice", "djp3") else None)
        self.g = {n.gid: n for n in self.sim.nodes.values()}
        for n in self.g.values():
            self.sim.start(n)
        self.sim.run_for(5)

    def test_a_lead_agent_of_the_second_group_is_on_those_two_boards_and_on_no_other(self):
        default_lead = Lead(self.sim.superuser, "alice-web")
        staging_lead = Lead(self.staging_boss, "alice-web", STAGING)
        alice = self.g["alice"]
        alice.store.put_key(default_lead.entry)
        alice.store.put_key(staging_lead.entry)
        in_default = default_lead.statement(alice.store.now_ms() + 300_000, TWO_AGENTS)
        in_staging = staging_lead.statement(alice.store.now_ms() + 300_000, TWO_AGENTS[:1])
        alice.store.put_statement(in_default)
        alice.store.put_statement(in_staging)
        self.sim.run_for(5)
        for gid, n in self.g.items():
            self.assertEqual(n.store.statement(GROUP, "alice-web"), in_default, gid)
            groups = {g["name"]: [lead["lead_agent"] for lead in g["lead_agents"]]
                      for g in n.store.picture()["groups"]}
            if gid in ("alice", "djp3"):
                self.assertEqual(groups, {GROUP: ["alice-web"], STAGING: ["alice-web"]}, gid)
                self.assertEqual(n.store.statement(STAGING, "alice-web"), in_staging, gid)
                self.assertEqual(lead_on(n, "alice-web", STAGING)["agents"], [TWO_AGENTS[0].to_json()])
            else:
                self.assertEqual(groups, {GROUP: ["alice-web"]}, gid)        # nothing of staging reaches it
        self.assertEqual((self.g["alice"].listed(STAGING), self.g["djp3"].listed(STAGING)), ({"djp3"}, {"alice"}))
        self.assertEqual(self.g["alice"].listed(GROUP), {"bob", "carol", "djp3", "frank"})

    def test_a_statement_signed_for_default_does_not_check_in_staging(self):
        """R4.18: whichever key it used."""
        staging_lead = Lead(self.staging_boss, "alice-web", STAGING)
        alice = self.g["alice"]
        alice.store.put_key(staging_lead.entry)
        moved = staging_lead.signer.statement("alice-web", 1, alice.store.now_ms() + 300_000, TWO_AGENTS, GROUP)
        with self.assertRaises(Refusal) as refused:
            alice.store.put_statement(moved)                 # default has no entry for this key
        self.assertEqual(refused.exception.status, 409)
        self.sim.run_for(5)
        self.assertTrue(all(n.board() == set() for n in self.g.values()))


if __name__ == "__main__":
    unittest.main()
