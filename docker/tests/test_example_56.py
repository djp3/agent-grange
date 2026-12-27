"""Replay of the example at the end of requirements section 5.6, "Key entry to grange, localhost" (R10.1).

Don is the super user of `default`, and every teammate's `.env` has his public key for it. The granges are
real Stores, and the keys are real ML-DSA-44 keys made for the run. Each of the ten steps is asserted as
the text gives it: 204 or the refusal, what every grange remembers, and what is on the boards. The text gives
no times of day; the replay starts at 10:00:00 UTC on 2026-12-23.

The mesh that drives the Stores is the one of the replay of 4.6.
"""
from __future__ import annotations

import unittest

from grange.model import GrangeEntry
from grange.state import KEY, LOCAL, Refusal

from helpers import GROUP, agent, board, lead_rows, listed
from keysupport import Lead, Signer, needs_openssl
from test_example_46 import DEVICE, Mesh, clock, from_device, status

FIVE_MINUTES_MS = 300_000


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

    def test_the_ten_steps(self):
        """5.6, example: steps 1 to 10."""
        don = Signer()
        env = ((GROUP, don.public),)
        m = Mesh(clock("10:00:00"))
        djp3, alice, bob, carol = (m.start(gid, env) for gid in ("djp3", "alice", "bob", "carol"))
        m.to("10:00:30")
        m.nodes["carol"].asleep = True                              # Carol's laptop is closed
        alice_web = Lead(don, "alice-web")
        first = alice_web.entry
        self.assertEqual((first.group, first.key_serial), (GROUP, 1))

        # ---- 1. Don puts the entry to his own grange ---------------------------------------------
        cursors, pushed = m.cursors(), len(m.pushes)
        self.assertEqual(status(djp3.put_key, first), 204)
        self.within(m, 5, lambda: all(store.key_entry(GROUP, "alice-web") == first for store in m.stores()))
        self.assertEqual(sorted(p.to for p in m.pushes[pushed:] if (p.frm, p.kind) == ("djp3", KEY)),
                         ["alice", "bob"])                          # and pushes the entry
        self.assertEqual(m.cursors(), cursors)                      # no board changes yet
        for store in m.stores():
            self.assertEqual(board(store), {})
            self.assertEqual(lead_rows(store.mesh_view(GROUP)["lead_agents"]),                 # `/v1/mesh` on each grange
                             [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 0,
                               "expires_at": None, "agents": None}])

        # ---- 2. Carol opens her laptop -----------------------------------------------------------
        m.to("10:05:00")
        self.assertIsNone(carol.key_entry(GROUP, "alice-web"))
        m.nodes["carol"].asleep = False
        answer = bob.answer_repair(carol.repair_request(GROUP), source="carol")     # her grange's first repair
        self.assertEqual(answer.key_entries, (first,))              # brings every entry it lacks
        self.assertEqual(carol.take_repair_response(answer, source="bob"), ([], []))
        self.assertEqual(carol.key_entry(GROUP, "alice-web"), first)
        m.to("10:05:30")

        # ---- 3. Bob signs an entry with a key of his own ------------------------------------------
        his_own = Signer()
        unsigned = his_own.entry("bob-docs")
        before = m.snapshot()
        self.assertEqual(status(bob.put_key, unsigned), 403)
        self.assertIsNone(bob.key_entry(GROUP, "bob-docs"))         # and nothing is remembered
        self.assertEqual(m.snapshot(), before)

        # ---- 4. A device with the grange tag sends that entry to Don's grange ---------------------
        refusal = self.refusal(djp3.take_push, from_device(entries=[unsigned], granges={"erin": GrangeEntry(1, 1)}),
                               DEVICE)
        self.assertEqual((refusal.status, refusal.counter), (403, "key"))           # `rejected.key`
        self.assertIsNone(djp3.key_entry(GROUP, "bob-docs"))
        self.assertNotIn("erin", listed(djp3))                      # nothing in it is merged,
        self.assertEqual(m.snapshot(), before)                      # and nothing changes

        # ---- 5. Alice's lead agent has put a statement since step 1; Alice runs `make update` ------
        soon = alice.now_ms() + FIVE_MINUTES_MS
        statement = alice_web.statement(soon, [agent("acme-web-pr-98 fix tests", "busy", "alice")])
        self.assertEqual(status(alice.put_statement, statement), 204)
        self.within(m, 5, lambda: all("alice-web" in board(store) for store in m.stores()))
        self.assertEqual([store.statement(GROUP, "alice-web") for store in (djp3, alice, bob, carol)],
                         [statement] * 4)                           # and every grange holds it
        m.to("10:06:00")
        left = alice.leave()                                        # its last entry, pushed to all (R6.16)
        for peer in ("djp3", "bob", "carol"):
            m.send("alice", peer, GROUP, LOCAL, "alice", {"alice": left})
            self.assertNotIn("alice", listed(m.nodes[peer].store))
        m.stop("alice")
        m.to("10:06:17")
        alice = m.start("alice", env, repairs=False)                # her grange starts with nothing remembered
        request = alice.repair_request(GROUP)                       # its first repair request, to Bob's grange
        self.assertEqual(request.digest, {})                        # the digest in it lists no lead agent,
        answer = bob.answer_repair(request, source="alice")
        self.assertEqual((answer.key_entries, answer.statements), ((first,), (statement,)))     # so: everything
        self.assertEqual(alice.take_repair_response(answer, source="bob"), ([], []))
        self.assertEqual(board(alice), board(bob))                  # her board is whole again
        self.assertEqual(board(alice)["alice-web"]["statement_serial"], 1)
        self.assertEqual(alice.key_entry(GROUP, "alice-web"), first)

        # ---- 6. A new key for `alice-web` ---------------------------------------------------------
        m.to("10:07:00")
        first_key = alice_web.signer
        second = alice_web.new_key()
        self.assertEqual(second.key_serial, 2)
        cursors = m.cursors()
        self.assertEqual(status(djp3.put_key, second), 204)
        self.within(m, 5, lambda: all(store.key_entry(GROUP, "alice-web") == second for store in m.stores()))
        for store, cursor in zip(m.stores(), cursors):              # and dropped the statement the first key
            self.assertEqual(board(store), {})                      # signed
            self.assertGreater(store.cursor, cursor)
        before = m.snapshot()
        self.assertEqual(status(djp3.put_key, first), 409)          # the first entry, serial 1, again
        self.assertEqual(m.snapshot(), before)                      # and nothing changes

        # ---- 7. The first entry in a message to Don's grange --------------------------------------
        djp3.take_push(from_device(entries=[first]), DEVICE)        # passed over: it is older, and that is all
        self.assertEqual(m.snapshot(), before)
        self.assertEqual(djp3.key_entry(GROUP, "alice-web"), second)

        # ---- 8. Erin's grange started a moment ago and has not yet repaired ------------------------
        erin = m.start("erin", env, repairs=False)
        self.assertIsNone(erin.key_entry(GROUP, "alice-web"))       # it remembers nothing for `alice-web`
        old = first_key.statement("alice-web", 2, soon, [agent("acme-web-pr-98 fix tests", "idle", "alice")],
                                  key_serial=1)                     # one the first key signed, not yet expired
        self.assertGreater(old.expires_at, erin.now_ms())
        erin.take_push(from_device(entries=[first], statements=[old]), DEVICE)      # the same message is taken,
        self.assertEqual(erin.key_entry(GROUP, "alice-web"), first)
        shown = board(erin)["alice-web"]                            # and with it the statement
        self.assertEqual((shown["key_serial"], shown["statement_serial"], shown["key"]), (1, 2, first.to_json()))
        cursor = erin.cursor
        self.assertEqual(m.snapshot()["djp3"], before["djp3"])      # what Erin's grange pushes on is passed over
        m.repair("erin", "djp3", GROUP)                             # her grange's first repair brings entry 2,
        self.assertEqual(erin.key_entry(GROUP, "alice-web"), second)
        self.assertEqual(board(erin), {})                           # which drops it
        self.assertGreater(erin.cursor, cursor)
        self.assertEqual([board(store) for store in m.stores()], [{}] * 5)

        # ---- 9. A statement signed with key 2 is on every board; the machine is lost; a removal ----
        m.to("10:08:00")
        under_two = alice_web.statement(alice.now_ms() + FIVE_MINUTES_MS,
                                        [agent("acme-web-pr-98 fix tests", "busy", "alice")])
        self.assertEqual((under_two.key_serial, status(alice.put_statement, under_two)), (2, 204))
        self.within(m, 5, lambda: all("alice-web" in board(store) for store in m.stores()))
        m.to("10:09:00")
        removal = alice_web.removal()                               # Don signs a removal with serial 3
        self.assertEqual((removal.key_serial, removal.public_key), (3, None))
        cursors = m.cursors()
        self.assertEqual(status(djp3.remove_key, removal), 204)     # `DELETE /v1/key`, to his own grange
        self.within(m, 5, lambda: all(store.key_entry(GROUP, "alice-web") == removal for store in m.stores()))
        for store, cursor in zip(m.stores(), cursors):
            self.assertEqual(board(store), {})                      # and has dropped the statement
            self.assertGreater(store.cursor, cursor)
            self.assertEqual(store.mesh_view(GROUP)["lead_agents"],                 # `/v1/mesh` on each
                             [{"lead_agent": "alice-web", "key_serial": 3, "public_key_hash": None,
                               "statement_serial": 0, "expires_at": None, "agents": None}])
        before = m.snapshot()
        late = alice_web.statement(bob.now_ms() + FIVE_MINUTES_MS, [agent("acme-web-pr-98 fix tests", "idle", "alice")])
        refused = self.refusal(bob.put_statement, late)             # a statement signed with key 2, to Bob's grange
        self.assertEqual((refused.status, refused.reason, refused.detail),
                         (409, "key_removed", {"key_serial_remembered": 3}))
        refused = self.refusal(bob.put_key, second)                 # entry 2, to Bob's grange again
        self.assertEqual((refused.status, refused.reason, refused.detail),
                         (409, "key_serial_lower", {"key_serial_remembered": 3}))
        bob.take_push(from_device(entries=[second], statements=[late]), DEVICE)     # sent in a message: passed over
        self.assertEqual(m.snapshot(), before)

        # ---- 10. A new machine, and a new key with serial 4 ----------------------------------------
        m.to("10:10:00")
        fourth = alice_web.new_key()
        self.assertEqual(fourth.key_serial, 4)
        self.assertEqual(status(djp3.put_key, fourth), 204)
        self.within(m, 5, lambda: all(store.key_entry(GROUP, "alice-web") == fourth for store in m.stores()))
        back = alice_web.statement(alice.now_ms() + FIVE_MINUTES_MS,
                                   [agent("acme-web-pr-98 fix tests", "busy", "alice")])
        self.assertEqual((back.key_serial, back.statement_serial, status(alice.put_statement, back)), (4, 1, 204))
        self.within(m, 5, lambda: all("alice-web" in board(store) for store in m.stores()))
        for store in m.stores():
            shown = board(store)["alice-web"]
            self.assertEqual((shown["key_serial"], shown["statement_serial"], shown["key"]), (4, 1, fourth.to_json()))


if __name__ == "__main__":
    unittest.main()
