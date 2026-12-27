"""The ticker on a fake clock: each run expires granges (R6.4) and statements
(R4.20), and notices a resume gap (R6.22). There is no farm timer: nothing but
a statement's own signed time takes a lead agent off a board (R5.9). A key
entry has no time of its own, a read-only agent's included (R4.24), and no run
drops one."""
from __future__ import annotations

import json
import threading
import time
import unittest

from grange import keys
from grange.clock import FakeClock
from grange.gossip import Core
from grange.ticker import Ticker

from helpers import GROUP, board, listed, make_store, push
from keysupport import Lead, Reader, Signer, agent, needs_openssl


class RunsTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock)
        self.resumes = []
        self.gone = []
        self.ticker = Ticker(self.store, self.clock, on_resume=self.resumes.append, log=lambda m: None,
                             on_expire=self.gone.extend)

    def run_seconds(self, n):
        for _ in range(n):
            self.clock.advance(1)
            self.ticker.run_once()

    def test_a_grange_is_removed_when_its_seen_age_exceeds_expire_seconds(self):
        """R6.4: at 60 seconds it is still listed, and after that it is not."""
        push(make_store("alice", self.clock), self.store)
        self.run_seconds(60)
        self.assertEqual(listed(self.store), {"alice"})
        self.assertEqual(self.gone, [])
        self.run_seconds(1)
        self.assertEqual(listed(self.store), set())
        self.assertEqual(self.gone, ["alice"])
        (forgotten,) = self.store.mesh_view(GROUP)["forgotten"]
        self.assertEqual((forgotten["id"], forgotten["why"]), ("alice", "expired"))

    def test_a_newer_entry_keeps_a_grange_listed(self):
        """R6.4: the seen age counts from the last newer entry taken."""
        alice = make_store("alice", self.clock)
        push(alice, self.store)
        for _ in range(30):
            self.run_seconds(5)
            alice.bump()
            push(alice, self.store)
        self.assertEqual(listed(self.store), {"alice"})
        self.assertEqual(self.gone, [])

    def test_expiring_a_grange_does_not_move_the_cursor(self):
        """R5.6, R6.4: nothing a grange learns of another grange moves it."""
        push(make_store("alice", self.clock), self.store)
        cursor = self.store.cursor
        self.run_seconds(90)
        self.assertEqual(listed(self.store), set())
        self.assertEqual(self.store.cursor, cursor)

    def test_steady_runs_are_not_a_resume(self):
        self.run_seconds(120)
        self.assertEqual((self.resumes, self.ticker.resumes), ([], 0))

    def test_a_gap_longer_than_five_seconds_is_a_resume(self):
        """R6.22: the gap is on the monotonic clock, between two runs."""
        self.run_seconds(3)
        self.clock.advance(5)                    # exactly five: not longer than five
        self.assertFalse(self.ticker.run_once())
        self.assertEqual(self.resumes, [])
        self.clock.advance(5.5)
        self.assertTrue(self.ticker.run_once())
        self.assertEqual(len(self.resumes), 1)
        self.assertAlmostEqual(self.resumes[0], 5.5)
        self.clock.advance(1)
        self.assertFalse(self.ticker.run_once())             # one resume for one gap
        self.clock.advance(45 * 60)                          # a long sleep with the stopwatch running
        self.assertTrue(self.ticker.run_once())
        self.assertEqual(self.ticker.resumes, 2)
        self.assertEqual(len(self.resumes), 2)

    def test_a_step_of_the_wall_clock_alone_is_not_a_resume(self):
        """R6.22, decision 33: it looks for a jump in the monotonic clock only."""
        self.run_seconds(3)
        self.clock.set_wall(self.clock.wall() + 3600)
        self.clock.advance(1)
        self.assertFalse(self.ticker.run_once())
        self.assertEqual(self.resumes, [])

    def test_on_waking_everyone_is_expired_before_the_resume_is_signalled(self):
        """4.3 step 6: the wake first expires everyone, and the repair that
        the resume sets off then refills the list."""
        push(make_store("alice", self.clock), self.store)
        push(make_store("bob", self.clock), self.store)
        seen = []
        self.ticker.on_resume = lambda gap: seen.append((gap, set(listed(self.store))))
        self.clock.advance(45 * 60)
        self.ticker.run_once()
        self.assertEqual(seen, [(45 * 60, set())])
        self.assertEqual(sorted(self.gone), ["alice", "bob"])

    def test_a_run_with_nothing_to_do_changes_nothing(self):
        before = (self.store.cursor, self.store.counter, self.store.incarnation)
        self.run_seconds(600)
        self.assertEqual((self.store.cursor, self.store.counter, self.store.incarnation), before)


@needs_openssl
class StatementsTest(unittest.TestCase):
    def setUp(self):
        self.boss = Signer()
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, superuser_key=self.boss.public)
        self.lead = Lead(self.boss, "alice-web")
        self.store.put_key(self.lead.entry)
        self.resumes = []
        self.ticker = Ticker(self.store, self.clock, on_resume=self.resumes.append, log=lambda m: None)

    def put(self, seconds: float, agents=None):
        stmt = self.lead.statement(self.store.now_ms() + int(seconds * 1000),
                                   agents if agents is not None else [agent("acme-web-pr-98 fix tests")])
        self.store.put_statement(stmt)
        return stmt

    def run_seconds(self, n):
        for _ in range(n):
            self.clock.advance(1)
            self.ticker.run_once()

    def test_a_statement_is_dropped_when_the_clock_reaches_its_time(self):
        """R4.20: held while the clock reads earlier than `expires_at`; the
        drop moves the cursor (R5.6)."""
        self.put(30)
        cursor = self.store.cursor
        self.run_seconds(29)
        self.assertIn("alice-web", board(self.store))
        self.assertEqual(self.store.cursor, cursor)
        self.run_seconds(1)                                  # the clock reaches the time
        self.assertNotIn("alice-web", board(self.store))
        self.assertGreater(self.store.cursor, cursor)
        self.assertIsNone(self.store.statement(GROUP, "alice-web"))

    def test_the_drop_and_the_cursor_come_with_the_next_run_and_no_view_waits_for_it(self):
        """R4.20: no view shows a statement once its time has come; the drop
        itself comes with the next tick, within a second."""
        self.put(30)
        cursor = self.store.cursor
        self.clock.advance(30.4)                             # between two runs
        self.assertNotIn("alice-web", board(self.store))
        self.assertIsNone(self.store.statement(GROUP, "alice-web"))
        self.assertEqual(self.store.cursor, cursor)          # reading drops nothing
        self.clock.advance(0.6)
        self.ticker.run_once()
        self.assertGreater(self.store.cursor, cursor)

    def test_the_drop_comes_with_the_next_thing_the_grange_takes_if_that_is_sooner(self):
        """R4.20, R5.3: so a statement put just after the one held has
        expired, with the same agents, is the first held, and a change."""
        first = self.put(30)
        cursor = self.store.cursor
        self.clock.advance(30.4)
        again = self.lead.statement(self.store.now_ms() + 30_000, first.agents)
        self.assertTrue(self.store.put_statement(again))     # a change, not a refresh
        self.assertGreater(self.store.cursor, cursor)
        self.assertEqual(self.store.statement(GROUP, "alice-web"), again)

    def test_signing_again_before_it_expires_keeps_the_lead_agent_on_the_board(self):
        """R4.20: a refresh, with the same agents, and no cursor moves (R5.6)."""
        self.put(30)
        cursor = self.store.cursor
        for _ in range(10):
            self.run_seconds(10)
            self.put(30)
        self.assertIn("alice-web", board(self.store))
        self.assertEqual(self.store.cursor, cursor)
        self.run_seconds(31)
        self.assertNotIn("alice-web", board(self.store))

    def test_the_serials_are_kept_after_the_statement_has_expired(self):
        """R4.19: an older statement is not taken again once the newer has gone."""
        stmt = self.put(30)
        self.run_seconds(31)
        (lead,) = self.store.mesh_view(GROUP)["lead_agents"]
        self.assertEqual((lead["lead_agent"], lead["key_serial"], lead["statement_serial"]),
                         ("alice-web", 1, stmt.statement_serial))
        self.assertEqual((lead["expires_at"], lead["agents"]), (None, None))

    def test_a_statement_expires_by_the_wall_clock_whatever_the_stopwatch_did(self):
        """R4.20, 4.3 step 6: the stopwatch stood still while the machine
        slept, and the wall clock is right again on waking. No resume is seen,
        and the statement that expired meanwhile is dropped at the next run."""
        self.put(300)
        self.run_seconds(2)
        self.clock.set_wall(self.clock.wall() + 45 * 60)
        self.clock.advance(1)
        self.assertFalse(self.ticker.run_once())
        self.assertNotIn("alice-web", board(self.store))
        self.assertEqual(self.resumes, [])

    def test_a_statement_that_expired_during_a_pause_is_dropped_before_the_resume_is_signalled(self):
        """R6.22: statements do not wait on the repair that a resume runs."""
        self.put(300)
        seen = []
        self.ticker.on_resume = lambda gap: seen.append(set(board(self.store)))
        self.clock.advance(45 * 60)                          # the stopwatch ran on while it was paused
        self.assertTrue(self.ticker.run_once())
        self.assertEqual(seen, [set()])

    def test_a_slow_wall_clock_shows_a_statement_for_that_much_longer(self):
        """R4.21: a clock that is off moves an expiry by as much, on that machine alone."""
        self.put(30)
        self.clock.set_wall(self.clock.wall() - 20)          # this grange's clock is now 20 seconds slow
        self.run_seconds(49)
        self.assertIn("alice-web", board(self.store))
        self.run_seconds(1)
        self.assertNotIn("alice-web", board(self.store))

    def test_no_run_drops_a_read_only_agents_entry_or_moves_the_cursor_for_it(self):
        """R4.24, R4.14: a read-only agent has no statement, so nothing of it
        has a time to expire at. Its entry, and then its removal, are
        remembered while the grange runs, through an hour of runs in which a
        lead agent's statement beside it expires."""
        reader = Reader(self.boss, "alice-frolic")
        self.store.put_key(reader.entry)
        self.put(30)
        self.run_seconds(31)                                 # the statement has gone, and the cursor has moved
        self.assertNotIn("alice-web", board(self.store))
        cursor = self.store.cursor
        self.run_seconds(3600)
        self.assertEqual(self.store.key_entry(GROUP, "alice-frolic", keys.READ_ONLY_AGENT), reader.entry)
        self.assertEqual(self.store.mesh_view(GROUP)["read_only_agents"],
                         [{"read_only_agent": "alice-frolic", "key_serial": 1,
                           "public_key_hash": reader.entry.public_key_hash()}])
        gone = reader.removal()
        self.store.remove_key(gone)
        self.run_seconds(3600)
        self.assertEqual(self.store.key_entry(GROUP, "alice-frolic", keys.READ_ONLY_AGENT), gone)
        self.assertEqual(self.store.repair_request(GROUP).read_only_digest, {"alice-frolic": 2})
        self.assertEqual((self.store.cursor, self.resumes), (cursor, []))

    def test_there_is_no_farm_timer(self):
        """R5.9: a lead agent that has said nothing for ten minutes is on the
        board as it was, with no flag, while its statement stands; the cursor
        has not moved."""
        self.put(3600)
        cursor = self.store.cursor
        before = board(self.store)["alice-web"]
        self.run_seconds(600)
        self.assertEqual(board(self.store)["alice-web"], before)
        self.assertEqual(self.store.cursor, cursor)
        self.assertNotIn("stale", json.dumps(self.store.picture()))
        self.assertEqual(set(before), {"lead_agent", "key_serial", "statement_serial", "expires_at", "key", "agents"})


class _Transport:
    def __init__(self):
        self.sent = []

    def send(self, addr, msg, expect_reply, done) -> None:
        self.sent.append((addr, msg, expect_reply))


class _Discovery:
    hostnames: dict = {}

    def peers(self) -> dict:
        return {"100.64.0.6:7789": True, "100.64.0.7:7789": True}


class ResumeReachesTheCoreTest(unittest.TestCase):
    """R6.22 end to end: the ticker's signal, wired to the gossip core as the
    running grange wires it."""

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=((GROUP, ""), ("staging", "")))
        self.transport = _Transport()
        self.core = Core(self.store, self.store.cfg, self.clock, self.transport, _Discovery(), "100.64.0.5:7789")
        self.core.refresh_discovery()
        self.ticker = Ticker(self.store, self.clock, on_resume=self.core.on_resume, log=lambda m: None)

    def test_the_counter_goes_up_and_one_repair_goes_out_at_once_in_each_group(self):
        counter = self.store.counter
        self.clock.advance(1)
        self.ticker.run_once()
        self.assertEqual((self.store.counter, self.transport.sent), (counter, []))
        self.clock.advance(75)                               # paused past EXPIRE_SECONDS
        self.ticker.run_once()
        self.assertEqual(self.store.counter, counter + 1)
        self.assertEqual(sorted(msg.group for _, msg, _ in self.transport.sent), [GROUP, "staging"])
        for _, msg, expect_reply in self.transport.sent:
            self.assertTrue(expect_reply and msg.is_repair)
            self.assertEqual((msg.digest, msg.read_only_digest), ({}, {}))   # a repair, with its two digests (R5.10)
            self.assertEqual(msg.granges["djp3"].counter, counter + 1)       # its own entry, with the new counter


class LoopTest(unittest.TestCase):
    def test_the_ticker_runs_on_its_interval_and_an_error_does_not_stop_it(self):
        class Flaky:
            def __init__(self):
                self.calls = 0
                self.ran = threading.Event()

            def expire(self):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("once")
                if self.calls >= 3:
                    self.ran.set()
                return []

        store, said = Flaky(), []
        ticker = Ticker(store, FakeClock(), interval=0.01, log=said.append).start()
        try:
            self.assertTrue(store.ran.wait(5))
        finally:
            ticker.stop()
        self.assertEqual(len(said), 1)                       # the error was said, and the runs went on
        calls = store.calls
        time.sleep(0.1)
        self.assertLessEqual(store.calls, calls + 1)         # stopped


if __name__ == "__main__":
    unittest.main()
