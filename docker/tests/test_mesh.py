"""What /v1/mesh needs kept (R10.6): how a record came to be held (R5.23), why
one was forgotten (R5.24), the exchange ledger (R5.22), the refusal list
(R5.25), and the counts of R5.20."""
import json
import threading
import time
import unittest

import freshness
from grange.api_gossip import GossipApp
from grange.clock import FakeClock
from grange.config import ERROR_TEXT_MAX, MAX_REFUSALS, Config
from grange.freshness_watch import FreshnessState
from grange.gossip import Core, Result
from grange.model import Record, encode_json
from grange.state import Store
from grange.stats import Stats

from helpers import agent, make_store
from sim.harness import Sim

ALICE = "100.64.0.6:7789"
FRANK = "100.64.0.9:7789"


def body(gid="alice", inc=100, counter=1, rev=1, agents=(), leaving=False):
    return Record(grange=gid, incarnation=inc, counter=counter, rev=rev, farm_age_s=None,
                  farm_stale=False, leaving=leaving, agents=tuple(agents))


class Discovery:
    """Discovery whose answer the test sets."""

    def __init__(self, peers=None):
        self.answer = dict(peers or {})
        self.hostnames = {}

    def peers(self) -> dict:
        return dict(self.answer)


class Transport:
    """Keeps what the core sends; the test reports the results itself."""

    def __init__(self):
        self.sent = []

    def send(self, addr, msg, expect_reply, done) -> None:
        self.sent.append((addr, msg, expect_reply, done))


def make_core(peers, gid="djp3", own="100.64.0.5:7789"):
    clock = FakeClock()
    store = make_store(gid, clock)
    discovery = Discovery(peers)
    core = Core(store, store.cfg, clock, Transport(), discovery, own, stats=Stats(clock))
    core.refresh_discovery()
    return core, clock, discovery


def peer(core, addr):
    return {p["address"]: p for p in core.mesh_view()["peers"]}[addr]


class HowARecordCameToBeHeldTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def record(self, gid="alice"):
        return self.s.mesh_view()["records"][gid]

    def test_first_body_is_first_and_held_for_counts_from_it(self):
        self.s.apply_body(body(counter=5, agents=[agent("a"), agent("b")]))
        self.clock.advance(12.5)
        self.assertEqual(self.record()["admitted"], "first")
        self.assertEqual(self.record()["held_for_s"], 12.5)
        self.s.apply_body(body(counter=6, rev=2))             # new content, same life
        self.assertEqual((self.record()["admitted"], self.record()["held_for_s"]), ("first", 12.5))

    def test_greater_incarnation_replacing_a_held_record_is_restart(self):
        self.s.apply_body(body(inc=100, counter=9))
        self.clock.advance(30)
        self.s.apply_body(body(inc=200, counter=1))
        self.clock.advance(4)
        self.assertEqual((self.record()["admitted"], self.record()["held_for_s"]), ("restart", 4.0))
        self.assertEqual(self.record()["incarnation"], 200)

    def test_same_incarnation_back_after_expiry_is_readmit(self):
        self.s.apply_body(body(inc=100, counter=5))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.assertEqual(self.s.expire(), ["alice"])
        self.s.apply_body(body(inc=100, counter=6))
        self.assertEqual(self.record()["admitted"], "readmit")

    def test_greater_incarnation_after_expiry_is_restart(self):
        self.s.apply_body(body(inc=100, counter=5))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        self.s.apply_body(body(inc=300, counter=1))
        self.assertEqual(self.record()["admitted"], "restart")

    def test_after_the_forget_map_lapses_the_id_is_first_again(self):
        self.s.apply_body(body(inc=100, counter=5))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        self.clock.advance(self.s.cfg.forget_s + 1)
        self.s.expire()
        self.s.apply_body(body(inc=100, counter=5))
        self.assertEqual(self.record()["admitted"], "first")

    def test_a_record_carries_counts_and_versions_never_agents(self):
        self.s.set_agents([agent("acme-web-pr-98 fix tests")])
        self.s.apply_body(body(counter=7, rev=3, agents=[agent("acme-web-pr-7 docs", owner="alice")]))
        view = self.s.mesh_view()
        rec = view["records"]["alice"]
        self.assertEqual((rec["incarnation"], rec["rev"], rec["counter"], rec["agents"]), (100, 3, 7, 1))
        self.assertEqual(view["farm"]["agents"], 1)
        text = json.dumps(view)
        for word in ("acme-web", "fix tests", "docs"):
            self.assertNotIn(word, text)


class ForgottenTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.s = make_store("djp3", self.clock)

    def test_expired_with_what_is_left_of_the_forget_time(self):
        self.s.apply_body(body(gid="frank", inc=100, counter=423))
        self.clock.advance(self.s.cfg.expire_s + 0.5)
        self.s.expire()
        self.clock.advance(30.2)
        (entry,) = self.s.mesh_view()["forgotten"]
        self.assertEqual(entry, {"id": "frank", "why": "expired", "removed_age_s": 30.2,
                                 "forget_left_s": 569.8, "incarnation": 100, "counter": 423})

    def test_a_leaving_body_is_left_whether_or_not_a_record_was_held(self):
        self.s.apply_body(body(gid="alice", inc=100, counter=5))
        self.s.apply_body(body(gid="alice", inc=100, counter=6, rev=2, leaving=True))
        self.s.apply_body(body(gid="bob", inc=200, counter=3, leaving=True))
        why = {e["id"]: e["why"] for e in self.s.mesh_view()["forgotten"]}
        self.assertEqual(why, {"alice": "left", "bob": "left"})
        self.assertEqual(self.s.mesh_view()["records"], {})

    def test_remembered_still_gives_the_version(self):
        self.s.apply_body(body(inc=100, counter=5))
        self.clock.advance(self.s.cfg.expire_s + 1)
        self.s.expire()
        self.assertEqual(self.s.remembered("alice"), (100, 5))


class OwnCountsTest(unittest.TestCase):
    def test_every_push_is_counted_changed_or_not(self):
        s = make_store("djp3")
        for _ in range(3):
            s.set_agents([agent("a")])
        self.assertEqual(s.mesh_view()["farm"]["pushes"], 3)
        self.assertEqual(s.mesh_view()["rev"], 2)

    def test_long_polls_counts_requests_held_now(self):
        s = Store(Config(grange_id="djp3"), FakeClock(), log=lambda m: None)
        threads = [threading.Thread(target=s.wait_for, args=(s.cursor, 5.0)) for _ in range(2)]
        for t in threads:
            t.start()
        deadline = time.monotonic() + 2
        while s.mesh_view()["long_polls"] < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(s.mesh_view()["long_polls"], 2)
        s.set_agents([agent("a")])                            # moves the cursor: both return
        for t in threads:
            t.join(2)
        self.assertEqual(s.mesh_view()["long_polls"], 0)


class LedgerTest(unittest.TestCase):
    def test_nothing_yet(self):
        core, _, _ = make_core({ALICE: True})
        p = peer(core, ALICE)
        self.assertEqual((p["id"], p["hint"], p["failed"], p["role"]), (None, True, False, "successor"))
        self.assertEqual((p["last_ok_age_s"], p["last_status"], p["last_fail_age_s"], p["last_fail_status"]),
                         (None, None, None, None))
        self.assertEqual((p["fails"], p["last_error"], p["lag"]), (0, "", None))
        self.assertEqual((p["sent"], p["recv"]), ({"push": 0, "repair": 0, "probe": 0}, {"push": 0, "repair": 0}))

    def test_a_request_with_no_answer(self):
        core, clock, _ = make_core({ALICE: True, FRANK: False})
        core.repair(FRANK, kind="probe")
        clock.advance(1.0)
        core.transport.sent[-1][3](Result(False, None, None, "timeout", 0, 0))
        clock.advance(11.0)
        p = peer(core, FRANK)
        self.assertEqual((p["fails"], p["last_fail_age_s"], p["last_fail_status"], p["last_error"]),
                         (1, 11.0, None, "timeout"))
        self.assertEqual((p["last_status"], p["last_ok_age_s"]), (None, None))
        self.assertEqual(p["sent"], {"push": 0, "repair": 0, "probe": 1})
        self.assertEqual((p["failed"], p["role"]), (True, "outside"))

    def test_a_refusal_keeps_its_status_and_its_reason_cut_short(self):
        core, _, _ = make_core({ALICE: True})
        core._on_result(ALICE, "push", None, Result(False, 409, None, "group 'x' is not 'default'", 300, 40))
        p = peer(core, ALICE)
        self.assertEqual((p["last_status"], p["last_fail_status"], p["last_error"]),
                         (409, 409, "group 'x' is not 'default'"))
        self.assertEqual((p["bytes_out"], p["bytes_in"]), (300, 40))
        core._on_result(ALICE, "push", None, Result(False, 413, None, "y" * 500))
        self.assertEqual(len(peer(core, ALICE)["last_error"]), ERROR_TEXT_MAX)
        core._on_result(ALICE, "push", None, Result(False, 503))          # a transport that gives no reason
        self.assertEqual(peer(core, ALICE)["last_error"], "HTTP 503")
        self.assertEqual(peer(core, ALICE)["fails"], 3)

    def test_a_success_after_a_failure_keeps_the_failure_on_record(self):
        core, clock, _ = make_core({ALICE: True})
        core._on_result(ALICE, "push", None, Result(False, None, None, "timeout"))
        clock.advance(5)
        core._on_result(ALICE, "push", None, Result(True, 204, None, "", 410, 0))
        clock.advance(0.8)
        p = peer(core, ALICE)
        self.assertEqual((p["last_ok_age_s"], p["last_status"], p["failed"]), (0.8, 204, False))
        self.assertEqual((p["fails"], p["last_fail_age_s"], p["last_error"]), (1, 5.8, "timeout"))

    def test_an_accepted_request_is_entered_and_a_refused_one_only_leaves_its_status(self):
        core, clock, _ = make_core({ALICE: True})
        core.on_incoming(ALICE, "alice", kind="repair", status=200, bytes_in=700, bytes_out=1500, lag=2)
        core.on_incoming(ALICE, "alice", kind="push", status=204, bytes_in=400)
        p = peer(core, ALICE)
        self.assertEqual((p["id"], p["recv"], p["lag"]), ("alice", {"push": 1, "repair": 1}, 2))
        self.assertEqual((p["bytes_in"], p["bytes_out"], p["last_status"], p["last_ok_age_s"]), (1100, 1500, 204, 0.0))
        clock.advance(3)
        core.on_refused(ALICE, 409, bytes_in=600, bytes_out=40)
        p = peer(core, ALICE)
        self.assertEqual((p["last_status"], p["last_ok_age_s"], p["recv"]), (409, 3.0, {"push": 1, "repair": 1}))
        self.assertEqual((p["fails"], p["bytes_in"]), (0, 1700))              # fails counts requests sent only

    def test_requests_from_a_source_that_is_no_discovered_address_are_counted_nowhere(self):
        core, _, _ = make_core({ALICE: True})
        core.on_incoming("100.64.0.77", "zed", kind="push", status=204, bytes_in=400)
        core.on_refused(None, 403)
        self.assertEqual([p["address"] for p in core.mesh_view()["peers"]], [ALICE])
        self.assertNotIn("100.64.0.77", core.ledger)

    def test_the_ledger_goes_with_the_address_and_starts_again_when_it_returns(self):
        core, _, discovery = make_core({ALICE: True})
        core.repair(ALICE)
        self.assertEqual(peer(core, ALICE)["sent"]["repair"], 1)
        discovery.answer = {}
        core.refresh_discovery()
        self.assertEqual(core.mesh_view()["peers"], [])
        discovery.answer = {ALICE: True}
        core.refresh_discovery()
        self.assertEqual(peer(core, ALICE)["sent"]["repair"], 0)
        self.assertEqual(core.sent["repair"], 1)                               # the total runs from the start

    def test_a_failed_refresh_keeps_the_ledgers_and_the_age_of_the_last_good_one(self):
        core, clock, discovery = make_core({ALICE: True})
        core.repair(ALICE)
        clock.advance(30)
        discovery.peers = lambda: (_ for _ in ()).throw(OSError("socket gone"))
        core.refresh_discovery()
        self.assertEqual(peer(core, ALICE)["sent"]["repair"], 1)
        self.assertEqual(core.mesh_view()["discovery_age_s"], 30.0)

    def test_peers_are_in_byte_order_with_roles(self):
        addrs = {f"100.64.0.{n}:7789": True for n in range(1, 13) if n != 5}
        addrs[FRANK] = False
        core, _, _ = make_core(addrs)
        core._on_result(FRANK, "probe", None, Result(False, None, None, "timeout"))
        view = core.mesh_view()
        self.assertEqual([p["address"] for p in view["peers"]], sorted(addrs))
        self.assertEqual(view["peers"][0]["address"], "100.64.0.10:7789")       # byte order, not numeric
        roles = {p["address"]: p["role"] for p in view["peers"]}
        self.assertEqual(roles[ALICE], "successor")
        self.assertEqual(roles[FRANK], "outside")
        self.assertEqual(sorted(roles.values()).count("neighbour"), 4)
        self.assertEqual(sorted(roles.values()).count("pool"), 5)
        self.assertEqual((view["discovered"], view["live"], view["neighbours"][0]), (11, 10, ALICE))
        self.assertEqual(len(view["neighbours"]), 5)

    def test_lag_on_both_sides_of_a_repair(self):
        sim = Sim(0)
        a = sim.add("alice")
        b = sim.add("bob")                         # bob's startup repair with alice
        sim.run_for(0.2)
        mine = {p["id"]: p for p in b.core.mesh_view()["peers"]}["alice"]
        theirs = {p["id"]: p for p in a.core.mesh_view()["peers"] if p["id"]}.get("bob")
        self.assertEqual(mine["lag"], 1)           # alice lacked bob's record: the follow-up carried it
        self.assertEqual((mine["sent"]["repair"], mine["sent"]["push"], mine["last_status"]), (1, 1, 204))
        if theirs is not None:                     # alice lists bob once her discovery has run
            self.assertEqual(theirs["lag"], 1)     # bob lacked alice's record: her answer carried it
        sim.run_for(40)
        theirs = {p["id"]: p for p in a.core.mesh_view()["peers"]}["bob"]
        self.assertEqual(theirs["lag"], 0)
        self.assertGreater(theirs["recv"]["repair"] + theirs["sent"]["repair"], 0)
        self.assertGreater(theirs["bytes_in"], 0)
        totals = a.core.mesh_view()["sent"]
        self.assertEqual(sum(theirs["sent"].values()), sum(totals.values()))    # one peer: its ledger is the total


class RefusalListTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.cfg = Config(grange_id="alice")
        self.store = Store(self.cfg, self.clock, log=lambda m: None)
        self.stats = Stats(self.clock)
        self.app = GossipApp(self.store, None, self.stats, self.cfg, allow_source=lambda ip: ip.startswith("100."),
                             log=lambda m: None)
        self.other = Store(Config(grange_id="eve", group="proto-work"), self.clock, log=lambda m: None)

    def refuse_group(self, source):
        return self.app.handle(source, encode_json(self.other.repair_request().to_json()))

    def test_by_reason_and_source_newest_first(self):
        for _ in range(3):
            self.refuse_group("100.64.0.9")
        self.clock.advance(10)
        self.app.identity = lambda ip: False
        peer_store = Store(Config(grange_id="bob"), self.clock, log=lambda m: None)
        self.app.handle("100.64.0.40", encode_json(peer_store.repair_request().to_json()))
        self.clock.advance(5)
        first, second = self.app.refusals()
        self.assertEqual(first, {"source": "100.64.0.40", "address": None, "kind": "identity", "status": 403,
                                 "count": 1, "last_age_s": 5.0, "note": "source device does not carry the grange tag"})
        self.assertEqual((second["source"], second["kind"], second["status"], second["count"], second["last_age_s"]),
                         ("100.64.0.9", "group", 409, 3, 15.0))
        self.assertIn("proto-work", second["note"])
        counted = self.stats.snapshot()["rejected"]
        self.assertEqual((counted["group"], counted["identity"]), (3, 1))

    def test_what_is_not_counted_under_rejected_is_not_listed(self):
        self.assertEqual(self.app.handle("100.64.0.2", b"{not json")[0], 400)
        self.assertEqual(self.app.refusals(), [])

    def test_at_most_the_cap_and_the_one_refused_longest_ago_goes(self):
        for n in range(MAX_REFUSALS):
            self.refuse_group(f"100.64.1.{n}")
            self.clock.advance(1)
        self.refuse_group("100.64.1.0")                       # the oldest is refused again: now the newest
        self.clock.advance(1)
        self.refuse_group("100.64.2.1")                       # one more pair than the cap
        rows = self.app.refusals()
        sources = [r["source"] for r in rows]
        self.assertEqual(len(rows), MAX_REFUSALS)
        self.assertEqual(sources[:2], ["100.64.2.1", "100.64.1.0"])
        self.assertNotIn("100.64.1.1", sources)                # refused longest ago
        self.assertEqual(self.stats.snapshot()["rejected"]["group"], MAX_REFUSALS + 2)

    def test_address_is_the_discovered_address_the_source_is(self):
        core, _, _ = make_core({ALICE: True}, gid="alice2")
        app = GossipApp(core.store, core, Stats(core.clock), core.store.cfg, allow_source=lambda ip: True,
                        log=lambda m: None)
        app.handle("100.64.0.6", encode_json(self.other.repair_request().to_json()))
        app.handle("100.64.0.40", encode_json(self.other.repair_request().to_json()))
        by_source = {r["source"]: r["address"] for r in app.refusals()}
        self.assertEqual(by_source, {"100.64.0.6": ALICE, "100.64.0.40": None})
        self.assertEqual(peer(core, ALICE)["last_status"], 409)                # and it shows in her ledger


class ImageVerdictTest(unittest.TestCase):
    def setUp(self):
        self.cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r"})
        self.state = FreshnessState(30)

    def test_unknown_before_the_first_poll(self):
        self.assertEqual(self.state.image(self.cfg), {"commit": "a" * 40, "tag": self.cfg.tag,
                                                      "tag_commit": None, "verdict": "unknown"})

    def test_the_most_recent_polls_verdict_and_the_last_commit_the_tag_resolved_to(self):
        self.state.update(freshness.Result(freshness.Verdict.FRESH, "same", [], "a" * 40), True)
        self.assertEqual(self.state.image(self.cfg)["verdict"], "fresh")
        self.state.update(freshness.Result(freshness.Verdict.UNVERIFIABLE, "cannot reach"), True)
        image = self.state.image(self.cfg)
        self.assertEqual((image["verdict"], image["tag_commit"]), ("unverifiable", "a" * 40))
        self.state.update(freshness.Result(freshness.Verdict.AHEAD, "ahead", [], "b" * 40), True)
        image = self.state.image(self.cfg)
        self.assertEqual((image["verdict"], image["tag_commit"]), ("ahead", "b" * 40))


if __name__ == "__main__":
    unittest.main()
