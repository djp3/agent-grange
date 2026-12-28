"""The gossip core (gossip.py): who is talked to, and what is sent.

Most of these drive one real Store, Core, and gossip handler on a fake clock,
with a transport that keeps what the core sends, so that the test answers each
request itself, and a discovery whose answer the test sets (`Rig`). The rest
run small meshes in the simulation harness.

  R6.10  the live set of a group, neighbours, the repair peer (any live
         peer, neighbours included: decision 83), the probe
  R6.20  failed marks
  R6.19  an address bound to an id by `sending_grange`
  R6.11  the own entry pushed when leaving or corrected
  R6.12  an entry in `granges` pushed on once, and not for a heartbeat
  R6.23  a key entry, a lead agent's or a read-only agent's, and a changed
         statement pushed on once; a refresh is not
  R6.13  one repair for each group every REPAIR_SECONDS; 6.1, the startup repairs
  R6.16  leaving; R6.22 resume; R6.2 the heartbeat
  R5.22  the exchange ledger
  R5.39, R5.11  two groups, and an address that does not carry one of them
  R5.14  the counts the core keeps for /health

The last class runs two granges over real sockets on loopback, with the HTTP
transport and the scheduler of a running grange (runtime.py).
"""
from __future__ import annotations

import ast
import hashlib
import os
import random
import socket
import subprocess
import sys
import threading
import time
import unittest
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest import mock

from grange import gossip, keys
from grange.api_gossip import GossipApp, make_handler, parse_reply
from grange.clock import FakeClock, SystemClock
from grange.config import ERROR_TEXT_MAX, PROTO, Config
from grange.discovery import StaticDiscovery
from grange.gossip import Core, Result, choose_neighbours
from grange.httpbase import Server
from grange.model import GossipMessage, GrangeEntry, decode_json, encode_json, parse_gossip
from grange.runtime import HttpTransport, Scheduler, shutdown, startup
from grange.state import Store
from grange.stats import Stats

from helpers import GROUP, Logs, board, listed, make_store
from keysupport import EXAMPLE, Lead, Reader, Signer, agent, needs_openssl
from sim.harness import Sim

STAGING = "staging"
READ_ONLY = keys.READ_ONLY_AGENT                                # R4.24: the kind of a read-only agent's key entry
EXAMPLE_KEY = EXAMPLE["group_superuser_public_key"]             # a super user key that is nobody's here


def ip(i: int) -> str:
    return f"100.64.0.{i}:7789"


def host(addr: str) -> str:
    return addr.rpartition(":")[0]


OWN, ALICE, IVAN, FRANK = ip(5), ip(6), ip(7), ip(9)
TWELVE = [ip(i) for i in range(1, 13) if i != 5]                # the eleven others of a team of twelve
SEVEN = [ip(i) for i in (1, 2, 3, 4, 6, 7, 8)]                  # five neighbours and two more
NO_SENT = {"push": 0, "repair": 0, "probe": 0}

Sent = namedtuple("Sent", "addr msg expect_reply done")


class Discovery:
    """Discovery whose answer the test sets. An exception as the answer is a
    refresh that fails."""

    def __init__(self, peers=None):
        self.answer = dict(peers or {})
        self.hostnames = {}
        self.calls = 0

    def peers(self) -> dict:
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return dict(self.answer)


class Transport:
    """Keeps what the core sends; the test reports each result itself."""

    def __init__(self):
        self.sent = []

    def send(self, addr, msg, expect_reply, done) -> None:
        self.sent.append(Sent(addr, msg, expect_reply, done))


def wire(msg: GossipMessage) -> GossipMessage:
    """A message as it arrives: written to JSON and read again."""
    return parse_gossip(decode_json(encode_json(msg.to_json())))


class Rig:
    """One grange, Don's by default, at 100.64.0.5: the real Store, Core, and
    gossip handler on a fake clock. `peers` is the discovered set: a list of
    addresses, all hinted online, or {address: hint}."""

    def __init__(self, peers=(), gid="djp3", own=OWN, groups=None, superuser_key="", seed=1, refresh=True, **cfg):
        self.clock = FakeClock()
        self.store = make_store(gid, self.clock, superuser_key=superuser_key, groups=groups, **cfg)
        self.cfg = self.store.cfg
        self.discovery = Discovery(peers if isinstance(peers, dict) else {a: True for a in peers})
        self.transport = Transport()
        self.stats = Stats(self.clock)
        self.logs = Logs()
        self.core = Core(self.store, self.cfg, self.clock, self.transport, self.discovery, own, stats=self.stats,
                         rng=random.Random(seed), log=self.logs.append)
        self.app = GossipApp(self.store, self.core, self.stats, self.cfg, allow_source=lambda source: True,
                             log=self.logs.append)
        if refresh:
            self.core.refresh_discovery()

    # ------------------------------------------------------------- other granges
    def peer(self, gid: str, groups=None):
        """Another grange's Store, carrying this grange's groups unless told otherwise."""
        return make_store(gid, self.clock, groups=groups if groups is not None else self.cfg.groups)

    def hear(self, msg: GossipMessage, addr: str) -> tuple:
        """A message arrives from `addr`: (status, body)."""
        return self.app.handle(host(addr), encode_json(msg.to_json()))

    def push_from(self, peer, addr: str, group: str = GROUP, granges=None, entries=(), statements=()) -> list:
        """`peer` pushes from `addr`: its own entry when nothing is given.
        Returns the statuses answered."""
        if granges is None and not entries and not statements:
            granges = {peer.grange_id: peer.own_entry()}
        return [self.hear(msg, addr)[0] for msg in peer.push_messages(group, granges, entries, statements)]

    def repair_from(self, peer, addr: str, group: str = GROUP) -> tuple:
        """`peer` repairs with this grange from `addr`: (status, body)."""
        return self.hear(peer.repair_request(group), addr)

    # ------------------------------------------------------ what the core has sent
    def take(self) -> list:
        """Everything sent since the last call."""
        sent, self.transport.sent = self.transport.sent, []
        return sent

    def answer(self, sent: Sent, peer) -> None:
        """`peer` answers a repair this grange sent, and the answer comes back."""
        reply = encode_json(peer.answer_repair(wire(sent.msg), source=self.core.own).to_json())
        request = encode_json(sent.msg.to_json())
        sent.done(Result(True, 200, parse_reply(reply, self.cfg, sent.msg.group), "", len(request), len(reply)))

    def deliver(self, sent: Sent, peer) -> None:
        """`peer` takes a push this grange sent, and its 204 comes back."""
        peer.take_push(wire(sent.msg), source=self.core.own)
        sent.done(Result(True, 204, None, "", len(encode_json(sent.msg.to_json())), 0))

    def ok(self, sent: Sent) -> None:
        sent.done(Result(True, 204))

    def fail(self, sent: Sent, status=None, error="", groups=None) -> None:
        sent.done(Result(False, status, None, error or ("timeout" if status is None else ""), 0, 0, groups))

    # ----------------------------------------------------------------------- time
    def run(self, seconds: float) -> None:
        """Let the clock run, calling the core at each of its deadlines."""
        end = self.clock.monotonic() + seconds
        while True:
            deadline = self.core.tick()
            if deadline > end:
                break
            self.clock.advance(max(0.0, deadline - self.clock.monotonic()))
        self.clock.advance(end - self.clock.monotonic())

    def expire(self, seconds: float) -> list:
        self.clock.advance(seconds)
        return self.store.expire()

    # -------------------------------------------------------------------- reading
    def view(self, addr: str, group: str = GROUP) -> dict:
        return {p["address"]: p for p in self.core.mesh_view(group)["peers"]}[addr]

    def roles(self, group: str = GROUP) -> dict:
        return {p["address"]: p["role"] for p in self.core.mesh_view(group)["peers"]}


def pushes(sent: list) -> list:
    return [s for s in sent if not s.expect_reply]


def repairs(sent: list) -> list:
    return [s for s in sent if s.expect_reply]


# ============================================================== choosing neighbours

class NeighbourChoiceTest(unittest.TestCase):
    """R6.10: the successor of the own address in sorted order, plus the
    FANOUT - 1 other live addresses with the lowest SHA-256."""

    def test_the_successor_and_four_more(self):
        nbrs = choose_neighbours("djp3", OWN, TWELVE, 5)
        self.assertEqual(len(nbrs), 5)
        self.assertEqual(len(set(nbrs)), 5)
        self.assertEqual(nbrs[0], ALICE)
        self.assertTrue(set(nbrs) <= set(TWELVE))
        self.assertEqual(choose_neighbours("djp3", OWN, list(reversed(TWELVE)), 5), nbrs)      # stable

    def test_sorted_order_is_byte_order_of_host_and_port(self):
        """Byte by byte: "100.64.0.10:7789" < "100.64.0.1:7789" < "100.64.0.2:7789"."""
        live = [ip(10), ip(2), ip(1)]
        self.assertEqual(choose_neighbours("x", ip(10), [ip(2), ip(1)], 1), [ip(1)])
        self.assertEqual(choose_neighbours("x", ip(1), [ip(10), ip(2)], 1), [ip(2)])
        self.assertEqual(choose_neighbours("x", ip(2), [ip(10), ip(1)], 1), [ip(10)])          # it wraps
        self.assertEqual(sorted(live), [ip(10), ip(1), ip(2)])

    def test_successor_edges_form_one_ring(self):
        live = [ip(i) for i in range(1, 31)]
        seen, cur = [], live[0]
        for _ in live:
            seen.append(cur)
            cur = choose_neighbours(f"g{cur}", cur, [a for a in live if a != cur], 5)[0]
        self.assertEqual(sorted(seen), sorted(live))
        self.assertEqual(cur, live[0])

    def test_the_four_are_the_lowest_sha256_of_the_id_joined_to_the_address(self):
        """The requirement does not say what joins the two, so any one way of
        joining them will do, as long as it is the same way every time."""
        rng = random.Random(3)
        cases = []
        for trial in range(25):
            own = f"100.64.1.{trial + 1}:7789"
            live = rng.sample([ip(i) for i in range(1, 60)], rng.randint(8, 40))
            cases.append((f"grange-{trial}", own, live, choose_neighbours(f"grange-{trial}", own, live, 5)))

        def fits(joined_by: str) -> bool:
            for own_id, own, live, nbrs in cases:
                others = [a for a in live if a != nbrs[0]]
                ranked = sorted(others, key=lambda a: hashlib.sha256(f"{own_id}{joined_by}{a}".encode()).digest())
                if ranked[:4] != nbrs[1:]:
                    return False
            return True

        joins = ["", "/", ":", " ", "@", "|", "-", "+", ",", ";", "#", "_", ".", "\n", "\t"]
        self.assertTrue(any(fits(j) for j in joins),
                        "the four ranked neighbours are not the lowest sha256(id, joined to, address) for any of "
                        f"the joins tried: {joins!r}")

    def test_the_choice_differs_from_grange_to_grange(self):
        live = [ip(i) for i in range(1, 41)]
        a = set(choose_neighbours("alice", "100.64.9.9:7789", live, 5)[1:])
        b = set(choose_neighbours("bob", "100.64.9.9:7789", live, 5)[1:])
        self.assertNotEqual(a, b)

    def test_one_peer_joining_or_leaving_changes_at_most_one_neighbour(self):
        rng = random.Random(7)
        everyone = [ip(i) for i in range(1, 61)]
        for trial in range(300):
            live = rng.sample(everyone, rng.randint(3, 40))
            own = f"100.64.1.{rng.randint(1, 60)}:7789"
            before = set(choose_neighbours(f"g{trial}", own, live, 5))
            leaving = rng.choice(live)
            after_leave = set(choose_neighbours(f"g{trial}", own, [a for a in live if a != leaving], 5))
            self.assertLessEqual(len(before - after_leave), 1)
            self.assertLessEqual(len(after_leave - before), 1)
            joining = rng.choice([a for a in everyone if a not in live])
            after_join = set(choose_neighbours(f"g{trial}", own, live + [joining], 5))
            self.assertLessEqual(len(before - after_join), 1)
            self.assertLessEqual(after_join - before, {joining})

    def test_fewer_live_than_fanout_are_all_neighbours(self):
        three = [ip(1), ip(2), ip(3)]
        self.assertEqual(sorted(choose_neighbours("g", FRANK, three, 5)), sorted(three))
        self.assertEqual(choose_neighbours("g", FRANK, [], 5), [])

    def test_fanout_counts_the_successor(self):
        for fanout in (1, 2, 3, 5, 8):
            nbrs = choose_neighbours("djp3", OWN, TWELVE, fanout)
            self.assertEqual((len(nbrs), nbrs[0]), (fanout, ALICE))

    def test_the_choice_is_the_same_in_another_process(self):
        """Python's own hash() is salted for each process and must not be used."""
        code = ("from grange.gossip import choose_neighbours\n"
                "print(choose_neighbours('djp3', '100.64.0.5:7789', "
                "[f'100.64.0.{i}:7789' for i in range(1, 41) if i != 5], 5))")
        content = str(Path(gossip.__file__).resolve().parents[1])
        answers = set()
        for seed in ("1", "2", "3"):
            env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=content, PYTHONDONTWRITEBYTECODE="1")
            done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
            answers.add(done.stdout.strip())
        self.assertEqual(len(answers), 1, answers)
        here = choose_neighbours("djp3", OWN, [ip(i) for i in range(1, 41) if i != 5], 5)
        self.assertEqual(ast.literal_eval(answers.pop()), here)


# ==================================================================== the live set

class LiveSetTest(unittest.TestCase):
    """R6.10: which discovered addresses are live in a group."""

    def test_until_discovery_has_answered_the_live_set_is_empty(self):
        rig = Rig([ALICE, IVAN], refresh=False)
        self.assertEqual((rig.core.live(GROUP), rig.core.neighbours(GROUP)), ([], []))
        rig.discovery.answer = OSError("the daemon did not answer")
        rig.core.refresh_discovery()
        self.assertEqual((rig.core.live(GROUP), rig.core.neighbours(GROUP)), ([], []))
        rig.run(29)
        self.assertEqual(rig.transport.sent, [])                             # and nobody can be asked

    def test_an_online_hint_alone_makes_an_address_live(self):
        """Case (b): no entry is held for it."""
        rig = Rig({ALICE: True, FRANK: False, IVAN: True})
        self.assertEqual(rig.core.live(GROUP), [ALICE, IVAN])
        self.assertEqual(rig.roles()[FRANK], "outside")

    def test_an_address_bound_to_an_unexpired_entry_is_live_whatever_its_hint(self):
        """Case (a)."""
        rig = Rig({FRANK: False})
        self.assertEqual(rig.core.live(GROUP), [])
        self.assertEqual(rig.push_from(rig.peer("frank"), FRANK), [204])
        self.assertEqual(rig.core.live(GROUP), [FRANK])

    def test_once_the_entry_expires_the_hint_decides_again(self):
        """Case (b) applies at all times, not only before the first entry."""
        rig = Rig({FRANK: False})
        rig.push_from(rig.peer("frank"), FRANK)
        self.assertEqual(rig.expire(61), ["frank"])
        self.assertEqual(rig.core.live(GROUP), [])
        rig.discovery.answer = {FRANK: True}
        rig.core.refresh_discovery()
        self.assertEqual(rig.core.live(GROUP), [FRANK])

    def test_an_entry_held_for_an_id_makes_no_address_live_until_one_is_bound_to_it(self):
        rig = Rig({ALICE: True, FRANK: False})
        alice, frank = rig.peer("alice"), rig.peer("frank")
        rig.push_from(alice, ALICE, granges={"frank": frank.own_entry()})      # heard of from Alice
        self.assertEqual(listed(rig.store), {"frank"})
        self.assertIsNone(rig.view(FRANK)["id"])
        self.assertEqual(rig.core.live(GROUP), [ALICE])

    def test_a_failed_address_is_outside_in_either_case(self):
        rig = Rig({ALICE: True, FRANK: False})
        rig.push_from(rig.peer("frank"), FRANK)
        self.assertEqual(rig.core.live(GROUP), [ALICE, FRANK])
        for addr in (ALICE, FRANK):
            rig.core.repair(addr, GROUP)
            rig.fail(rig.take()[-1])
        self.assertEqual(rig.core.live(GROUP), [])
        self.assertEqual(rig.roles(), {ALICE: "outside", FRANK: "outside"})

    def test_this_granges_own_address_is_not_a_peer(self):
        rig = Rig([OWN, ALICE])
        self.assertEqual(rig.core.live(GROUP), [ALICE])
        self.assertEqual([p["address"] for p in rig.core.mesh_view(GROUP)["peers"]], [ALICE])

    def test_an_address_no_longer_discovered_is_no_longer_live(self):
        rig = Rig([ALICE, IVAN])
        rig.push_from(rig.peer("ivan"), IVAN)
        rig.discovery.answer = {ALICE: True}
        rig.core.refresh_discovery()
        self.assertEqual(rig.core.live(GROUP), [ALICE])
        self.assertEqual(rig.core.neighbours(GROUP), [ALICE])


class NeighboursTest(unittest.TestCase):
    """R6.10: the neighbours the core keeps for a group."""

    def test_the_successor_first_then_four_ranked(self):
        rig = Rig(TWELVE)
        nbrs = rig.core.neighbours(GROUP)
        self.assertEqual(nbrs, choose_neighbours("djp3", OWN, TWELVE, 5))
        self.assertEqual((nbrs[0], len(nbrs)), (ALICE, 5))

    def test_they_stay_as_they_are_while_the_live_set_does(self):
        rig = Rig(TWELVE)
        nbrs = rig.core.neighbours(GROUP)
        for _ in range(20):
            rig.run(17)                                                      # repairs, heartbeats, refreshes
            self.assertEqual(rig.core.neighbours(GROUP), nbrs)
        self.assertGreater(rig.discovery.calls, 5)

    def test_nothing_is_recomputed_from_tick_to_tick(self):
        rig = Rig(TWELVE)
        rig.core.neighbours(GROUP)
        with mock.patch.object(gossip, "choose_neighbours", wraps=gossip.choose_neighbours) as chosen:
            rig.run(29)                                                      # nine repair ticks, no refresh
            for _ in range(50):
                rig.core.neighbours(GROUP)
                rig.core.repair_peer(GROUP)
        self.assertEqual(chosen.call_count, 0)

    def test_a_neighbour_that_fails_is_replaced_and_the_other_four_stay(self):
        rig = Rig(TWELVE)
        before = rig.core.neighbours(GROUP)
        gone = before[2]
        rig.core.push(gone, GROUP, {"djp3": rig.store.own_entry()})
        rig.fail(rig.take()[-1])
        after = rig.core.neighbours(GROUP)
        self.assertNotIn(gone, after)
        self.assertEqual([a for a in before if a != gone], after[:4])
        self.assertEqual(len(after), 5)
        rig.core.refresh_discovery()                                         # hinted online: the mark clears
        self.assertEqual(rig.core.neighbours(GROUP), before)

    def test_the_successor_fails_and_the_next_address_in_order_takes_over(self):
        rig = Rig(TWELVE)
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.fail(rig.take()[-1])
        self.assertEqual(rig.core.neighbours(GROUP)[0], IVAN)

    def test_only_live_addresses_are_neighbours(self):
        hints = {a: True for a in TWELVE}
        hints[ALICE] = False
        rig = Rig(hints)
        nbrs = rig.core.neighbours(GROUP)
        self.assertNotIn(ALICE, nbrs)
        self.assertEqual((nbrs[0], len(nbrs)), (IVAN, 5))

    def test_fewer_live_than_fanout(self):
        rig = Rig([ALICE, IVAN, FRANK])
        self.assertEqual(sorted(rig.core.neighbours(GROUP)), [ALICE, IVAN, FRANK])
        self.assertEqual(rig.core.neighbours(GROUP)[0], ALICE)

    def test_fanout_is_configuration(self):
        rig = Rig(TWELVE, fanout=2)
        self.assertEqual(len(rig.core.neighbours(GROUP)), 2)
        self.assertEqual(rig.core.neighbours(GROUP)[0], ALICE)


class RepairPeerTest(unittest.TestCase):
    """R6.10: the repair peer is drawn uniformly from the whole live set,
    neighbours included (decision 83)."""

    def test_from_the_whole_live_set_neighbours_included(self):
        rig = Rig(TWELVE)
        nbrs = set(rig.core.neighbours(GROUP))
        picks = Counter(rig.core.repair_peer(GROUP) for _ in range(11000))
        self.assertEqual(set(picks), set(TWELVE))
        self.assertTrue(nbrs <= set(picks))
        for addr, n in picks.items():                                        # uniformly: about 1000 each
            self.assertTrue(850 < n < 1150, (addr, n))

    def test_with_seven_granges_live_every_one_of_the_six_others_is_drawn(self):
        """The first rule kept repairs away from neighbours, which with
        FANOUT + 2 granges live left each grange one peer to repair with."""
        rig = Rig([ip(i) for i in (1, 2, 3, 4, 6, 7)])
        self.assertEqual(len(rig.core.neighbours(GROUP)), 5)
        picks = Counter(rig.core.repair_peer(GROUP) for _ in range(6000))
        self.assertEqual(set(picks), {ip(i) for i in (1, 2, 3, 4, 6, 7)})
        for addr, n in picks.items():
            self.assertTrue(850 < n < 1150, (addr, n))

    def test_with_fewer_live_than_fanout(self):
        rig = Rig([ALICE, IVAN, FRANK])
        picks = Counter(rig.core.repair_peer(GROUP) for _ in range(3000))
        self.assertEqual(set(picks), {ALICE, IVAN, FRANK})
        for addr, n in picks.items():
            self.assertTrue(850 < n < 1150, (addr, n))

    def test_never_an_address_outside_the_live_set(self):
        hints = {a: True for a in TWELVE}
        hints[ip(1)] = hints[ip(2)] = False
        rig = Rig(hints)
        rig.core.repair(ip(3), GROUP)
        rig.fail(rig.take()[-1])                                             # and one marked failed
        picks = {rig.core.repair_peer(GROUP) for _ in range(2000)}
        self.assertEqual(picks & {ip(1), ip(2), ip(3)}, set())
        self.assertEqual(picks, set(rig.core.live(GROUP)))

    def test_nobody_when_the_live_set_is_empty(self):
        rig = Rig({ALICE: False})
        self.assertIsNone(rig.core.repair_peer(GROUP))


class ProbeTest(unittest.TestCase):
    """R6.10: every DISCOVERY_SECONDS, and on every repair tick while the live
    set is empty, one repair attempt to a random discovered address outside
    the live set, whatever its hint and failed mark say."""

    def test_one_probe_at_every_discovery_refresh(self):
        rig = Rig({ALICE: True, IVAN: True, FRANK: False})
        rig.run(29)
        self.assertEqual(rig.core.mesh_view(GROUP)["sent"]["probe"], 0)
        self.assertTrue(all(s.addr in (ALICE, IVAN) for s in rig.take()))    # repairs go to the live
        for n in (1, 2, 3, 4):
            rig.run(30)
            self.assertEqual(rig.core.mesh_view(GROUP)["sent"]["probe"], n)
            self.assertEqual(rig.view(FRANK)["sent"], {"push": 0, "repair": 0, "probe": n})
        to_frank = [s for s in rig.take() if s.addr == FRANK]
        self.assertEqual(len(to_frank), 4)
        for s in to_frank:                                                   # a probe is a repair attempt
            self.assertTrue(s.expect_reply and s.msg.is_repair)
            self.assertIn("djp3", s.msg.granges)

    def test_no_probe_while_every_discovered_address_is_live(self):
        rig = Rig([ALICE, IVAN, FRANK])
        rig.run(200)
        self.assertEqual(rig.core.mesh_view(GROUP)["sent"]["probe"], 0)

    def test_it_tries_an_address_whatever_its_hint_and_its_mark_say(self):
        """One address hinted offline, and one that is bound to a held entry,
        hinted offline, and marked failed."""
        rig = Rig({ALICE: True, IVAN: False, FRANK: False})
        rig.push_from(rig.peer("frank"), FRANK)
        rig.core.repair(FRANK, GROUP)
        rig.fail(rig.take()[-1])
        self.assertEqual((rig.view(FRANK)["failed"], rig.view(FRANK)["hint"]), (True, False))
        rig.run(40 * 30)
        probes = {a: rig.view(a)["sent"]["probe"] for a in (ALICE, IVAN, FRANK)}
        self.assertEqual(probes[ALICE], 0)
        self.assertEqual(probes[IVAN] + probes[FRANK], 40)
        self.assertGreater(probes[IVAN], 8)                                  # a random one of the two
        self.assertGreater(probes[FRANK], 8)

    def test_while_the_live_set_is_empty_a_probe_goes_out_on_every_repair_tick(self):
        rig = Rig({ALICE: False, IVAN: False, FRANK: False})
        rig.run(29)                                                          # repair ticks at 3, 6, ... 27
        sent = rig.take()
        self.assertEqual(len(sent), 9)
        self.assertEqual(rig.core.mesh_view(GROUP)["sent"], {"push": 0, "repair": 0, "probe": 9})
        self.assertTrue(all(s.expect_reply and s.msg.is_repair for s in sent))
        self.assertGreater(len({s.addr for s in sent}), 1)                   # a random discovered address

    def test_a_probe_that_is_answered_brings_the_address_back(self):
        rig = Rig({ALICE: True, FRANK: False})
        frank = rig.peer("frank")
        rig.run(30)
        (probe,) = [s for s in rig.take() if s.addr == FRANK]
        self.assertEqual(rig.roles()[FRANK], "outside")
        rig.answer(probe, frank)
        self.assertEqual(rig.view(FRANK)["id"], "frank")
        self.assertIn(FRANK, rig.core.live(GROUP))                           # bound to a held entry: case (a)
        self.assertNotEqual(rig.roles()[FRANK], "outside")
        self.assertIn("djp3", listed(frank))

    def test_an_address_known_not_to_carry_the_group_is_not_probed_for_it(self):
        """R5.39, R6.10."""
        rig = Rig({ALICE: True, FRANK: False}, groups=((GROUP, ""), (STAGING, "")))
        rig.core.repair(FRANK, STAGING)
        rig.fail(rig.take()[-1], 409, "this grange does not carry the group the message is about", groups=(GROUP,))
        rig.run(300)
        self.assertEqual(rig.view(FRANK, STAGING)["sent"], {"push": 0, "repair": 1, "probe": 0})
        self.assertEqual(rig.view(FRANK, GROUP)["sent"]["probe"], 10)        # and it is for the group it may carry


# ==================================================================== failed marks

class FailedMarkTest(unittest.TestCase):
    """R6.20: a request that does not get a 2xx answer marks the address
    failed for the group it was about."""

    def failed(self, rig, addr=ALICE, group=GROUP) -> bool:
        return rig.view(addr, group)["failed"]

    def test_any_request_without_a_2xx_answer_marks_the_address(self):
        for status in (None, 400, 403, 409, 413, 500, 503):
            for kind in ("push", "repair"):
                rig = Rig([ALICE, IVAN])
                if kind == "push":
                    rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
                else:
                    rig.core.repair(ALICE, GROUP)
                self.assertFalse(self.failed(rig))
                rig.fail(rig.take()[-1], status)
                self.assertTrue(self.failed(rig), (status, kind))
                self.assertEqual(rig.core.live(GROUP), [IVAN], (status, kind))
                self.assertEqual(rig.roles()[ALICE], "outside")

    def test_a_later_successful_request_to_it_clears_the_mark(self):
        rig = Rig([ALICE, IVAN])
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1])
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.ok(rig.take()[-1])
        self.assertFalse(self.failed(rig))
        self.assertIn(ALICE, rig.core.live(GROUP))
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        self.assertTrue(self.failed(rig))
        rig.core.repair(ALICE, GROUP)
        rig.answer(rig.take()[-1], rig.peer("alice"))
        self.assertFalse(self.failed(rig))

    def test_an_accepted_request_from_it_clears_the_mark(self):
        for incoming in ("push", "repair"):
            rig = Rig([ALICE, IVAN])
            alice = rig.peer("alice")
            rig.core.repair(ALICE, GROUP)
            rig.fail(rig.take()[-1])
            if incoming == "push":
                self.assertEqual(rig.push_from(alice, ALICE), [204])
            else:
                self.assertEqual(rig.repair_from(alice, ALICE)[0], 200)
            self.assertFalse(self.failed(rig), incoming)

    def test_a_refused_request_from_it_does_not(self):
        rig = Rig([ALICE, IVAN])
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1])
        other = rig.peer("alice")
        msg = other.repair_request(GROUP)
        msg.proto = PROTO + 1
        self.assertEqual(rig.hear(msg, ALICE)[0], 409)
        self.assertTrue(self.failed(rig))

    def test_the_next_refresh_that_reports_it_online_clears_the_mark(self):
        rig = Rig({ALICE: True, IVAN: True, FRANK: False})
        for addr in (ALICE, FRANK):
            rig.core.repair(addr, GROUP)
            rig.fail(rig.take()[-1])
        rig.core.refresh_discovery()
        self.assertFalse(self.failed(rig, ALICE))
        self.assertTrue(self.failed(rig, FRANK))                             # reported offline: the mark stays
        self.assertEqual(rig.core.live(GROUP), [ALICE, IVAN])

    def test_a_refresh_that_fails_clears_nothing(self):
        rig = Rig([ALICE, IVAN])
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1])
        rig.discovery.answer = OSError("the daemon did not answer")
        rig.core.refresh_discovery()
        self.assertTrue(self.failed(rig))

    def test_a_mark_is_for_the_group_the_request_was_about(self):
        rig = Rig([ALICE, IVAN], groups=((GROUP, ""), (STAGING, "")))
        rig.core.repair(ALICE, STAGING)
        rig.fail(rig.take()[-1], 503)
        self.assertTrue(self.failed(rig, ALICE, STAGING))
        self.assertFalse(self.failed(rig, ALICE, GROUP))
        self.assertEqual((rig.core.live(STAGING), rig.core.live(GROUP)), ([IVAN], [ALICE, IVAN]))
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, GROUP)                                   # accepted, about the other group
        self.assertTrue(self.failed(rig, ALICE, STAGING))
        rig.push_from(alice, ALICE, STAGING)
        self.assertFalse(self.failed(rig, ALICE, STAGING))

    def test_a_409_from_an_address_that_does_not_carry_the_group_is_no_mark(self):
        """R6.20, R5.39: no refresh should bring it back; it is known not to
        carry the group, and it stays live in the group the two share."""
        rig = Rig([ALICE, IVAN], groups=((GROUP, ""), (STAGING, "")))
        rig.core.repair(ALICE, STAGING)
        rig.fail(rig.take()[-1], 409, "this grange does not carry the group the message is about", groups=(GROUP,))
        seen = rig.view(ALICE, STAGING)
        self.assertEqual((seen["failed"], seen["carries"], seen["role"]), (False, False, "outside"))
        self.assertEqual((rig.core.live(STAGING), rig.core.live(GROUP)), ([IVAN], [ALICE, IVAN]))
        rig.core.refresh_discovery()                                         # hinted online, and still outside
        self.assertEqual(rig.core.live(STAGING), [IVAN])

    @needs_openssl
    def test_a_repair_answer_with_a_forged_statement_is_not_used_and_the_exchange_has_failed(self):
        """R5.41, R6.20: nothing in the answer is merged."""
        boss, crook = Signer(), Signer()
        rig = Rig([ALICE, IVAN], superuser_key=boss.public)
        lead = Lead(boss, "alice-web")
        forged = crook.statement("alice-web", 1, rig.store.now_ms() + 300_000, [agent("not hers")])
        answer = GossipMessage(proto=PROTO, group=GROUP, sender="alice", granges={"alice": GrangeEntry(77, 3)},
                               digest={"alice-web": (1, 1)}, read_only_digest={}, key_entries=(lead.entry,),
                               statements=(forged,), superuser_hash=rig.cfg.superuser_hash(GROUP))
        rig.core.repair(ALICE, GROUP)
        rig.take()[-1].done(Result(True, 200, wire(answer)))
        seen = rig.view(ALICE)
        self.assertEqual((seen["failed"], seen["fails"], seen["id"], seen["last_ok_age_s"]), (True, 1, None, None))
        self.assertEqual(listed(rig.store), set())
        self.assertIsNone(rig.store.key_entry(GROUP, "alice-web"))
        self.assertEqual(board(rig.store), {})
        self.assertEqual(pushes(rig.take()), [])                             # and nothing is pushed on

    @needs_openssl
    def test_a_repair_answer_with_a_read_only_agents_entry_nobody_signed_is_not_used_either(self):
        """R5.41, R6.20, R4.24: an entry that is not verified, a read-only
        agent's as much as a lead agent's, and the good entry beside it is
        not merged."""
        boss, crook = Signer(), Signer()
        rig = Rig([ALICE, IVAN], superuser_key=boss.public)
        lead = Lead(boss, "alice-web")
        for bad in (crook.read_only_entry("alice-frolic"),
                    # a lead agent's entry sent as a read-only agent's: signed, and over another text
                    replace(boss.entry("alice-frolic"), kind=READ_ONLY)):
            answer = GossipMessage(proto=PROTO, group=GROUP, sender="alice", granges={"alice": GrangeEntry(77, 3)},
                                   digest={"alice-web": (1, 0)}, read_only_digest={"alice-frolic": 1},
                                   key_entries=(lead.entry, bad), superuser_hash=rig.cfg.superuser_hash(GROUP))
            rig.core.repair(ALICE, GROUP)
            rig.take()[-1].done(Result(True, 200, wire(answer)))
            seen = rig.view(ALICE)
            self.assertEqual((seen["failed"], seen["id"], seen["last_ok_age_s"]), (True, None, None))
            self.assertEqual(listed(rig.store), set())
            self.assertIsNone(rig.store.key_entry(GROUP, "alice-web"))
            self.assertIsNone(rig.store.key_entry(GROUP, "alice-frolic", READ_ONLY))
            self.assertEqual(pushes(rig.take()), [])
        self.assertEqual(rig.view(ALICE)["fails"], 2)


# ========================================================================= binding

class BindingTest(unittest.TestCase):
    """R6.19: an address is bound to a grange id by `sending_grange` in the
    most recent successful exchange with it, in either direction."""

    def test_no_id_until_an_exchange_has_bound_one(self):
        rig = Rig([ALICE])
        self.assertIsNone(rig.view(ALICE)["id"])
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1])
        self.assertIsNone(rig.view(ALICE)["id"])

    def test_the_answer_to_a_request_this_grange_sent_binds_it(self):
        rig = Rig([ALICE])
        rig.core.repair(ALICE, GROUP)
        rig.answer(rig.take()[-1], rig.peer("alice"))
        self.assertEqual(rig.view(ALICE)["id"], "alice")
        self.assertEqual(listed(rig.store), {"alice"})

    def test_an_accepted_request_from_the_address_binds_it(self):
        rig = Rig([ALICE, IVAN])
        rig.push_from(rig.peer("alice"), ALICE)
        rig.repair_from(rig.peer("ivan"), IVAN)
        self.assertEqual((rig.view(ALICE)["id"], rig.view(IVAN)["id"]), ("alice", "ivan"))

    def test_a_refused_request_binds_nothing(self):
        rig = Rig([ALICE])
        msg = rig.peer("zed").repair_request(GROUP)
        msg.superuser_hash = "sha256:" + "0" * 64
        self.assertEqual(rig.hear(msg, ALICE)[0], 409)
        self.assertIsNone(rig.view(ALICE)["id"])

    def test_the_most_recent_successful_exchange_decides_and_the_change_is_logged_once(self):
        rig = Rig([ALICE])
        rig.push_from(rig.peer("alice"), ALICE)
        robert = rig.peer("robert")
        for _ in range(3):
            rig.push_from(robert, ALICE)
            robert.bump()
        self.assertEqual(rig.view(ALICE)["id"], "robert")
        said = [m for m in rig.logs if ALICE in m and "robert" in m]
        self.assertEqual(len(said), 1, said)
        rig.core.repair(ALICE, GROUP)
        rig.answer(rig.take()[-1], rig.peer("alice"))                        # and back, by an answer this time
        self.assertEqual(rig.view(ALICE)["id"], "alice")

    def test_a_failed_exchange_leaves_the_binding_as_it_was(self):
        rig = Rig([ALICE])
        rig.push_from(rig.peer("alice"), ALICE)
        msg = rig.peer("zed").repair_request(GROUP)
        msg.proto = PROTO + 1
        rig.hear(msg, ALICE)
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        self.assertEqual(rig.view(ALICE)["id"], "alice")

    def test_an_exchange_about_any_group_binds_the_address_for_every_group(self):
        rig = Rig([ALICE], groups=((GROUP, ""), (STAGING, "")))
        rig.push_from(rig.peer("alice"), ALICE, STAGING)
        self.assertEqual((rig.view(ALICE, GROUP)["id"], rig.view(ALICE, STAGING)["id"]), ("alice", "alice"))

    def test_the_sidecar_hostname_is_a_hint_only_and_a_disagreement_is_logged_once(self):
        rig = Rig([ALICE, IVAN])
        rig.discovery.hostnames = {ALICE: "grange-robert", IVAN: "grange-ivan"}
        alice, ivan = rig.peer("alice"), rig.peer("ivan")
        for _ in range(3):
            rig.push_from(alice, ALICE)
            rig.push_from(ivan, IVAN)
            alice.bump()
            ivan.bump()
        self.assertEqual(rig.view(ALICE)["id"], "alice")                     # what its messages say
        self.assertEqual(rig.view(ALICE)["hostname"], "grange-robert")
        said = [m for m in rig.logs if "robert" in m]
        self.assertEqual(len(said), 1, said)
        self.assertEqual([m for m in rig.logs if "ivan" in m], [])           # one that agrees is not logged

    def test_topology_goes_by_address_and_the_list_of_granges_by_id(self):
        """Whatever the grange at the next address calls itself, that address
        is the successor."""
        rig = Rig(TWELVE)
        rig.push_from(rig.peer("zed"), ALICE)
        self.assertEqual(rig.core.neighbours(GROUP)[0], ALICE)
        self.assertEqual(listed(rig.store), {"zed"})


# ============================================================ pushing an entry on

class ForwardOnceTest(unittest.TestCase):
    """R6.12: an entry in `granges` that makes a grange known, brings a later
    incarnation, brings back one that was removed, or says it is leaving, is
    pushed once to all neighbours except the one it came from. A later counter
    alone is a heartbeat, and is not pushed on."""

    def setUp(self):
        self.rig = Rig(SEVEN)
        self.nbrs = self.rig.core.neighbours(GROUP)
        self.pool = [a for a in SEVEN if a not in self.nbrs]
        self.assertEqual((len(self.nbrs), len(self.pool)), (5, 2))
        self.relay = self.rig.peer("relay")

    def tell(self, addr: str, gid: str, entry: GrangeEntry) -> list:
        """A push from `addr` with one entry in it. Returns what the core sent."""
        self.assertEqual(self.rig.push_from(self.relay, addr, granges={gid: entry}), [204])
        return self.rig.take()

    def assert_pushed_on(self, sent: list, to: list, gid: str, entry: GrangeEntry) -> None:
        self.assertEqual(sorted(s.addr for s in sent), sorted(to))
        for s in sent:
            self.assertFalse(s.expect_reply)                                 # a push
            self.assertIsNone(s.msg.digest)
            self.assertEqual(s.msg.granges, {gid: entry})
            self.assertEqual((s.msg.key_entries, s.msg.statements), ((), ()))
            self.assertEqual((s.msg.group, s.msg.sender, s.msg.proto), (GROUP, "djp3", PROTO))

    def test_an_entry_that_makes_a_grange_known(self):
        entry = GrangeEntry(100, 4)
        source = self.nbrs[1]
        sent = self.tell(source, "carol", entry)                             # driven by the event: no tick
        self.assert_pushed_on(sent, [a for a in self.nbrs if a != source], "carol", entry)
        self.assertEqual(self.tell(self.nbrs[2], "carol", entry), [])        # once
        self.assertEqual(self.tell(self.pool[0], "carol", entry), [])

    def test_from_a_source_that_is_no_neighbour_it_goes_to_all_five(self):
        entry = GrangeEntry(100, 4)
        self.assert_pushed_on(self.tell(self.pool[0], "carol", entry), self.nbrs, "carol", entry)

    def test_a_later_counter_alone_is_a_heartbeat_and_is_not_pushed_on(self):
        self.tell(self.nbrs[0], "carol", GrangeEntry(100, 4))
        for counter in (5, 6, 30):
            self.assertEqual(self.tell(self.nbrs[1], "carol", GrangeEntry(100, counter)), [])
        held = self.rig.store.mesh_view(GROUP)["entries"]["carol"]
        self.assertEqual((held["incarnation"], held["counter"]), (100, 30))  # taken all the same

    def test_a_later_incarnation(self):
        self.tell(self.nbrs[0], "carol", GrangeEntry(100, 40))
        entry = GrangeEntry(200, 1)
        source = self.nbrs[3]
        self.assert_pushed_on(self.tell(source, "carol", entry), [a for a in self.nbrs if a != source],
                              "carol", entry)
        self.assertEqual(self.tell(self.nbrs[0], "carol", GrangeEntry(100, 41)), [])     # the old life: ignored

    def test_one_that_was_removed_and_comes_back(self):
        """R6.6: with a later counter, and not as a lagging copy."""
        self.tell(self.nbrs[0], "carol", GrangeEntry(100, 4))
        self.assertEqual(self.rig.expire(61), ["carol"])
        self.assertEqual(self.tell(self.nbrs[1], "carol", GrangeEntry(100, 4)), [])
        self.assertEqual(listed(self.rig.store), set())
        entry = GrangeEntry(100, 5)
        source = self.nbrs[1]
        self.assert_pushed_on(self.tell(source, "carol", entry), [a for a in self.nbrs if a != source],
                              "carol", entry)
        self.assertEqual(listed(self.rig.store), {"carol"})

    def test_one_that_says_it_is_leaving(self):
        """R6.5: taken, pushed on, and the grange removed at once."""
        self.tell(self.nbrs[0], "carol", GrangeEntry(100, 4))
        entry = GrangeEntry(100, 5, True)
        source = self.nbrs[4]
        self.assert_pushed_on(self.tell(source, "carol", entry), [a for a in self.nbrs if a != source],
                              "carol", entry)
        self.assertEqual(listed(self.rig.store), set())
        self.assertEqual(self.tell(self.nbrs[0], "carol", entry), [])        # once

    def test_a_leaving_entry_that_is_not_newer_removes_nothing_and_goes_nowhere(self):
        """R6.5: such as one from an older incarnation."""
        self.tell(self.nbrs[0], "carol", GrangeEntry(200, 4))
        self.assertEqual(self.tell(self.nbrs[1], "carol", GrangeEntry(100, 99, True)), [])
        self.assertEqual(listed(self.rig.store), {"carol"})

    def test_an_entry_learned_from_a_repair_request_is_pushed_on_too(self):
        carol = self.rig.peer("carol")
        source = self.pool[1]
        status, _ = self.rig.repair_from(carol, source)
        self.assertEqual(status, 200)
        self.assert_pushed_on(self.rig.take(), self.nbrs, "carol", carol.own_entry())

    def test_an_entry_learned_from_a_repair_answer_goes_to_every_neighbour_but_the_answerer(self):
        alice = self.rig.peer("alice")
        asked = self.nbrs[0]
        self.rig.core.repair(asked, GROUP)
        (request,) = self.rig.take()
        self.rig.answer(request, alice)
        self.assert_pushed_on(self.rig.take(), [a for a in self.nbrs if a != asked], "alice", alice.own_entry())

    def test_this_granges_own_heartbeat_is_never_pushed(self):
        """R6.2: it travels only in the lists that repairs carry."""
        self.rig.run(29)
        sent = self.rig.take()
        self.assertEqual(self.rig.store.counter, 3)                          # 1, and two heartbeats
        self.assertEqual(pushes(sent), [])
        self.assertEqual([s.msg.granges["djp3"].counter for s in repairs(sent)], [1, 1, 1, 2, 2, 2, 3, 3, 3])


# ============================================= key entries and statements, pushed on

@needs_openssl
class KeyAndStatementPushTest(unittest.TestCase):
    """R6.23: a key entry with a higher serial, or the first for a lead agent
    or a read-only agent, and a statement that is a change, are pushed once to
    all neighbours except the one they came from. A refresh is not pushed."""

    def setUp(self):
        self.boss = Signer()
        self.rig = Rig(SEVEN, superuser_key=self.boss.public)
        self.nbrs = self.rig.core.neighbours(GROUP)
        self.pool = [a for a in SEVEN if a not in self.nbrs]
        self.relay = self.rig.peer("relay")
        self.lead = Lead(self.boss, "alice-web")
        self.agents = [agent("acme-web-pr-98 fix tests", account="alice"),
                       agent("acme-web-pr-102 review", "waiting", account="alice")]

    def statement(self, agents=None, seconds=300, serial=None):
        return self.lead.statement(self.rig.store.now_ms() + seconds * 1000,
                                   self.agents if agents is None else agents, serial)

    def tell(self, addr, entries=(), statements=()) -> list:
        self.assertEqual(set(self.rig.push_from(self.relay, addr, entries=entries, statements=statements)), {204})
        return self.rig.take()

    def assert_pushed(self, sent, to, entries=(), statements=()) -> None:
        self.assertEqual(sorted({s.addr for s in sent}), sorted(to))
        for addr in to:
            mine = [s for s in sent if s.addr == addr]
            self.assertTrue(all(not s.expect_reply and s.msg.digest is None and s.msg.read_only_digest is None
                                and s.msg.granges == {} for s in mine))
            self.assertEqual([e for s in mine for e in s.msg.key_entries], list(entries))
            self.assertEqual([st for s in mine for st in s.msg.statements], list(statements))

    def test_a_key_entry_put_to_this_grange_goes_to_every_neighbour_and_again_when_put_again(self):
        """R5.30: the same entry put again changes nothing and is pushed again."""
        self.rig.store.put_key(self.lead.entry)
        self.assert_pushed(self.rig.take(), self.nbrs, entries=[self.lead.entry])
        self.rig.store.put_key(self.lead.entry)
        self.assert_pushed(self.rig.take(), self.nbrs, entries=[self.lead.entry])

    def test_the_first_key_entry_for_a_lead_agent_from_gossip_goes_to_all_but_its_source(self):
        source = self.nbrs[2]
        sent = self.tell(source, entries=[self.lead.entry])
        self.assert_pushed(sent, [a for a in self.nbrs if a != source], entries=[self.lead.entry])
        self.assertEqual(self.tell(self.nbrs[0], entries=[self.lead.entry]), [])         # once

    def test_a_key_entry_with_a_higher_serial_is_pushed_on_and_an_older_one_is_not(self):
        first = self.lead.entry
        self.tell(self.nbrs[0], entries=[first])
        second = self.lead.new_key()
        source = self.pool[0]
        self.assert_pushed(self.tell(source, entries=[second]), self.nbrs, entries=[second])
        self.assertEqual(self.tell(self.nbrs[1], entries=[first]), [])                   # passed over
        self.assertEqual(self.rig.store.key_entry(GROUP, "alice-web"), second)

    def test_a_read_only_agents_entry_put_to_this_grange_goes_to_every_neighbour_and_again_when_put_again(self):
        """R6.23, R4.24, R5.30: pushed on as a lead agent's is."""
        reader = Reader(self.boss, "alice-frolic")
        self.rig.store.put_key(reader.entry)
        self.assert_pushed(self.rig.take(), self.nbrs, entries=[reader.entry])
        self.rig.store.put_key(reader.entry)
        self.assert_pushed(self.rig.take(), self.nbrs, entries=[reader.entry])

    def test_the_first_entry_for_a_read_only_agent_from_gossip_goes_to_all_but_its_source(self):
        """R6.23: the first for a read-only agent, though a lead agent of
        that id has an entry here already (R4.24)."""
        self.tell(self.pool[0], entries=[self.lead.entry])
        reader = Reader(self.boss, "alice-web")
        source = self.nbrs[2]
        sent = self.tell(source, entries=[reader.entry])
        self.assert_pushed(sent, [a for a in self.nbrs if a != source], entries=[reader.entry])
        self.assertEqual(self.tell(self.nbrs[0], entries=[reader.entry]), [])            # once
        self.assertEqual(self.tell(self.nbrs[0], entries=[self.lead.entry]), [])

    def test_a_read_only_agents_entry_with_a_higher_serial_is_pushed_on_and_an_older_one_is_not(self):
        """R6.23, R4.14, R4.24: a newer key, and then its removal, which is
        an entry with a higher serial (R4.23). Nothing on a board moves."""
        reader = Reader(self.boss, "alice-frolic")
        first = reader.entry
        self.tell(self.nbrs[0], entries=[first])
        cursor = self.rig.store.cursor
        second = reader.new_key()
        self.assert_pushed(self.tell(self.pool[0], entries=[second]), self.nbrs, entries=[second])
        self.assertEqual(self.tell(self.nbrs[1], entries=[first]), [])                   # passed over
        gone = reader.removal()
        source = self.nbrs[4]
        self.assert_pushed(self.tell(source, entries=[gone]), [a for a in self.nbrs if a != source], entries=[gone])
        self.assertEqual(self.tell(self.nbrs[1], entries=[second]), [])                  # removed: passed over
        self.assertEqual(self.tell(self.nbrs[1], entries=[gone]), [])                    # and the removal, once
        self.assertEqual(self.rig.store.key_entry(GROUP, "alice-frolic", READ_ONLY), gone)
        self.assertEqual(self.rig.store.cursor, cursor)

    def test_entries_of_both_kinds_in_one_message_go_on_together(self):
        """R6.23, R5.41: each neighbour but the source gets both, in one push."""
        reader = Reader(self.boss, "alice-frolic")
        source = self.nbrs[0]
        sent = self.tell(source, entries=[reader.entry, self.lead.entry])
        self.assertEqual(len(sent), len(self.nbrs) - 1)
        self.assert_pushed(sent, [a for a in self.nbrs if a != source], entries=[self.lead.entry, reader.entry])

    def test_a_statement_put_to_this_grange_that_is_a_change_goes_to_every_neighbour_at_once(self):
        self.rig.store.put_key(self.lead.entry)
        self.rig.take()
        first = self.statement()
        self.rig.store.put_statement(first)                                  # the first held: a change
        self.assert_pushed(self.rig.take(), self.nbrs, statements=[first])
        changed = self.statement(self.agents[:1])
        self.rig.store.put_statement(changed)
        self.assert_pushed(self.rig.take(), self.nbrs, statements=[changed])

    def test_a_refresh_put_to_this_grange_is_not_pushed(self):
        """R5.3: the same agents signed again, in any order."""
        self.rig.store.put_key(self.lead.entry)
        self.rig.store.put_statement(self.statement())
        self.rig.take()
        cursor = self.rig.store.cursor
        again = self.statement(list(reversed(self.agents)), seconds=400)
        self.rig.store.put_statement(again)
        self.assertEqual(self.rig.take(), [])
        self.assertEqual(self.rig.store.statement(GROUP, "alice-web"), again)            # held, in place of the first
        self.assertEqual(self.rig.store.cursor, cursor)

    def test_a_changed_statement_from_gossip_goes_to_all_but_its_source_once(self):
        self.tell(self.pool[0], entries=[self.lead.entry])
        first = self.statement()
        source = self.nbrs[1]
        self.assert_pushed(self.tell(source, statements=[first]), [a for a in self.nbrs if a != source],
                           statements=[first])
        self.assertEqual(self.tell(self.nbrs[3], statements=[first]), [])    # the same again changes nothing

    def test_a_refresh_from_gossip_is_held_and_not_pushed_on(self):
        self.tell(self.pool[0], entries=[self.lead.entry])
        self.tell(self.nbrs[1], statements=[self.statement()])
        cursor = self.rig.store.cursor
        again = self.statement(seconds=400)
        self.assertEqual(self.tell(self.nbrs[1], statements=[again]), [])
        self.assertEqual(self.rig.store.statement(GROUP, "alice-web"), again)
        self.assertEqual(self.rig.store.cursor, cursor)

    def test_a_statement_with_the_entry_that_checks_it_in_one_message_go_on_together(self):
        """R5.41: both are taken, and each neighbour gets both."""
        first = self.statement()
        source = self.nbrs[0]
        sent = self.tell(source, entries=[self.lead.entry], statements=[first])
        self.assert_pushed(sent, [a for a in self.nbrs if a != source], entries=[self.lead.entry],
                           statements=[first])

    def test_what_a_repair_answer_brings_is_pushed_on_to_every_neighbour_but_the_answerer(self):
        alice = self.rig.peer("alice")
        alice.put_key(self.lead.entry)
        stmt = self.lead.statement(alice.now_ms() + 300_000, self.agents)
        alice.put_statement(stmt)
        asked = self.nbrs[0]
        self.rig.core.repair(asked, GROUP)
        (request,) = self.rig.take()
        self.rig.answer(request, alice)
        sent = self.rig.take()
        self.assertEqual(sorted({s.addr for s in sent}), sorted(a for a in self.nbrs if a != asked))
        for addr in self.nbrs[1:]:
            mine = [s for s in sent if s.addr == addr]
            self.assertEqual([e for s in mine for e in s.msg.key_entries], [self.lead.entry])
            self.assertEqual([st for s in mine for st in s.msg.statements], [stmt])
            self.assertEqual({gid for s in mine for gid in s.msg.granges}, {"alice"})

    def test_nothing_is_pushed_for_a_statement_that_is_passed_over(self):
        """R5.41: one whose key entry has not come yet."""
        self.assertEqual(self.tell(self.nbrs[0], statements=[self.statement()]), [])
        self.assertEqual(board(self.rig.store), {})


# ======================================================= the own entry, and leaving

class OwnEntryTest(unittest.TestCase):
    """R6.11: the own entry is pushed to all neighbours, in every group, when
    it says leaving or was corrected. R6.16: leaving."""

    def setUp(self):
        self.rig = Rig(SEVEN, groups=((GROUP, ""), (STAGING, "")))
        self.nbrs = {g: self.rig.core.neighbours(g) for g in (GROUP, STAGING)}

    def assert_own_entry_everywhere(self, sent, entry) -> None:
        for group in (GROUP, STAGING):
            mine = [s for s in sent if s.msg.group == group]
            self.assertEqual(sorted(s.addr for s in mine), sorted(self.nbrs[group]), group)
            for s in mine:
                self.assertFalse(s.expect_reply)
                self.assertEqual(s.msg.granges, {"djp3": entry})
                self.assertIsNone(s.msg.digest)

    def test_a_correction_is_pushed_in_every_group_at_once(self):
        """R4.8: a greater entry for its own id, seen in one group."""
        relay = self.rig.peer("relay")
        seen = GrangeEntry(self.rig.store.incarnation + 3_600_000, 4)
        self.assertEqual(self.rig.push_from(relay, self.nbrs[GROUP][0], GROUP, granges={"djp3": seen}), [204])
        own = self.rig.store.own_entry()
        self.assertEqual((own.incarnation, own.counter, own.leaving), (seen.incarnation + 1, 1, False))
        self.assert_own_entry_everywhere(self.rig.take(), own)               # no tick: driven by the event

    def test_its_own_echo_and_its_own_lag_set_nothing_off(self):
        relay = self.rig.peer("relay")
        self.rig.store.bump()
        own = self.rig.store.own_entry()
        for entry in (own, GrangeEntry(own.incarnation, own.counter - 1), GrangeEntry(own.incarnation - 5, 99)):
            self.rig.push_from(relay, self.nbrs[GROUP][0], GROUP, granges={"djp3": entry})
        self.assertEqual(self.rig.take(), [])
        self.assertEqual(self.rig.store.own_entry(), own)

    def test_leaving_pushes_the_last_entry_to_all_neighbours_in_every_group(self):
        counter = self.rig.store.counter
        count = self.rig.core.leave()
        entry = self.rig.store.own_entry()
        self.assertEqual((entry.leaving, entry.counter), (True, counter + 1))
        sent = self.rig.take()
        self.assert_own_entry_everywhere(sent, entry)
        self.assertEqual(count, len(sent))
        self.assertEqual(self.rig.core.outstanding, len(sent))               # what the shutdown waits for
        for s in sent:
            self.rig.ok(s)
        self.assertEqual(self.rig.core.outstanding, 0)

    def test_once_leaving_nothing_more_is_sent(self):
        self.rig.core.leave()
        self.rig.take()
        self.rig.run(120)
        self.rig.push_from(self.rig.peer("relay"), self.nbrs[GROUP][0], granges={"carol": GrangeEntry(100, 1)})
        self.assertEqual(self.rig.take(), [])

    def test_nothing_is_sent_while_the_image_is_stale(self):
        """R5.16: the scheduler stops sending."""
        self.rig.core.set_stale(True)
        self.rig.run(120)
        self.rig.push_from(self.rig.peer("relay"), self.nbrs[GROUP][0], granges={"carol": GrangeEntry(100, 1)})
        self.rig.core.on_resume(75.0)
        self.assertEqual(self.rig.take(), [])
        self.rig.core.set_stale(False)
        self.rig.run(3)
        self.assertEqual(len(self.rig.take()), 2)                            # a repair in each group again


# ================================================================ repairs, startup

class RepairScheduleTest(unittest.TestCase):
    """R6.13: one repair for each group every REPAIR_SECONDS. 6.1 step 5: the
    startup repairs. R6.22: the repair a resume runs."""

    def test_startup_runs_discovery_once_then_fanout_repairs_at_once(self):
        rig = Rig(TWELVE, refresh=False)
        self.assertEqual(rig.core.start(), 5)
        self.assertEqual(rig.discovery.calls, 1)
        sent = rig.take()
        self.assertEqual(len(sent), 5)
        self.assertEqual(len({s.addr for s in sent}), 5)
        for s in sent:
            self.assertTrue(s.expect_reply)
            self.assertEqual(s.msg.granges, {"djp3": GrangeEntry(rig.store.incarnation, 1, False)})   # its first entry
            self.assertEqual(s.msg.digest, {})                               # it remembers nothing yet
            self.assertEqual((s.msg.key_entries, s.msg.statements), ((), ()))
        self.assertEqual(rig.core.mesh_view(GROUP)["sent"], {"push": 0, "repair": 5, "probe": 0})

    def test_startup_with_fewer_peers_than_fanout_asks_each_once(self):
        rig = Rig([ALICE, IVAN, FRANK], refresh=False)
        self.assertEqual(rig.core.start(), 3)
        self.assertEqual(sorted(s.addr for s in rig.take()), [ALICE, IVAN, FRANK])

    def test_startup_with_nobody_discovered_sends_nothing(self):
        rig = Rig([], refresh=False)
        self.assertEqual(rig.core.start(), 0)
        self.assertEqual(rig.take(), [])

    def test_startup_repairs_run_in_each_group(self):
        rig = Rig(TWELVE, refresh=False, groups=((GROUP, ""), (STAGING, "")))
        self.assertEqual(rig.core.start(), 10)
        sent = rig.take()
        self.assertEqual(Counter(s.msg.group for s in sent), {GROUP: 5, STAGING: 5})
        self.assertEqual(rig.discovery.calls, 1)

    def test_one_repair_every_repair_seconds_with_a_live_peer(self):
        rig = Rig(TWELVE, refresh=False)
        rig.core.start()
        nbrs = set(rig.core.neighbours(GROUP))
        rig.take()
        times = []
        for _ in range(29):
            rig.run(1)
            times += [rig.clock.monotonic()] * len(rig.take())
        sent_at = [round(t - times[0]) for t in times]
        self.assertEqual(sent_at, [0, 3, 6, 9, 12, 15, 18, 21, 24])
        rig.run(571)                                                         # ten minutes in all
        sent = rig.take()
        self.assertEqual(len(repairs(sent)), 191)                            # 200 ticks, less the nine above
        self.assertEqual(pushes(sent), [])
        self.assertEqual({s.addr for s in sent}, set(TWELVE))                # any live peer,
        self.assertTrue(nbrs <= {s.addr for s in sent})                      # a neighbour as much as anyone else

    def test_one_repair_for_each_group(self):
        rig = Rig(TWELVE, groups=((GROUP, ""), (STAGING, "")))
        rig.run(29)
        self.assertEqual(Counter(s.msg.group for s in rig.take()), {GROUP: 9, STAGING: 9})

    def test_a_repair_request_carries_the_whole_list_and_the_two_digests_and_nothing_else(self):
        """R5.10: `lead_agent_digest` and `read_only_agent_digest`, each
        there though it lists nobody."""
        rig = Rig(TWELVE)
        rig.push_from(rig.peer("alice"), ALICE)
        rig.push_from(rig.peer("ivan"), IVAN)
        rig.take()
        rig.run(3)
        (request,) = rig.take()
        self.assertTrue(request.expect_reply)
        self.assertEqual(sorted(request.msg.granges), ["alice", "djp3", "ivan"])
        self.assertEqual((request.msg.digest, request.msg.read_only_digest), ({}, {}))
        self.assertEqual((request.msg.key_entries, request.msg.statements), ((), ()))
        group = request.msg.to_json()["group"]
        self.assertEqual((group["lead_agent_digest"], group["read_only_agent_digest"]), ({}, {}))
        self.assertEqual(wire(request.msg), request.msg)

    def test_repair_seconds_is_configuration(self):
        rig = Rig(TWELVE, repair_s=1.0)
        rig.run(29.5)
        self.assertEqual(len(rig.take()), 29)

    def test_a_resume_bumps_the_counter_and_repairs_at_once_in_each_group(self):
        """R6.22."""
        rig = Rig(TWELVE, groups=((GROUP, ""), (STAGING, "")))
        rig.run(1)
        counter = rig.store.counter
        rig.core.on_resume(2700.0)
        sent = rig.take()
        self.assertEqual(rig.store.counter, counter + 1)
        self.assertEqual(Counter(s.msg.group for s in sent), {GROUP: 1, STAGING: 1})
        for s in sent:
            self.assertTrue(s.expect_reply)
            self.assertEqual(s.msg.granges["djp3"].counter, counter + 1)     # what readmits it at the peer

    def test_the_heartbeat_moves_the_counter_every_heartbeat_seconds(self):
        """R6.2."""
        rig = Rig([ALICE])
        cursor = rig.store.cursor
        rig.run(605)
        self.assertEqual(rig.store.counter, 61)                              # the starting 1 and sixty heartbeats
        self.assertEqual(rig.store.cursor, cursor)                           # and no board moves for it


@needs_openssl
class RepairExchangeTest(unittest.TestCase):
    """R5.10, R5.40: a repair is one round trip plus at most one push."""

    def setUp(self):
        self.boss = Signer()
        self.rig = Rig([ALICE], superuser_key=self.boss.public)
        self.alice = self.rig.peer("alice")
        self.mine, self.hers = Lead(self.boss, "djp3-main"), Lead(self.boss, "alice-web")
        self.rig.store.put_key(self.mine.entry)
        self.mine_stmt = self.mine.statement(self.rig.store.now_ms() + 300_000, [agent("a")])
        self.rig.store.put_statement(self.mine_stmt)
        self.alice.put_key(self.hers.entry)
        self.hers_stmt = self.hers.statement(self.alice.now_ms() + 300_000, [agent("b", account="alice")])
        self.alice.put_statement(self.hers_stmt)
        self.rig.take()

    def test_the_answer_is_taken_and_what_the_peer_lacks_is_pushed_to_it(self):
        self.rig.core.repair(ALICE, GROUP)
        (request,) = self.rig.take()
        self.assertEqual(request.msg.digest, {"djp3-main": (1, 1)})
        self.rig.answer(request, self.alice)
        self.assertEqual(self.rig.store.statement(GROUP, "alice-web"), self.hers_stmt)   # what this grange lacked
        (followup,) = self.rig.take()
        self.assertEqual((followup.addr, followup.expect_reply), (ALICE, False))
        self.assertEqual(followup.msg.key_entries, (self.mine.entry,))
        self.assertEqual(followup.msg.statements, (self.mine_stmt,))
        self.assertEqual(self.rig.view(ALICE)["lag"], 2)                     # she lacked one entry and one statement
        self.rig.deliver(followup, self.alice)
        self.assertEqual(self.alice.statement(GROUP, "djp3-main"), self.mine_stmt)
        self.assertEqual(self.rig.take(), [])

    def test_no_push_follows_when_the_peer_lacks_nothing(self):
        self.rig.core.repair(ALICE, GROUP)
        (request,) = self.rig.take()
        self.rig.answer(request, self.alice)
        self.rig.deliver(self.rig.take()[0], self.alice)
        self.rig.core.repair(ALICE, GROUP)
        (request,) = self.rig.take()
        self.rig.answer(request, self.alice)
        self.assertEqual(self.rig.take(), [])
        self.assertEqual(self.rig.view(ALICE)["lag"], 0)

    def test_read_only_agents_entries_cross_both_ways_in_one_exchange(self):
        """R5.40, R4.24: the request carries this grange's
        `read_only_agent_digest`; the answer brings the read-only agents'
        entries it lacks; and the push that follows takes the peer those the
        answer's digest shows her to lack. No cursor moves for any of them."""
        self.rig.core.repair(ALICE, GROUP)                                   # first, all that is not about them
        self.rig.answer(self.rig.take()[0], self.alice)
        self.rig.deliver(self.rig.take()[0], self.alice)
        mine, hers = Reader(self.boss, "alice-grange-viz"), Reader(self.boss, "alice-frolic")
        self.rig.store.put_key(mine.entry)
        self.alice.put_key(hers.entry)
        self.rig.take()                                                      # the push of the put is lost
        cursors = (self.rig.store.cursor, self.alice.cursor)

        self.rig.core.repair(ALICE, GROUP)
        (request,) = self.rig.take()
        self.assertEqual(request.msg.read_only_digest, {"alice-grange-viz": 1})
        self.rig.answer(request, self.alice)
        self.assertEqual(self.rig.store.key_entry(GROUP, "alice-frolic", READ_ONLY), hers.entry)
        (followup,) = self.rig.take()
        self.assertEqual((followup.addr, followup.expect_reply), (ALICE, False))
        self.assertEqual((followup.msg.key_entries, followup.msg.statements), ((mine.entry,), ()))
        self.assertEqual((followup.msg.digest, followup.msg.read_only_digest), (None, None))
        self.assertEqual(self.rig.view(ALICE)["lag"], 1)                     # she lacked one entry
        self.rig.deliver(followup, self.alice)
        self.assertEqual(self.alice.key_entry(GROUP, "alice-grange-viz", READ_ONLY), mine.entry)
        self.assertEqual(self.rig.store.repair_request(GROUP).read_only_digest,
                         self.alice.repair_request(GROUP).read_only_digest)
        self.assertEqual((self.rig.store.cursor, self.alice.cursor), cursors)
        self.assertEqual(board(self.rig.store), board(self.alice))

    def test_a_removal_of_a_read_only_agents_key_crosses_by_repair(self):
        """R5.40, R4.23, R4.24: a removal reaches a grange that its push
        missed, by the serial `read_only_agent_digest` gives for it."""
        hers = Reader(self.boss, "alice-frolic")
        self.alice.put_key(hers.entry)
        self.rig.core.repair(ALICE, GROUP)
        self.rig.answer(self.rig.take()[0], self.alice)
        self.rig.deliver(self.rig.take()[0], self.alice)
        self.assertEqual(self.rig.store.key_entry(GROUP, "alice-frolic", READ_ONLY), hers.entry)
        gone = hers.removal()
        self.alice.remove_key(gone)
        cursor = self.rig.store.cursor
        self.rig.core.repair(ALICE, GROUP)
        (request,) = self.rig.take()
        self.assertEqual(request.msg.read_only_digest, {"alice-frolic": 1})
        self.rig.answer(request, self.alice)
        self.assertEqual(self.rig.store.key_entry(GROUP, "alice-frolic", READ_ONLY), gone)
        self.assertEqual(self.rig.store.repair_request(GROUP).read_only_digest, {"alice-frolic": 2})
        self.assertEqual(self.rig.take(), [])                                # she lacks nothing, and this grange
        self.assertEqual(self.rig.store.cursor, cursor)                      # has no other neighbour to push it to

    def test_a_refresh_crosses_by_repair_and_moves_no_cursor(self):
        """R5.40: the digest shows the peer to hold an older statement serial."""
        self.rig.core.repair(ALICE, GROUP)
        self.rig.answer(self.rig.take()[0], self.alice)
        self.rig.deliver(self.rig.take()[0], self.alice)
        cursors = (self.rig.store.cursor, self.alice.cursor)
        again = self.mine.statement(self.rig.store.now_ms() + 600_000, [agent("a")])
        self.rig.store.put_statement(again)
        self.assertEqual(self.rig.take(), [])                                # not pushed
        self.rig.core.repair(ALICE, GROUP)
        self.rig.answer(self.rig.take()[0], self.alice)
        (followup,) = self.rig.take()
        self.assertEqual((followup.msg.key_entries, followup.msg.statements), ((), (again,)))
        self.rig.deliver(followup, self.alice)
        self.assertEqual(self.alice.statement(GROUP, "djp3-main"), again)
        self.assertEqual((self.rig.store.cursor, self.alice.cursor), cursors)


# ====================================================================== the ledger

class LedgerTest(unittest.TestCase):
    """R5.22: what has passed between this grange and one discovered address."""

    def test_nothing_yet(self):
        rig = Rig([ALICE])
        p = rig.view(ALICE)
        self.assertEqual((p["last_ok_age_s"], p["last_status"], p["last_fail_age_s"], p["last_fail_status"]),
                         (None, None, None, None))
        self.assertEqual((p["fails"], p["last_error"], p["lag"]), (0, "", None))
        self.assertEqual((p["sent"], p["recv"]), (NO_SENT, {"push": 0, "repair": 0}))
        self.assertEqual((p["bytes_out"], p["bytes_in"]), (0, 0))

    def test_a_request_that_got_no_answer(self):
        rig = Rig({ALICE: True, FRANK: False})
        rig.core.repair(FRANK, GROUP, kind="probe")
        rig.clock.advance(1.0)
        rig.fail(rig.take()[-1], None, "timeout")
        rig.clock.advance(11.0)
        p = rig.view(FRANK)
        self.assertEqual((p["fails"], p["last_fail_age_s"], p["last_fail_status"], p["last_error"]),
                         (1, 11.0, None, "timeout"))
        self.assertEqual((p["last_status"], p["last_ok_age_s"]), (None, None))
        self.assertEqual(p["sent"], {"push": 0, "repair": 0, "probe": 1})    # failures included
        self.assertEqual((p["failed"], p["role"]), (True, "outside"))

    def test_a_refusal_keeps_its_status_and_its_reason_cut_to_200_characters(self):
        rig = Rig([ALICE])
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.take()[-1].done(Result(False, 409, None, "super user key sha256:0000 for default is not this grange's",
                                   300, 40))
        p = rig.view(ALICE)
        self.assertEqual((p["last_status"], p["last_fail_status"], p["last_error"]),
                         (409, 409, "super user key sha256:0000 for default is not this grange's"))
        self.assertEqual((p["bytes_out"], p["bytes_in"]), (300, 40))
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.take()[-1].done(Result(False, 413, None, "y" * 500))
        p = rig.view(ALICE)
        self.assertEqual((len(p["last_error"]), ERROR_TEXT_MAX, p["last_fail_status"]), (200, 200, 413))
        self.assertEqual((p["fails"], p["sent"]["push"]), (2, 2))

    def test_a_success_after_a_failure_keeps_the_failure_on_record(self):
        rig = Rig([ALICE])
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.fail(rig.take()[-1], None, "timeout")
        rig.clock.advance(5)
        rig.core.push(ALICE, GROUP, {"djp3": rig.store.own_entry()})
        rig.take()[-1].done(Result(True, 204, None, "", 410, 0))
        rig.clock.advance(0.8)
        p = rig.view(ALICE)
        self.assertEqual((p["last_ok_age_s"], p["last_status"], p["failed"]), (0.8, 204, False))
        self.assertEqual((p["fails"], p["last_fail_age_s"], p["last_fail_status"], p["last_error"]),
                         (1, 5.8, None, "timeout"))
        self.assertEqual((p["bytes_out"], p["bytes_in"]), (410, 0))

    def test_a_repair_this_grange_sent_and_its_answer(self):
        rig = Rig([ALICE])
        rig.core.repair(ALICE, GROUP)
        (request,) = rig.take()
        alice = rig.peer("alice")
        rig.answer(request, alice)
        rig.clock.advance(2.5)
        p = rig.view(ALICE)
        self.assertEqual((p["last_ok_age_s"], p["last_status"], p["fails"]), (2.5, 200, 0))
        self.assertEqual((p["sent"], p["recv"]), ({"push": 0, "repair": 1, "probe": 0}, {"push": 0, "repair": 0}))
        self.assertEqual(p["lag"], 0)                                        # nothing for a follow-up push
        self.assertEqual(p["bytes_out"], len(encode_json(request.msg.to_json())))
        self.assertGreater(p["bytes_in"], 0)

    def test_requests_from_it_that_this_grange_accepted(self):
        rig = Rig([ALICE])
        alice = rig.peer("alice")
        request = alice.repair_request(GROUP)
        status, body = rig.hear(request, ALICE)
        self.assertEqual(status, 200)
        p = rig.view(ALICE)
        self.assertEqual((p["recv"], p["last_status"], p["last_ok_age_s"], p["lag"]),
                         ({"push": 0, "repair": 1}, 200, 0.0, 0))
        self.assertEqual((p["bytes_in"], p["bytes_out"]),
                         (len(encode_json(request.to_json())), len(encode_json(body))))
        rig.clock.advance(4)
        (push,) = alice.push_messages(GROUP, {"alice": alice.own_entry()})
        self.assertEqual(rig.hear(push, ALICE), (204, None))
        rig.clock.advance(0.8)
        p2 = rig.view(ALICE)
        self.assertEqual((p2["recv"], p2["last_status"], p2["last_ok_age_s"]), ({"push": 1, "repair": 1}, 204, 0.8))
        self.assertEqual(p2["bytes_in"], p["bytes_in"] + len(encode_json(push.to_json())))
        self.assertEqual(p2["bytes_out"], p["bytes_out"])                    # a 204 has no body
        self.assertEqual((p2["fails"], p2["sent"]), (0, NO_SENT))

    @needs_openssl
    def test_lag_is_what_the_answer_carried_when_this_grange_answered(self):
        boss = Signer()
        rig = Rig([ALICE], superuser_key=boss.public)
        lead = Lead(boss, "djp3-main")
        rig.store.put_key(lead.entry)
        rig.store.put_statement(lead.statement(rig.store.now_ms() + 300_000, [agent("a")]))
        alice = rig.peer("alice")
        _, body = rig.repair_from(alice, ALICE)
        self.assertEqual((len(body["group"]["key_entries"]), len(body["group"]["lead_agent_statements"])), (1, 1))
        self.assertEqual(rig.view(ALICE)["lag"], 2)
        alice.take_repair_response(parse_reply(encode_json(body), alice.cfg, GROUP), source=OWN)
        rig.repair_from(alice, ALICE)
        self.assertEqual(rig.view(ALICE)["lag"], 0)                          # at the most recent repair

    def test_a_request_this_grange_refused_leaves_its_status_and_its_bytes_and_no_more(self):
        rig = Rig([ALICE])
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE)
        before = rig.view(ALICE)
        rig.clock.advance(3)
        msg = alice.repair_request(GROUP)
        msg.superuser_hash = "sha256:" + "0" * 64                           # another super user key: 409 (R5.34)
        status, body = rig.hear(msg, ALICE)
        self.assertEqual(status, 409)
        p = rig.view(ALICE)
        self.assertEqual((p["last_status"], p["last_ok_age_s"], p["recv"]), (409, 3.0, before["recv"]))
        self.assertEqual((p["fails"], p["last_fail_status"], p["failed"]), (0, None, False))    # sent requests only
        self.assertEqual(p["bytes_in"], before["bytes_in"] + len(encode_json(msg.to_json())))
        self.assertEqual(p["bytes_out"], before["bytes_out"] + len(encode_json(body)))

    def test_a_request_with_no_answer_after_a_success_leaves_last_status_null(self):
        """`last_status` is of the most recent request, whatever its outcome."""
        rig = Rig([ALICE])
        rig.push_from(rig.peer("alice"), ALICE)
        self.assertEqual(rig.view(ALICE)["last_status"], 204)
        rig.clock.advance(4)
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], None, "timeout")
        p = rig.view(ALICE)
        self.assertEqual((p["last_status"], p["last_ok_age_s"], p["last_fail_status"]), (None, 4.0, None))

    def test_a_malformed_request_from_it_is_a_refused_request_too(self):
        """R5.28 refuses it whole with 400; R5.22 counts a refused request:
        its status is the most recent between the two, and the body read and
        the refusal answered are in the bytes."""
        rig = Rig([ALICE])
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE)
        before = rig.view(ALICE)
        (push,) = alice.push_messages(GROUP, {"alice": alice.own_entry()})
        raw = push.to_json()
        raw["group"]["granges"]["Not An Id"] = [1, 1, False]
        status, body = rig.app.handle(host(ALICE), encode_json(raw))
        self.assertEqual(status, 400)
        p = rig.view(ALICE)
        self.assertEqual(p["recv"], before["recv"])                          # not accepted
        self.assertEqual(p["last_status"], 400)
        self.assertEqual(p["bytes_in"], before["bytes_in"] + len(encode_json(raw)))
        self.assertEqual(p["bytes_out"], before["bytes_out"] + len(encode_json(body)))

    def test_a_source_that_is_no_discovered_address_is_counted_in_no_ledger(self):
        rig = Rig([ALICE])
        self.assertEqual(rig.push_from(rig.peer("zed"), "100.64.0.77:7789"), [204])
        self.assertEqual(listed(rig.store), {"zed"})                         # taken all the same
        view = rig.core.mesh_view(GROUP)
        self.assertEqual([p["address"] for p in view["peers"]], [ALICE])
        self.assertEqual(rig.view(ALICE)["recv"], {"push": 0, "repair": 0})

    def test_the_ledger_goes_with_the_address_and_starts_again_when_it_returns(self):
        rig = Rig([ALICE])
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        self.assertEqual((rig.view(ALICE)["sent"]["repair"], rig.view(ALICE)["fails"]), (1, 1))
        rig.discovery.answer = {}
        rig.core.refresh_discovery()
        self.assertEqual(rig.core.mesh_view(GROUP)["peers"], [])
        rig.discovery.answer = {ALICE: True}
        rig.core.refresh_discovery()
        p = rig.view(ALICE)
        self.assertEqual((p["sent"], p["fails"], p["last_fail_status"]), (NO_SENT, 0, None))
        self.assertEqual(rig.core.mesh_view(GROUP)["sent"]["repair"], 1)     # the group's total runs from the start

    def test_a_refresh_that_fails_keeps_the_ledgers(self):
        rig = Rig([ALICE])
        rig.core.repair(ALICE, GROUP)
        rig.clock.advance(30)
        rig.discovery.answer = OSError("socket gone")
        rig.core.refresh_discovery()
        self.assertEqual(rig.view(ALICE)["sent"]["repair"], 1)
        self.assertEqual(rig.core.mesh_view(GROUP)["discovery_age_s"], 30.0)

    def test_a_ledger_is_kept_for_each_group_by_itself(self):
        rig = Rig([ALICE], groups=((GROUP, ""), (STAGING, "")))
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, STAGING)
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        default, staging = rig.view(ALICE, GROUP), rig.view(ALICE, STAGING)
        self.assertEqual((default["sent"]["repair"], default["fails"], default["recv"]["push"]), (1, 1, 0))
        self.assertEqual((staging["sent"]["repair"], staging["fails"], staging["recv"]["push"]), (0, 0, 1))
        self.assertEqual((default["last_status"], staging["last_status"]), (503, 204))
        self.assertEqual((default["last_ok_age_s"], staging["last_ok_age_s"]), (None, 0.0))
        self.assertEqual((rig.core.mesh_view(GROUP)["sent"]["repair"], rig.core.mesh_view(STAGING)["sent"]["repair"]),
                         (1, 0))

    @needs_openssl
    def test_both_sides_of_a_repair_in_a_running_pair(self):
        """Bob starts beside Alice: his startup repair, her answer, and his
        follow-up push with what she lacked."""
        sim = Sim(0)
        a = sim.add("alice", ALICE)
        b = sim.add("bob", IVAN)
        sim.run_for(0.5)
        mine = {p["address"]: p for p in b.core.mesh_view(GROUP)["peers"]}[a.addr]
        self.assertEqual((mine["id"], mine["sent"], mine["last_status"]),
                         ("alice", {"push": 1, "repair": 1, "probe": 0}, 204))
        self.assertEqual(mine["lag"], 2)                                     # Bob's lead agent: entry and statement
        self.assertEqual(sorted(a.board()), ["lead-alice", "lead-bob"])
        self.assertEqual(sorted(b.board()), ["lead-alice", "lead-bob"])
        sim.run_for(40)                                                      # Alice's refresh lists Bob
        theirs = {p["address"]: p for p in a.core.mesh_view(GROUP)["peers"]}[b.addr]
        self.assertEqual((theirs["id"], theirs["lag"], theirs["fails"]), ("bob", 0, 0))
        self.assertGreater(theirs["recv"]["repair"] + theirs["sent"]["repair"], 0)
        self.assertGreater(theirs["bytes_in"], 0)
        totals = a.core.mesh_view(GROUP)["sent"]
        self.assertEqual(theirs["sent"], totals)                             # one peer: its ledger is the total


# ====================================================================== two groups

class KnownGroupsTest(unittest.TestCase):
    """R5.39, R6.10: what a grange knows of the groups an address carries."""

    GROUPS = ((GROUP, ""), (STAGING, ""), ("lab", ""))

    def refused(self, rig, addr, group, carried) -> None:
        rig.core.repair(addr, group)
        rig.fail(rig.take()[-1], 409, "this grange does not carry the group the message is about", groups=tuple(carried))

    def test_until_it_has_heard_from_an_address_it_takes_it_to_carry_each_of_its_groups(self):
        rig = Rig([ALICE], groups=self.GROUPS)
        for group in (GROUP, STAGING, "lab"):
            self.assertIsNone(rig.view(ALICE, group)["carries"])
            self.assertEqual(rig.core.live(group), [ALICE])
        rig.run(3)
        self.assertEqual(Counter((s.addr, s.msg.group) for s in rig.take()),
                         {(ALICE, GROUP): 1, (ALICE, STAGING): 1, (ALICE, "lab"): 1})

    def test_one_refusal_tells_it_for_each_of_its_own_groups(self):
        """R5.11: the refusal names the groups the address carries."""
        rig = Rig([ALICE, IVAN], groups=self.GROUPS)
        self.refused(rig, ALICE, STAGING, [GROUP])
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (GROUP, STAGING, "lab")], [None, False, False])
        self.assertEqual([rig.core.live(g) for g in (GROUP, STAGING, "lab")], [[ALICE, IVAN], [IVAN], [IVAN]])
        self.assertEqual([rig.view(ALICE, g)["failed"] for g in (GROUP, STAGING, "lab")], [False, False, False])
        rig.run(300)
        asked = Counter(s.msg.group for s in rig.take() if s.addr == ALICE)
        self.assertEqual((asked[STAGING], asked["lab"]), (0, 0))             # nothing more about either
        self.assertGreater(asked[GROUP], 0)

    def test_a_message_about_a_group_from_the_address_shows_that_it_carries_it(self):
        rig = Rig([ALICE, IVAN], groups=self.GROUPS)
        self.refused(rig, ALICE, STAGING, [GROUP])
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, STAGING)
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (GROUP, STAGING, "lab")], [None, True, False])
        self.assertEqual(rig.core.live(STAGING), [ALICE, IVAN])

    def test_an_exchange_that_succeeds_shows_it_too(self):
        rig = Rig([ALICE], groups=self.GROUPS)
        rig.core.repair(ALICE, GROUP)
        rig.answer(rig.take()[-1], rig.peer("alice"))
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (GROUP, STAGING, "lab")], [True, None, None])

    def test_it_forgets_when_the_address_is_bound_to_another_id(self):
        """R6.19: the grange there may carry other groups."""
        rig = Rig([ALICE, IVAN], groups=self.GROUPS)
        rig.push_from(rig.peer("alice"), ALICE, GROUP)
        self.refused(rig, ALICE, STAGING, [GROUP])
        self.assertEqual(rig.core.live(STAGING), [IVAN])
        rig.push_from(rig.peer("robert"), ALICE, GROUP)
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (STAGING, "lab")], [None, None])
        self.assertEqual(rig.core.live(STAGING), [ALICE, IVAN])

    def test_it_forgets_when_it_sees_a_later_incarnation_of_that_grange_in_any_group(self):
        """R5.39: from any source, since the entry may come by a relay."""
        rig = Rig([ALICE, IVAN], groups=self.GROUPS)
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, GROUP)
        self.refused(rig, ALICE, STAGING, [GROUP])
        later = GrangeEntry(alice.incarnation + 5000, 1)
        rig.push_from(rig.peer("ivan"), IVAN, GROUP, granges={"alice": later})
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (STAGING, "lab")], [None, None])
        self.assertEqual(rig.core.live(STAGING), [ALICE, IVAN])

    def test_a_heartbeat_of_that_grange_makes_it_forget_nothing(self):
        rig = Rig([ALICE, IVAN], groups=self.GROUPS)
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, GROUP)
        self.refused(rig, ALICE, STAGING, [GROUP])
        for _ in range(5):
            alice.bump()
            rig.push_from(alice, ALICE, GROUP)
        rig.core.refresh_discovery()
        self.assertEqual([rig.view(ALICE, g)["carries"] for g in (GROUP, STAGING, "lab")], [True, False, False])
        self.assertEqual(rig.core.live(STAGING), [IVAN])


@needs_openssl
class IncarnationsKeptTest(unittest.TestCase):
    """R5.39: the core keeps the latest incarnation it has seen of a grange, to notice that the grange has
    started again. It keeps one only for a grange bound to an address or still in a list."""

    def test_ids_neither_bound_nor_listed_are_let_go_at_a_discovery_refresh(self):
        rig = Rig([ALICE])
        alice = rig.peer("alice")
        self.assertEqual(rig.push_from(alice, ALICE), [204])                     # bound to her address, and listed
        told = {f"made-up-{i}": GrangeEntry(1, 1, True) for i in range(500)}     # ids nobody holds, said to leave
        told["bob"] = GrangeEntry(100, 5, False)                                 # listed, and bound to no address
        self.assertEqual(rig.push_from(alice, ALICE, granges=told), [204])
        self.assertEqual(len(rig.core._incarnation), 502)
        rig.core.refresh_discovery()
        self.assertEqual(rig.core._incarnation, {"alice": alice.incarnation, "bob": 100})

    def test_a_grange_that_expired_and_is_bound_to_no_address_is_let_go_too(self):
        rig = Rig([ALICE])
        alice = rig.peer("alice")
        rig.push_from(alice, ALICE, granges={"alice": alice.own_entry(), "bob": GrangeEntry(100, 5, False)})
        rig.clock.advance(61)
        rig.store.expire()
        rig.core.refresh_discovery()
        self.assertEqual(rig.core._incarnation, {"alice": alice.incarnation})    # she is still bound


class TwoGroupsTest(unittest.TestCase):
    """R5.39, R5.11, in a running mesh: Alice's grange carries default and
    staging, and Bob's carries default only."""

    def setUp(self):
        self.staging_boss = Signer()
        self.sim = Sim(0, agents=None)
        self.both = ((GROUP, self.sim.superuser.public), (STAGING, self.staging_boss.public))
        self.alice = self.sim.add("alice", ALICE, start=False, groups=self.both)
        self.bob = self.sim.add("bob", IVAN, start=False)
        self.sim.start(self.alice)
        self.sim.start(self.bob)
        self.sim.run_for(0.5)

    def hers(self, group: str, node=None) -> dict:
        """What Alice's grange shows of Bob's address, for one group."""
        node = node or self.bob
        return {p["address"]: p for p in self.alice.core.mesh_view(group)["peers"]}[node.addr]

    def refusals(self, node, kind="group") -> list:
        return [(r["source"], r["status"], r["count"]) for r in node.app.refusals("default") if r["kind"] == kind]

    def test_she_asks_him_about_staging_once_and_he_answers_409_with_the_groups_he_carries(self):
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])
        staging = self.hers(STAGING)
        self.assertEqual((staging["sent"], staging["fails"], staging["last_fail_status"], staging["last_status"]),
                         ({"push": 0, "repair": 1, "probe": 0}, 1, 409, 409))
        status, body = self.bob.app.handle(self.alice.ip,
                                           encode_json(self.alice.store.repair_request(STAGING).to_json()))
        self.assertEqual((status, body["groups"]), (409, [GROUP]))           # R5.11: beside its `error` text
        self.assertIsInstance(body["error"], str)

    def test_she_records_that_his_address_does_not_carry_staging(self):
        staging, default = self.hers(STAGING), self.hers(GROUP)
        self.assertEqual((staging["carries"], staging["failed"], staging["role"]), (False, False, "outside"))
        self.assertEqual((default["carries"], default["failed"], default["role"]), (True, False, "successor"))
        self.assertEqual((default["id"], staging["id"]), ("bob", "bob"))
        self.assertEqual(self.alice.core.live(STAGING), [])

    def test_she_does_not_ask_him_about_staging_again_and_goes_on_exchanging_default(self):
        before = self.hers(GROUP)["sent"]["repair"] + self.hers(GROUP)["recv"]["repair"]
        self.sim.run_for(300)                                                # ten refreshes, a hundred repair ticks
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])
        self.assertEqual(self.hers(STAGING)["sent"], {"push": 0, "repair": 1, "probe": 0})
        self.assertEqual(self.alice.core.mesh_view(STAGING)["sent"], {"push": 0, "repair": 1, "probe": 0})
        self.assertEqual(self.hers(STAGING)["carries"], False)
        default = self.hers(GROUP)
        self.assertGreater(default["sent"]["repair"] + default["recv"]["repair"], before + 100)
        self.assertEqual(default["fails"], 0)
        self.assertLess(default["last_ok_age_s"], 3.1)
        self.assertEqual((self.alice.listed(GROUP), self.bob.listed(GROUP)), ({"bob"}, {"alice"}))
        self.assertEqual(self.alice.listed(STAGING), set())

    def test_nothing_of_staging_reaches_him(self):
        """4.6 step 11: a lead agent of staging is on her board and not on his."""
        lead = Lead(self.staging_boss, "alice-web", STAGING)
        self.alice.store.put_key(lead.entry)
        self.alice.store.put_statement(lead.statement(self.alice.store.now_ms() + 300_000, [agent("a")]))
        self.sim.run_for(60)
        self.assertEqual(self.alice.board(), {"alice-web"})
        self.assertEqual(self.bob.board(), set())
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])

    def test_she_forgets_when_he_is_seen_with_a_later_incarnation(self):
        self.sim.run_for(60)
        first = self.bob.store.incarnation
        self.sim.restart(self.bob)                                           # still default only
        self.assertGreater(self.bob.store.incarnation, first)
        self.sim.run_for(5)
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])    # asked once more: a new process
        self.assertEqual(self.hers(STAGING)["sent"]["repair"], 2)
        self.assertEqual(self.hers(STAGING)["carries"], False)
        self.sim.run_for(300)
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])
        self.assertEqual(self.hers(STAGING)["sent"]["repair"], 2)

    def test_he_starts_again_with_staging_and_the_two_exchange_it(self):
        self.sim.run_for(60)
        self.bob.groups = self.both
        self.sim.restart(self.bob)
        self.sim.run_for(5)
        self.assertEqual(self.hers(STAGING)["carries"], True)
        self.assertEqual((self.alice.listed(STAGING), self.bob.listed(STAGING)), ({"bob"}, {"alice"}))
        self.assertEqual(self.refusals(self.bob), [])

    def test_she_forgets_when_his_address_is_bound_to_another_id(self):
        self.sim.run_for(60)
        self.bob.gid = "robert"                                              # another grange at Bob's address
        self.sim.restart(self.bob)
        self.sim.run_for(5)
        self.assertEqual(self.hers(GROUP)["id"], "robert")
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])    # asked about staging once more
        self.assertEqual(self.hers(STAGING)["sent"]["repair"], 2)
        self.sim.run_for(300)
        self.assertEqual(self.refusals(self.bob), [(self.alice.ip, 409, 1)])
        self.assertEqual(self.hers(STAGING)["carries"], False)

    def test_two_granges_that_carry_different_groups_refuse_each_other_once(self):
        """R5.39: and not at every refresh. Once means the requests already on
        their way when the first refusal comes back, and none after that."""
        carol = self.sim.add("carol", ip(8), groups=((STAGING, self.staging_boss.public),))
        self.sim.run_for(45)                                                 # each has discovered the other
        first = {node.gid: sorted(self.refusals(node)) for node in (self.alice, self.bob, carol)}
        self.assertEqual(first["alice"], [])                                 # she carries both
        self.assertEqual([(source, status) for source, status, _ in first["bob"]],
                         [(self.alice.ip, 409), (carol.ip, 409)])
        self.assertEqual([(source, status) for source, status, _ in first["carol"]],
                         [(self.alice.ip, 409), (self.bob.ip, 409)])
        for gid in ("bob", "carol"):
            self.assertTrue(all(1 <= count <= 2 for _, _, count in first[gid]), first[gid])
        self.sim.run_for(600)                                                # twenty refreshes on
        later = {node.gid: sorted(self.refusals(node)) for node in (self.alice, self.bob, carol)}
        self.assertEqual(later, first)
        self.assertEqual((self.alice.listed(GROUP), self.alice.listed(STAGING)), ({"bob"}, {"carol"}))
        self.assertEqual((self.bob.listed(GROUP), carol.listed(STAGING)), ({"alice"}, {"alice"}))
        for node, other in ((self.bob, carol), (carol, self.bob)):
            (group,) = node.cfg.group_names
            seen = {p["address"]: p for p in node.core.mesh_view(group)["peers"]}[other.addr]
            self.assertEqual((seen["carries"], seen["failed"], seen["role"]), (False, False, "outside"))
            self.assertEqual(seen["sent"]["probe"], 0)

    def test_another_super_user_key_for_one_group_shuts_that_group_alone(self):
        """R5.34, R6.20: the address is marked failed for staging, tried again
        only as a mark allows, and default goes on between the two."""
        erin = self.sim.add("erin", ip(2), groups=self.both)                 # so that staging has a live peer
        gus = self.sim.add("gus", ip(8), groups=((GROUP, self.sim.superuser.public), (STAGING, Signer().public)))
        self.sim.run_for(200)
        self.assertEqual((self.alice.listed(GROUP), self.alice.listed(STAGING)), ({"bob", "erin", "gus"}, {"erin"}))
        self.assertEqual(gus.listed(STAGING), set())
        self.assertEqual(gus.listed(GROUP), {"alice", "bob", "erin"})
        staging, default = self.hers(STAGING, gus), self.hers(GROUP, gus)
        self.assertEqual((default["fails"], default["failed"], default["carries"]), (0, False, True))
        self.assertGreater(staging["fails"], 1)                              # again after a refresh clears the mark
        self.assertLessEqual(staging["fails"], 200 // 30 + 2)                # and not more often than that
        self.assertEqual(staging["last_fail_status"], 409)
        self.assertIsNot(staging["carries"], True)
        kinds = {r["kind"] for r in gus.app.refusals(STAGING) if r["source"] == self.alice.ip}
        self.assertEqual(kinds, {"superuser"})
        self.assertEqual(self.hers(STAGING, erin)["fails"], 0)


# ================================================================== a running mesh

@needs_openssl
class RunningMeshTest(unittest.TestCase):
    """The core at work in the harness: what is sent, to whom, and how often."""

    def settled(self, n=8, **kw):
        sim = Sim(n, **kw)
        sim.run_for(35)                          # past everyone's first discovery refresh
        for node in sim.nodes.values():
            self.assertEqual(len(node.listed()), n - 1, node.gid)
        return sim

    def test_a_grange_that_starts_repairs_with_its_peers_and_is_listed_at_once(self):
        """6.1 step 5: there is no separate first push; the list in each
        startup repair has its first entry, and forward-once spreads it."""
        sim = self.settled(8)
        new = sim.add("carol")
        sim.run_for(1)
        first = [(kind, ok) for t, src, _, kind, ok in sim.attempts if src == new.addr and kind == "repair"]
        self.assertEqual(first, [("repair", True)] * 5)
        for node in sim.nodes.values():
            if node is not new:
                self.assertIn("carol", node.listed(), node.gid)
        self.assertEqual(len(new.listed()), 8)

    def test_forward_once_does_not_loop(self):
        sim = self.settled(10)
        before = sum(n.core.sent["push"] for n in sim.nodes.values())
        change = sim.change(list(sim.nodes.values())[0])
        sim.run_for(2.5)
        sent = sum(n.core.sent["push"] for n in sim.nodes.values()) - before
        self.assertLessEqual(sent, 10 * 5)       # each grange pushes a change at most once to each neighbour
        self.assertGreaterEqual(sent, 9)
        self.assertIsNotNone(sim.convergence(change))

    def test_a_change_reaches_a_grange_whose_push_was_lost_at_its_next_repair(self):
        sim = self.settled(2)
        a, b = sim.nodes.values()
        sim.cut([a], [b])
        change = sim.change(a)
        sim.run_for(1.5)
        self.assertFalse(b.holds(change[0], change[1:3]))
        self.assertTrue({p["address"]: p for p in a.core.mesh_view("default")["peers"]}[b.addr]["failed"])
        sim.heal()
        sim.run_for(6.5)                         # b's next repair with a brings it
        self.assertTrue(b.holds(change[0], change[1:3]))

    def test_one_repair_fetches_what_is_newer_and_pushes_back_what_the_peer_lacks(self):
        sim = self.settled(2)
        a, b = sim.nodes.values()
        sim.cut([a], [b])
        ca, cb = sim.change(a), sim.change(b)
        sim.run_for(1.5)
        sim.heal()
        a.core.repair(b.addr, "default")
        sim.run_for(0.5)
        self.assertTrue(a.holds(cb[0], cb[1:3]))
        self.assertTrue(b.holds(ca[0], ca[1:3]))

    def test_a_resume_readmits_a_paused_grange_within_one_repair(self):
        """R6.22: paused past EXPIRE_SECONDS while peers still remember its version."""
        sim = self.settled(6)
        node = list(sim.nodes.values())[2]
        counter = node.store.counter
        sim.pause(node)
        sim.run_for(75)
        for other in sim.up_nodes():
            self.assertNotIn(node.gid, other.listed())
        sim.unpause(node)
        sim.run_for(1.5)                         # the ticker sees the gap; one repair and its forwarding
        self.assertEqual(node.ticker.resumes, 1)
        self.assertGreater(node.store.counter, counter)
        for other in sim.up_nodes():
            if other is not node:
                self.assertIn(node.gid, other.listed(), other.gid)
        self.assertEqual(len(node.listed()), 5)

    def test_nothing_is_sent_while_stale(self):
        sim = self.settled(3)
        a = list(sim.nodes.values())[0]
        a.core.set_stale(True)
        sim.run_for(2)
        before = len([x for x in sim.attempts if x[1] == a.addr])
        sim.change(a)
        sim.run_for(60)
        self.assertEqual(len([x for x in sim.attempts if x[1] == a.addr]), before)

    def test_a_quiet_mesh_sends_repairs_and_nothing_else(self):
        """R6.2, R6.13: heartbeats ride in the repairs; with no change there is no push."""
        sim = Sim(8, agents=None)
        sim.run_for(35)
        mark = len(sim.attempts)
        counters = {n.gid: n.store.counter for n in sim.nodes.values()}
        sim.run_for(120)
        later = sim.attempts[mark:]
        self.assertEqual({kind for _, _, _, kind, _ in later}, {"repair"})
        self.assertTrue(all(ok for *_, ok in later))
        per_grange = Counter(src for _, src, _, _, _ in later)
        self.assertEqual(set(per_grange.values()), {40})                     # one every 3 seconds each
        for n in sim.nodes.values():
            self.assertEqual(n.store.counter, counters[n.gid] + 12)          # one heartbeat every 10 seconds
            held = n.store.mesh_view("default")["entries"]
            for other in sim.nodes.values():
                if other is not n:
                    self.assertGreaterEqual(held[other.gid]["counter"], other.store.counter - 2)


# ============================================================= what /health is fed

class HealthCountsTest(unittest.TestCase):
    """R5.14: `peers_discovered`, `peers_live`, and `last_gossip_age_s`, which
    the core keeps for /health."""

    def test_peers_live_counts_the_addresses_live_in_at_least_one_group(self):
        rig = Rig({ALICE: True, IVAN: True, FRANK: False}, groups=((GROUP, ""), (STAGING, "")))
        rig.run(1)
        counts = rig.stats.snapshot()
        self.assertEqual((counts["peers_discovered"], counts["peers_live"]), (3, 2))
        rig.core.repair(ALICE, STAGING)                                      # live in default alone from here on
        rig.fail(rig.take()[-1], 409, "this grange does not carry the group the message is about", groups=(GROUP,))
        rig.core.repair(IVAN, GROUP)
        rig.fail(rig.take()[-1], 503)                                        # live in staging alone
        rig.run(1)
        self.assertEqual((rig.core.live(GROUP), rig.core.live(STAGING)), ([ALICE], [IVAN]))
        counts = rig.stats.snapshot()
        self.assertEqual((counts["peers_discovered"], counts["peers_live"]), (3, 2))
        rig.core.repair(IVAN, STAGING)
        rig.fail(rig.take()[-1], 503)                                        # and now in neither
        rig.run(1)
        self.assertEqual(rig.stats.snapshot()["peers_live"], 1)

    def test_last_gossip_age_is_since_the_last_successful_exchange_in_either_direction_for_any_group(self):
        rig = Rig([ALICE], groups=((GROUP, ""), (STAGING, "")))
        self.assertIsNone(rig.stats.snapshot()["last_gossip_age_s"])         # null until the first
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1], 503)
        self.assertIsNone(rig.stats.snapshot()["last_gossip_age_s"])
        rig.push_from(rig.peer("alice"), ALICE, STAGING)                     # a request this grange accepted
        rig.clock.advance(4)
        self.assertEqual(rig.stats.snapshot()["last_gossip_age_s"], 4.0)
        rig.core.repair(ALICE, GROUP)
        rig.answer(rig.take()[-1], rig.peer("alice"))                        # a request this grange sent
        rig.clock.advance(1.5)
        self.assertEqual(rig.stats.snapshot()["last_gossip_age_s"], 1.5)
        rig.core.repair(ALICE, GROUP)
        rig.fail(rig.take()[-1])
        self.assertEqual(rig.stats.snapshot()["last_gossip_age_s"], 1.5)     # a failure is no exchange


# ============================================================== over real sockets

def free_ports(n: int) -> list:
    socks = [socket.socket() for _ in range(n)]
    for sock in socks:
        sock.bind(("127.0.0.1", 0))
    ports = [sock.getsockname()[1] for sock in socks]
    for sock in socks:
        sock.close()
    return ports


def wait_for(done, seconds: float = 3.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if done():
            return True
        time.sleep(0.005)
    return done()


class Running:
    """One grange in plain mode (R6.9) on a loopback port: the Store, the
    Core, the HTTP transport on its worker pool, and the gossip listener."""

    def __init__(self, gid: str, port: int, peer_ports, groups=((GROUP, ""),), **cfg):
        self.addr = f"127.0.0.1:{port}"
        self.cfg = Config(grange_id=gid, peers=tuple(f"127.0.0.1:{p}" for p in peer_ports), groups=tuple(groups),
                          **cfg)
        self.clock = SystemClock()
        self.store = Store(self.cfg, self.clock, log=lambda m: None)
        self.pool = ThreadPoolExecutor(max_workers=2 * self.cfg.fanout)     # R6.20: 2 x FANOUT
        self.stats = Stats(self.clock)
        self.core = Core(self.store, self.cfg, self.clock, HttpTransport(self.cfg, self.pool),
                         StaticDiscovery(self.cfg.peers), self.addr, stats=self.stats)
        self.app = GossipApp(self.store, self.core, self.stats, self.cfg, allow_source=lambda source: True)
        self.server = Server(("127.0.0.1", port), make_handler(self.app))
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.core.refresh_discovery()

    def view(self, addr: str, group: str = GROUP) -> dict:
        return {p["address"]: p for p in self.core.mesh_view(group)["peers"]}[addr]

    def idle(self) -> bool:
        return self.core.outstanding == 0

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.pool.shutdown(wait=False)


class OverRealSocketsTest(unittest.TestCase):
    """Two granges on loopback, and a port where nothing listens. What the
    transport reports is what the core's rules and the ledger go by."""

    TIMING = {"connect_timeout_s": 0.5, "exchange_timeout_s": 0.6}

    def setUp(self):
        self.ports = free_ports(3)
        self.closers = []

    def tearDown(self):
        for close in self.closers:
            close()

    def pair(self, a_groups=((GROUP, ""),), b_groups=((GROUP, ""),), **cfg):
        pa, pb, dead = self.ports
        a = Running("alice", pa, [pb, dead], a_groups, **{**self.TIMING, **cfg})
        b = Running("bob", pb, [pa], b_groups, **{**self.TIMING, **cfg})
        self.closers += [a.close, b.close]
        return a, b, f"127.0.0.1:{dead}"

    def test_a_repair_and_what_both_ledgers_count(self):
        """R5.10, R5.22: bodies only, headers not counted, on both sides."""
        a, b, _ = self.pair()
        request = len(encode_json(a.store.repair_request(GROUP).to_json()))
        a.core.repair(b.addr, GROUP)
        self.assertTrue(wait_for(a.idle))
        mine, theirs = a.view(b.addr), b.view(a.addr)
        self.assertEqual((mine["id"], mine["last_status"], mine["fails"], mine["failed"]), ("bob", 200, 0, False))
        self.assertEqual((mine["sent"], theirs["recv"]), ({"push": 0, "repair": 1, "probe": 0},
                                                         {"push": 0, "repair": 1}))
        self.assertEqual(mine["bytes_out"], request)
        self.assertEqual((theirs["bytes_in"], theirs["bytes_out"]), (mine["bytes_out"], mine["bytes_in"]))
        self.assertGreater(mine["bytes_in"], 0)
        self.assertEqual((theirs["id"], theirs["last_status"]), ("alice", 200))
        self.assertEqual((a.store.grange_ids(GROUP), b.store.grange_ids(GROUP)), ({"bob"}, {"alice"}))

    def test_startup_repairs_with_its_peers_and_shutdown_says_it_is_leaving(self):
        """6.1 step 5 and R6.16, as the running grange runs them."""
        a, b, dead = self.pair()
        began = time.monotonic()
        startup(a.core, lambda m: None)
        self.assertLess(time.monotonic() - began, 5.0)       # bounded to 5 seconds in total
        self.assertEqual((a.core.startup_pending, a.store.grange_ids(GROUP)), (0, {"bob"}))
        self.assertEqual(b.store.grange_ids(GROUP), {"alice"})
        self.assertTrue(a.view(dead)["failed"])              # the one that did not answer is not live yet
        began = time.monotonic()
        shutdown(a.core, lambda m: None)
        self.assertLess(time.monotonic() - began, 2.5)       # at most 2 seconds for the pushes
        self.assertTrue(wait_for(lambda: b.store.grange_ids(GROUP) == set()))
        (gone,) = b.store.mesh_view(GROUP)["forgotten"]
        self.assertEqual((gone["id"], gone["why"]), ("alice", "left"))

    def test_the_scheduler_runs_heartbeats_and_repairs_at_their_intervals(self):
        """R6.2, R6.13: the counter moves, and reaches the peer in a repair's list."""
        a, b, _ = self.pair(heartbeat_s=0.2, repair_s=0.2, discovery_s=30)
        scheduler = Scheduler(a.core, a.clock, lambda m: None).start()
        self.closers.append(scheduler.stop)
        self.assertTrue(wait_for(lambda: a.store.counter >= 4))

        def held_at_bob() -> int:
            return (b.store.mesh_view(GROUP)["entries"].get("alice") or {}).get("counter", 0)
        self.assertTrue(wait_for(lambda: held_at_bob() >= 4))
        self.assertGreaterEqual(a.core.mesh_view(GROUP)["sent"]["repair"], 3)
        self.assertEqual(a.view(b.addr)["sent"]["push"], 0)                  # a heartbeat is never pushed

    def test_a_port_where_nothing_listens_fails_at_once_with_no_status_and_a_word_or_two(self):
        """R6.20, R5.22."""
        a, b, dead = self.pair()
        a.core.repair(dead, GROUP)
        self.assertTrue(wait_for(a.idle))
        seen = a.view(dead)
        self.assertEqual((seen["failed"], seen["fails"], seen["last_fail_status"], seen["last_status"]),
                         (True, 1, None, None))
        self.assertTrue(0 < len(seen["last_error"].split()) <= 2, seen["last_error"])
        self.assertEqual((seen["bytes_out"], seen["bytes_in"], seen["id"]), (0, 0, None))
        self.assertNotIn(dead, a.core.live(GROUP))

    def test_a_peer_that_accepts_and_never_answers_fails_when_the_exchange_times_out(self):
        """R6.20: EXCHANGE_TIMEOUT_SECONDS for the whole exchange."""
        a, b, dead = self.pair()
        silent = socket.socket()
        silent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        silent.bind(("127.0.0.1", int(dead.rpartition(":")[2])))
        silent.listen(4)
        self.closers.append(silent.close)
        began = time.monotonic()
        a.core.repair(dead, GROUP)
        self.assertTrue(wait_for(a.idle, 5))
        took = time.monotonic() - began
        self.assertTrue(0.5 <= took < 2.0, took)             # the 0.6 seconds this test allows an exchange
        seen = a.view(dead)
        self.assertEqual((seen["failed"], seen["last_fail_status"], seen["last_status"], seen["last_error"]),
                         (True, None, None, "timeout"))

    def test_a_409_from_a_grange_that_does_not_carry_the_group_names_its_groups(self):
        """R5.11, R5.39, R5.22: the transport hands on the groups and the
        refusal's own text; the address is not marked failed."""
        a, b, _ = self.pair(a_groups=((GROUP, ""), (STAGING, "")))
        a.core.repair(b.addr, STAGING)
        self.assertTrue(wait_for(a.idle))
        staging = a.view(b.addr, STAGING)
        self.assertEqual((staging["carries"], staging["failed"], staging["role"]), (False, False, "outside"))
        self.assertEqual((staging["fails"], staging["last_fail_status"], staging["last_status"]), (1, 409, 409))
        (refusal,) = b.app.refusals("default")
        self.assertEqual((refusal["kind"], refusal["status"], refusal["count"]), ("group", 409, 1))
        self.assertEqual(staging["last_error"], refusal["note"])             # the `error` text of its body
        self.assertNotIn(STAGING, staging["last_error"])
        self.assertGreater(staging["bytes_in"], len(encode_json({"error": refusal["note"]})))   # and its `groups`
        self.assertNotIn(b.addr, a.core.live(STAGING))
        self.assertIn(b.addr, a.core.live(GROUP))
        a.core.repair(b.addr, GROUP)
        self.assertTrue(wait_for(a.idle))
        self.assertEqual((a.view(b.addr, GROUP)["carries"], a.view(b.addr, GROUP)["id"]), (True, "bob"))

    def test_a_refusal_for_another_super_user_key_marks_the_address_and_keeps_its_reason(self):
        """R5.34, R6.20, R5.22."""
        other = EXAMPLE_KEY
        a, b, _ = self.pair(b_groups=((GROUP, other),))
        a.core.repair(b.addr, GROUP)
        self.assertTrue(wait_for(a.idle))
        seen = a.view(b.addr)
        self.assertEqual((seen["failed"], seen["carries"], seen["last_fail_status"], seen["id"]),
                         (True, None, 409, None))
        (refusal,) = b.app.refusals("default")
        self.assertEqual((refusal["kind"], seen["last_error"]), ("superuser", refusal["note"][:ERROR_TEXT_MAX]))
        self.assertEqual(b.stats.snapshot()["rejected"]["superuser"], 1)

    @needs_openssl
    def test_a_change_put_to_one_grange_is_at_its_neighbour_within_one_second(self):
        """R6.11, R6.23: driven by the event, with no scheduler running."""
        boss = Signer()
        groups = ((GROUP, boss.public),)
        a, b, _ = self.pair(a_groups=groups, b_groups=groups)
        startup(a.core, lambda m: None)
        lead = Lead(boss, "alice-web")
        a.store.put_key(lead.entry)
        stmt = lead.statement(a.store.now_ms() + 300_000, [agent("acme-web-pr-98 fix tests", account="alice")])
        put = time.monotonic()
        a.store.put_statement(stmt)
        self.assertTrue(wait_for(lambda: b.store.statement(GROUP, "alice-web") == stmt, 1.0))
        self.assertLess(time.monotonic() - put, 1.0)
        self.assertEqual(board(b.store)["alice-web"]["agents"],
                         [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"}])


if __name__ == "__main__":
    unittest.main()
