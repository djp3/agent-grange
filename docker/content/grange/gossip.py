"""The gossip core: every decision about who is talked to, and what is sent.

No threads and no sockets. It is driven by the clock object (`tick()`), by
the Store's events, by the ticker's resume signal, and by the results its
transport reports. The runtime (runtime.py) and the simulation (tests/sim)
use it unchanged, so the simulation exercises the real behaviour (R10.5).

A grange carries one or more groups, and each is a mesh of its own (R5.39):
its live set, its neighbours, its failed marks, its ledgers, and its repairs
are kept apart. The discovered addresses and their binding to grange ids are
the same for every group.

Rules implemented here:
  R6.2   heartbeat: bump every HEARTBEAT_SECONDS, nothing sent
  R6.8   discovered set refreshed every DISCOVERY_SECONDS
  R6.10  for each group: live set, neighbours (ring successor plus hash-ranked
         picks), probe, choice of repair peer
  R6.11  the own entry pushed at once when it says leaving or was corrected
  R6.12  entries that make a grange known, restart it, bring it back, or say
         it is leaving, pushed on once to all neighbours except the sender
  R6.23  a newer key entry and a changed statement pushed on the same way
  R6.13  one repair every REPAIR_SECONDS, for each group
  R6.16  leaving
  R6.19  address-to-id binding from the most recent successful exchange
  R6.20  failed marks, for each group
  R6.22  resume: bump and repair at once
  R5.16  nothing is sent while the image is stale
  R5.39  an address that says which groups it carries is not asked about the
         others again, until its grange is seen to have started again
  R5.41  a repair answer with a signature that does not check is not used
  R5.22  the exchange ledger kept for each discovered address, for each group
  6.1    startup: discovery, then up to FANOUT parallel repairs in each group
"""
from __future__ import annotations

import hashlib
import random
import threading
from typing import Callable, NamedTuple, Optional

from .config import ERROR_TEXT_MAX
from .model import GossipMessage
from .state import GRANGE, KEY, LOCAL, STATEMENT, Refusal


class Result(NamedTuple):
    """What a transport reports for one request. `ok` means a 2xx answer;
    anything else, a timeout, a refusal, or an error status, is a failure
    (R6.20). `response` is the parsed repair answer, if one was expected.
    `groups` is the list a refusal gave of the groups the refuser carries
    (R5.11), or None."""
    ok: bool
    status: Optional[int] = None
    response: Optional[GossipMessage] = None
    error: str = ""                   # why it failed, for the ledger (R5.22)
    bytes_out: int = 0                # body bytes sent
    bytes_in: int = 0                 # body bytes received
    groups: Optional[tuple] = None


class Ledger:
    """What has passed between this grange and one discovered address (R5.22).
    Times are on the monotonic clock; None means it has not happened."""

    __slots__ = ("last_ok_at", "last_fail_at", "last_status", "last_fail_status", "last_error",
                 "fails", "sent", "recv", "bytes_out", "bytes_in", "lag")

    def __init__(self):
        self.last_ok_at: Optional[float] = None
        self.last_fail_at: Optional[float] = None
        self.last_status: Optional[int] = None
        self.last_fail_status: Optional[int] = None
        self.last_error = ""
        self.fails = 0
        self.sent = {"push": 0, "repair": 0, "probe": 0}
        self.recv = {"push": 0, "repair": 0}
        self.bytes_out = 0
        self.bytes_in = 0
        self.lag: Optional[int] = None

    def view(self, now: float) -> dict:
        def age(at):
            return None if at is None else round(max(0.0, now - at), 1)
        return {"last_ok_age_s": age(self.last_ok_at), "last_status": self.last_status,
                "fails": self.fails, "last_fail_age_s": age(self.last_fail_at),
                "last_fail_status": self.last_fail_status, "last_error": self.last_error,
                "sent": dict(self.sent), "recv": dict(self.recv),
                "bytes_out": self.bytes_out, "bytes_in": self.bytes_in, "lag": self.lag}



def hash_rank(own_id: str, addr: str) -> bytes:
    """Stable, per-grange, salt-free (Python's hash() is salted per process)."""
    return hashlib.sha256(f"{own_id}/{addr}".encode("utf-8")).digest()


def addr_host(addr: str) -> str:
    return addr.rpartition(":")[0]


def choose_neighbours(own_id: str, own_addr: str, live: list, fanout: int) -> list:
    """R6.10: the successor of our own address in sorted order, plus the
    FANOUT - 1 other live addresses with the lowest sha256 of id joined to
    address. Sorted order is the byte order of the host:port strings."""
    if not live or fanout < 1:
        return []
    ordered = sorted(live)
    successor = next((a for a in ordered if a > own_addr), ordered[0])
    others = sorted((a for a in ordered if a != successor), key=lambda a: hash_rank(own_id, a))
    return [successor] + others[:fanout - 1]


EVERY_GROUP = "*"                # not a group's name: a request refused before its group was read (R5.22)


class _Net:
    """One group's side of the core (R5.39)."""

    def __init__(self, name: str):
        self.name = name
        self.failed: set = set()            # R6.20
        self.absent: set = set()            # addresses that have said they do not carry this group
        self.carriers: set = set()          # addresses an exchange about this group has succeeded with
        self.ledger: dict = {}              # address -> Ledger, while it is discovered (R5.22)
        self.live_key: Optional[tuple] = None
        self.neighbours: list = []
        self.sent = {"push": 0, "repair": 0, "probe": 0}
        self.last_ok_at: Optional[float] = None   # the last successful exchange about this group, with anyone


class Core:
    def __init__(self, store, cfg, clock, transport, discovery, own_address: str,
                 stats=None, rng: Optional[random.Random] = None,
                 resolve: Optional[Callable[[str], Optional[str]]] = None,
                 log: Callable[[str], None] = None):
        self.store = store
        self.cfg = cfg
        self.clock = clock
        self.transport = transport
        self.discovery = discovery
        self.own = own_address
        self.stats = stats
        self.rng = rng or random.Random()
        self.resolve = resolve or (lambda host: host)
        self.log = log or (lambda m: None)
        self._lock = threading.RLock()

        self.nets = {name: _Net(name) for name in cfg.group_names}
        self.discovered: dict = {}          # address -> online hint
        self.discovery_answered = False
        self.discovery_at: Optional[float] = None   # the last refresh that was answered
        self.binding: dict = {}             # address -> grange id (R6.19)
        self._incarnation: dict = {}        # grange id -> the latest incarnation seen of it, in any group
        self._source_map: dict = {}         # source IP -> topology address
        self._logged: set = set()

        self.stale = False
        self.leaving = False
        self.outstanding = 0                # requests in flight
        self.startup_pending = 0
        self.startup_ok = 0

        now = clock.monotonic()
        self.next_heartbeat = now + cfg.heartbeat_s
        self.next_repair = now + cfg.repair_s
        self.next_discovery = now + cfg.discovery_s
        store.subscribe_batch(self.on_store_events)

    @property
    def groups(self) -> tuple:
        return tuple(self.nets)

    @property
    def sent(self) -> dict:
        """Requests sent since start, over every group."""
        with self._lock:
            return {kind: sum(net.sent[kind] for net in self.nets.values()) for kind in ("push", "repair", "probe")}

    # ---------------------------------------------------------------- the live set

    def _live(self, net: _Net) -> list:
        live_ids = self.store.grange_ids(net.name)
        return sorted(a for a, hint in self.discovered.items()
                      if a not in net.failed and a not in net.absent and (self.binding.get(a) in live_ids or hint))

    def live(self, group: str) -> list:
        with self._lock:
            return self._live(self.nets[group])

    def neighbours(self, group: str) -> list:
        """Recomputed only when the group's live set changes (R6.10)."""
        with self._lock:
            net = self.nets[group]
            live = self._live(net)
            key = tuple(live)
            if key != net.live_key:
                net.live_key = key
                net.neighbours = choose_neighbours(self.store.grange_id, self.own, live, self.cfg.fanout)
                self._count_peers()
            return list(net.neighbours)

    def _count_peers(self) -> None:
        if self.stats is not None:
            live = set()
            for net in self.nets.values():
                live.update(net.live_key or ())
            self.stats.set_peers(len(self.discovered), len(live))

    def outside(self, group: str) -> list:
        """Discovered addresses outside the group's live set: the probe's
        choices. One known not to carry the group is not among them (R5.39)."""
        with self._lock:
            net = self.nets[group]
            live = set(self._live(net))
            return sorted(a for a in self.discovered if a not in live and a not in net.absent)

    def repair_peer(self, group: str) -> Optional[str]:
        """Uniform from the whole live set, neighbours included (R6.10). Heartbeats travel by
        repair alone, so no live grange may be out of repair's reach."""
        live = self.live(group)
        return self.rng.choice(live) if live else None

    def mesh_view(self, group: str) -> dict:
        """What /v1/mesh takes from the core for one group (R5.20 to R5.22):
        this grange's address and totals, and one entry per discovered address
        in byte order, with its binding, hint, mark, role, and ledger."""
        with self._lock:
            now = self.clock.monotonic()
            net = self.nets[group]
            nbrs = self.neighbours(group)
            live = set(self._live(net))
            names = getattr(self.discovery, "hostnames", None)
            names = names if isinstance(names, dict) else {}
            peers = []
            for addr in sorted(self.discovered):
                if nbrs and addr == nbrs[0]:
                    role = "successor"
                elif addr in nbrs:
                    role = "neighbour"
                else:
                    role = "pool" if addr in live else "outside"
                carries = False if addr in net.absent else (True if addr in net.carriers else None)
                entry = {"address": addr, "id": self.binding.get(addr), "hostname": names.get(addr) or "",
                         "hint": self.discovered[addr], "failed": addr in net.failed, "carries": carries,
                         "role": role}
                entry.update((net.ledger.get(addr) or Ledger()).view(now))
                peers.append(entry)
            age = None if self.discovery_at is None else round(max(0.0, now - self.discovery_at), 1)
            ok_age = None if net.last_ok_at is None else round(max(0.0, now - net.last_ok_at), 1)
            return {"address": self.own, "sent": dict(net.sent), "outstanding": self.outstanding,
                    "neighbours": nbrs, "discovered": len(self.discovered), "live": len(live),
                    "last_ok_age_s": ok_age,
                    "discovery_age_s": age, "peers": peers}

    def find_address(self, peer: str) -> Optional[str]:
        """The discovered address `peer` names (R5.27): the address itself,
        with or without its port, or the grange id bound to it."""
        with self._lock:
            if peer in self.discovered:
                return peer
            for addr in sorted(self.discovered):
                if addr_host(addr) == peer:
                    return addr
            for addr in sorted(self.discovered):
                if self.binding.get(addr) == peer:
                    return addr
            return None

    def bound_id(self, addr: str) -> Optional[str]:
        with self._lock:
            return self.binding.get(addr)

    # ---------------------------------------------------------------- discovery

    def refresh_discovery(self) -> None:
        try:
            peers = self.discovery.peers()
        except Exception as e:                       # a failed refresh keeps the last list
            self._log_once(("discovery", str(e)), f"discovery: refresh failed: {e}")
            return
        with self._lock:
            self.discovered = {a: bool(online) for a, online in peers.items() if a != self.own}
            self.discovery_answered = True
            self.discovery_at = self.clock.monotonic()
            for net in self.nets.values():
                for a in [a for a in net.ledger if a not in self.discovered]:
                    del net.ledger[a]                 # R5.22: discarded with the address
                for a, online in self.discovered.items():
                    net.ledger.setdefault(a, Ledger())
                    if online:
                        net.failed.discard(a)         # R6.20: the next refresh reporting it online
                for known in (net.absent, net.carriers):
                    known.intersection_update(self.discovered)
                net.live_key = None                   # recount, and recompute if the live set moved
            self._source_map = {}
            # An incarnation is kept to notice that a grange has started again (R5.39), which only
            # matters for one bound to an address or still in a list. The rest are let go here, so
            # ids that have gone, or were made up, do not stay for the life of the process.
            wanted = set(self.binding.values()) | set(self.store.peer_ids())
            self._incarnation = {gid: seen for gid, seen in self._incarnation.items() if gid in wanted}
        for group in self.nets:
            self.neighbours(group)

    def address_for_source(self, source_ip: str) -> Optional[str]:
        """The discovered address whose host resolves to an incoming request's
        source IP (R6.19, R6.9)."""
        with self._lock:
            if source_ip in self._source_map:
                return self._source_map[source_ip]
            found = None
            for a in self.discovered:
                if self.resolve(addr_host(a)) == source_ip:
                    found = a
                    break
            self._source_map[source_ip] = found
            return found

    # ------------------------------------------------------------------ binding

    def _forget_groups(self, addr: str) -> None:
        """What is known of the groups an address carries is forgotten: its
        grange may have started again with others (R5.39)."""
        for net in self.nets.values():
            net.absent.discard(addr)
            net.carriers.discard(addr)
            net.live_key = None

    def _bind(self, addr: str, gid: str) -> None:
        old = self.binding.get(addr)
        if old != gid:
            self.binding[addr] = gid
            if old is not None:
                self._forget_groups(addr)
                self._log_once(("rebind", addr, gid), f"address {addr} is now grange {gid!r} (was {old!r})")
        hint = self._hostname_hint(addr)
        if hint is not None and hint != gid:
            self._log_once(("hint", addr, gid, hint), f"address {addr}: sidecar hostname says {hint!r}, "
                                                       f"its messages say {gid!r}; going by the messages")

    def _hostname_hint(self, addr: str) -> Optional[str]:
        names = getattr(self.discovery, "hostnames", None)
        name = names.get(addr) if isinstance(names, dict) else None
        if name and name.startswith("grange-"):
            return name[len("grange-"):]
        return None

    def _carries(self, net: _Net, addr: str) -> None:
        net.failed.discard(addr)
        net.absent.discard(addr)
        net.carriers.add(addr)

    def on_incoming(self, addr: Optional[str], sender: str, group: str, kind: Optional[str] = None,
                    status: Optional[int] = None, bytes_in: int = 0, bytes_out: int = 0,
                    lag: Optional[int] = None) -> None:
        """An accepted request about `group` from `addr`: clears its mark,
        shows that it carries the group, binds it (R6.19, R6.20), and is
        entered in its ledger (R5.22). `lag` is the number of key entries and
        statements a repair's answer carried."""
        if addr is None:
            return
        with self._lock:
            net = self.nets[group]
            self._carries(net, addr)
            self._bind(addr, sender)
            net.last_ok_at = self.clock.monotonic()
            led = net.ledger.get(addr)
            if led is not None:
                led.last_ok_at = net.last_ok_at
                if status is not None:
                    led.last_status = status
                if kind in led.recv:
                    led.recv[kind] += 1
                led.bytes_in += bytes_in
                led.bytes_out += bytes_out
                if lag is not None:
                    led.lag = lag
        if self.stats is not None:
            self.stats.gossip_ok()

    def on_refused(self, addr: Optional[str], status: int, bytes_in: int = 0, bytes_out: int = 0,
                   group: Optional[str] = None) -> None:
        """A request from a discovered address that this grange refused: it is
        the most recent request between the two about that group (R5.22), and
        nothing more. One refused before this grange read which group it was
        about (`group` is EVERY_GROUP) is that in every group's ledger. One
        about a group this grange does not carry has no ledger to go in."""
        with self._lock:
            nets = list(self.nets.values()) if group == EVERY_GROUP else [self.nets.get(group)]
            for net in nets:
                led = net.ledger.get(addr) if net is not None and addr is not None else None
                if led is not None:
                    led.last_status = status
                    led.bytes_in += bytes_in
                    led.bytes_out += bytes_out

    # ------------------------------------------------------------------ sending

    def _can_send(self) -> bool:
        return not self.stale

    def _send(self, addr: str, msg: GossipMessage, kind: str, on_done=None) -> None:
        with self._lock:
            net = self.nets[msg.group]
            self.outstanding += 1
            net.sent[kind] += 1
            led = net.ledger.get(addr)
            if led is not None:
                led.sent[kind] += 1

        def done(result: Result) -> None:
            try:
                self._on_result(addr, kind, msg, result)
                if on_done is not None:
                    on_done(result)
            finally:
                with self._lock:
                    self.outstanding -= 1

        self.transport.send(addr, msg, kind != "push", done)

    def _on_result(self, addr: str, kind: str, request: GossipMessage, result: Result) -> None:
        group = request.group
        followup, events = None, []
        if result.ok and kind != "push" and result.response is not None:
            # The answer is merged before anything is recorded about the exchange, because
            # the merge is what can still refuse it. Its events wait until the address is bound.
            try:
                followup, events = self.store.merge_repair_response(result.response, source=addr)
            except Refusal as refusal:                    # R5.41: not used, and the exchange has failed
                result = Result(False, result.status, None, refusal.message, result.bytes_out, result.bytes_in)
        with self._lock:
            net = self.nets[group]
            if result.ok:
                net.last_ok_at = self.clock.monotonic()
            led = net.ledger.get(addr)
            if led is not None:
                now = self.clock.monotonic()
                led.last_status = result.status
                led.bytes_out += result.bytes_out
                led.bytes_in += result.bytes_in
                if result.ok:
                    led.last_ok_at = now
                else:
                    led.fails += 1
                    led.last_fail_at = now
                    led.last_fail_status = result.status
                    reason = result.error or ("timeout" if result.status is None else f"HTTP {result.status}")
                    led.last_error = reason[:ERROR_TEXT_MAX]
            if not result.ok:
                if result.groups is not None and group not in result.groups:
                    # R5.39: it carries other groups than this one. Not a failed mark, which the
                    # next refresh would clear: it is known, for each of our groups, whether it
                    # carries it, until its grange is seen to have started again.
                    for other in self.nets.values():
                        if other.name in result.groups:
                            other.absent.discard(addr)
                        else:
                            other.absent.add(addr)
                            other.carriers.discard(addr)
                        other.live_key = None
                else:
                    net.failed.add(addr)              # R6.20
                return
            self._carries(net, addr)
            if result.response is not None:
                self._bind(addr, result.response.sender)
        if self.stats is not None:
            self.stats.gossip_ok()
        if followup is not None:
            self.store.dispatch(events)
            entries, statements = followup
            with self._lock:
                led = self.nets[group].ledger.get(addr)
                if led is not None:
                    led.lag = len(entries) + len(statements)   # what the other side lacked
            if (entries or statements) and self._can_send() and not self.leaving:
                self.push(addr, group, entries=entries, statements=statements)

    def push(self, addr: str, group: str, granges: Optional[dict] = None, entries=(), statements=()) -> None:
        for msg in self.store.push_messages(group, granges, entries, statements):
            self._send(addr, msg, "push")

    def repair(self, addr: str, group: str, kind: str = "repair", on_done=None) -> None:
        self._send(addr, self.store.repair_request(group), kind, on_done)

    def on_store_events(self, events: list) -> None:
        """R6.11, R6.12, and R6.23: event-driven, no scheduler tick involved.
        What a group's events bring goes to every neighbour in that group but
        the one it came from. The own entry goes out in every group."""
        with self._lock:
            for ev in events:
                if ev.kind == GRANGE:                     # a grange seen to have started again (R5.39)
                    known = self._incarnation.get(ev.grange)
                    if known is not None and ev.entry.incarnation > known:
                        for addr in [a for a, gid in self.binding.items() if gid == ev.grange]:
                            self._forget_groups(addr)
                    if known is None or ev.entry.incarnation > known:
                        self._incarnation[ev.grange] = ev.entry.incarnation
        if not self._can_send() or self.leaving:
            return
        own = self.store.grange_id
        for group in self.nets:
            mine = [ev for ev in events if ev.group == group or ev.kind == LOCAL]
            if not mine:
                continue
            for n in self.neighbours(group):
                granges, entries, statements = {}, [], []
                for ev in mine:
                    if ev.kind == LOCAL:
                        granges[own] = ev.entry
                    elif ev.source == n:
                        continue
                    elif ev.kind == GRANGE:
                        granges[ev.grange] = ev.entry
                    elif ev.kind == KEY:
                        entries.append(ev.key_entry)
                    elif ev.kind == STATEMENT:
                        statements.append(ev.statement)
                if granges or entries or statements:
                    self.push(n, group, granges, entries, statements)

    # ------------------------------------------------------------------- timers

    def probe(self, group: str) -> Optional[str]:
        """One repair attempt to a random discovered address outside the
        group's live set, whatever its hint and mark say (R6.10)."""
        outside = self.outside(group)
        if not outside or not self._can_send():
            return None
        addr = self.rng.choice(outside)
        self.repair(addr, group, kind="probe")
        return addr

    def repair_tick(self) -> list:
        """One repair for each group (R6.13), or a probe while its live set is
        empty. Returns the addresses asked."""
        if not self._can_send():
            return []
        asked = []
        for group in self.nets:
            addr = self.repair_peer(group)
            if addr is None:
                addr = self.probe(group)              # every repair tick while the live set is empty
            else:
                self.repair(addr, group)
            if addr is not None:
                asked.append(addr)
        return asked

    def tick(self) -> float:
        """Run whatever is due. Returns the next deadline on the monotonic clock."""
        now = self.clock.monotonic()
        if self.leaving:
            return now + 1.0
        if now >= self.next_heartbeat:
            self.store.bump()                         # R6.2: nothing sent
            self.next_heartbeat = self._next(self.next_heartbeat, self.cfg.heartbeat_s, now)
        if now >= self.next_discovery:
            self.next_discovery = self._next(self.next_discovery, self.cfg.discovery_s, now)
            self.refresh_discovery()
            for group in self.nets:
                self.probe(group)                     # every DISCOVERY_SECONDS
        if now >= self.next_repair:
            self.next_repair = self._next(self.next_repair, self.cfg.repair_s, now)
            self.repair_tick()
        else:
            for group in self.nets:
                self.neighbours(group)                # keep the live sets and the counts current
        return min(self.next_heartbeat, self.next_repair, self.next_discovery)

    @staticmethod
    def _next(deadline: float, period: float, now: float) -> float:
        deadline += period
        if deadline <= now:                           # missed ticks are skipped, not replayed
            deadline = now + period
        return deadline

    def on_resume(self, gap: float = 0.0) -> None:
        """R6.22: bump and repair at once, in each group."""
        self.store.bump()
        self.next_heartbeat = self.clock.monotonic() + self.cfg.heartbeat_s
        self.repair_tick()

    # --------------------------------------------------------------- lifecycle

    def start(self) -> int:
        """Startup step 5: discovery once, then, for each group, repairs with
        up to FANOUT peers in parallel. The list each sends has this grange's
        first entry in it. Returns the number of repairs sent;
        `startup_pending` counts down."""
        self.refresh_discovery()
        targets = [(addr, group) for group in self.nets for addr in self.neighbours(group)[: self.cfg.fanout]]
        with self._lock:
            self.startup_pending = len(targets)
            self.startup_ok = 0

        def one_done(result):
            with self._lock:
                self.startup_pending -= 1
                if result is not None and result.ok:
                    self.startup_ok += 1
        for addr, group in targets:
            if self._can_send():
                self.repair(addr, group, on_done=one_done)
            else:
                one_done(None)
        now = self.clock.monotonic()
        self.next_repair = now + self.cfg.repair_s
        self.next_discovery = now + self.cfg.discovery_s
        return len(targets)

    def leave(self) -> int:
        """R6.16: the entry that says leaving, to all neighbours in every
        group. Returns the number of pushes; the runtime waits at most two
        seconds for `outstanding` to drain."""
        entry = self.store.leave()
        targets = [(n, group) for group in self.nets for n in self.neighbours(group)]
        with self._lock:
            self.leaving = True
        if not self._can_send():
            return 0
        for n, group in targets:
            self.push(n, group, {self.store.grange_id: entry})
        return len(targets)

    def set_stale(self, stale: bool) -> None:
        with self._lock:
            self.stale = stale

    # ----------------------------------------------------------------- logging

    def _log_once(self, key, msg: str) -> None:
        with self._lock:
            if key in self._logged:
                return
            self._logged.add(key)
        self.log(msg)
