"""The gossip core: every decision about who is talked to, and what is sent.

No threads and no sockets. It is driven by the clock object (`tick()`), by
the Store's events, by the ticker's resume signal, and by the results its
transport reports. The runtime (runtime.py) and the simulation (tests/sim)
use it unchanged, so the simulation exercises the real behaviour (R10.5).

Rules implemented here:
  R6.2   heartbeat: bump every HEARTBEAT_SECONDS, nothing sent
  R6.8   discovered set refreshed every DISCOVERY_SECONDS
  R6.10  live set, neighbours (ring successor plus hash-ranked picks), probe,
         choice of repair peer
  R6.11  own content changes and corrections pushed at once to all neighbours
  R6.12  new bodies forwarded once to all neighbours except the sender
  R6.23  a newer key entry for another grange handed on once, the same way
  R5.38  a message carries the entry remembered for the grange it goes to
  R6.13  one repair every REPAIR_SECONDS
  R6.16  leaving
  R6.19  address-to-id binding from the most recent successful exchange
  R6.20  failed marks
  R6.22  resume: bump and repair at once
  R5.16  nothing is sent while the image is stale
  R5.35  a repair response with an older key entry is not used
  R5.22  the exchange ledger kept for each discovered address
  6.1    startup: discovery, then up to FANOUT parallel repairs
"""
from __future__ import annotations

import hashlib
import random
import threading
from typing import Callable, NamedTuple, Optional

from .config import ERROR_TEXT_MAX
from .model import GossipMessage
from .state import ENTRY, FORWARD, OlderKey


class Result(NamedTuple):
    """What a transport reports for one request. `ok` means a 2xx answer;
    anything else, a timeout, a refusal, or an error status, is a failure
    (R6.20). `response` is the parsed repair response, if one was expected."""
    ok: bool
    status: Optional[int] = None
    response: Optional[GossipMessage] = None
    error: str = ""                   # why it failed, for the ledger (R5.22)
    bytes_out: int = 0                # body bytes sent
    bytes_in: int = 0                 # body bytes received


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

        self.discovered: dict = {}          # address -> online hint
        self.discovery_answered = False
        self.discovery_at: Optional[float] = None   # the last refresh that was answered
        self.ledger: dict = {}              # address -> Ledger, while it is discovered (R5.22)
        self.binding: dict = {}             # address -> grange id (R6.19)
        self.failed: set = set()            # R6.20
        self._live_key: Optional[tuple] = None
        self._neighbours: list = []
        self._source_map: dict = {}         # source IP -> topology address
        self._logged: set = set()

        self.stale = False
        self.leaving = False
        self.outstanding = 0                # requests in flight
        self.startup_pending = 0
        self.startup_ok = 0
        self.sent = {"push": 0, "repair": 0, "probe": 0}

        now = clock.monotonic()
        self.next_heartbeat = now + cfg.heartbeat_s
        self.next_repair = now + cfg.repair_s
        self.next_discovery = now + cfg.discovery_s
        store.subscribe_batch(self.on_store_events)

    # ---------------------------------------------------------------- the live set

    def _live(self) -> list:
        live_ids = self.store.peer_id_set()
        return sorted(a for a, hint in self.discovered.items()
                      if a not in self.failed and (self.binding.get(a) in live_ids or hint))

    def live(self) -> list:
        with self._lock:
            return self._live()

    def neighbours(self) -> list:
        """Recomputed only when the live set changes (R6.10)."""
        with self._lock:
            live = self._live()
            key = tuple(live)
            if key != self._live_key:
                self._live_key = key
                self._neighbours = choose_neighbours(self.store.grange_id, self.own, live, self.cfg.fanout)
                if self.stats is not None:
                    self.stats.set_peers(len(self.discovered), len(live))
            return list(self._neighbours)

    def outside(self) -> list:
        """Discovered addresses outside the live set: the probe's choices."""
        with self._lock:
            live = set(self._live())
            return sorted(a for a in self.discovered if a not in live)

    def repair_peer(self) -> Optional[str]:
        """Uniform from live non-neighbours, else from the whole live set (R6.10)."""
        nbrs = set(self.neighbours())
        live = self.live()
        if not live:
            return None
        pool = [a for a in live if a not in nbrs] or live
        return self.rng.choice(pool)

    def mesh_view(self) -> dict:
        """What /v1/mesh takes from the core (R5.20 to R5.22): this grange's
        address and totals, and one entry per discovered address in byte order,
        with its binding, hint, mark, role, and ledger."""
        with self._lock:
            now = self.clock.monotonic()
            nbrs = self.neighbours()
            live = set(self._live())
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
                entry = {"address": addr, "id": self.binding.get(addr), "hostname": names.get(addr) or "",
                         "hint": self.discovered[addr], "failed": addr in self.failed, "role": role}
                entry.update((self.ledger.get(addr) or Ledger()).view(now))
                peers.append(entry)
            age = None if self.discovery_at is None else round(max(0.0, now - self.discovery_at), 1)
            return {"address": self.own, "sent": dict(self.sent), "outstanding": self.outstanding,
                    "neighbours": nbrs, "discovered": len(self.discovered), "live": len(live),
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
            for a in [a for a in self.ledger if a not in self.discovered]:
                del self.ledger[a]                    # R5.22: discarded with the address
            for a in self.discovered:
                self.ledger.setdefault(a, Ledger())
            for a, online in self.discovered.items():
                if online:
                    self.failed.discard(a)            # R6.20: the next refresh reporting it online
            self._source_map = {}
            self._live_key = None                     # recount, and recompute if the live set moved
        self.neighbours()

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

    def _bind(self, addr: str, gid: str) -> None:
        old = self.binding.get(addr)
        if old != gid:
            self.binding[addr] = gid
            if old is not None:
                self._log_once(("rebind", addr, gid), f"address {addr} is now grange {gid!r} (was {old!r})")
        hint = self._hostname_hint(addr)
        if hint is not None and hint != gid:
            self._log_once(("hint", addr, gid, hint), f"address {addr}: sidecar hostname says {hint!r}, "
                                                       f"records say {gid!r}; going by the records")

    def _hostname_hint(self, addr: str) -> Optional[str]:
        names = getattr(self.discovery, "hostnames", None)
        name = names.get(addr) if isinstance(names, dict) else None
        if name and name.startswith("grange-"):
            return name[len("grange-"):]
        return None

    def on_incoming(self, addr: Optional[str], sender: str, kind: Optional[str] = None,
                    status: Optional[int] = None, bytes_in: int = 0, bytes_out: int = 0,
                    lag: Optional[int] = None) -> None:
        """An accepted request from `addr`: clears its mark, binds it (R6.19,
        R6.20), and is entered in its ledger (R5.22). `lag` is the number of
        bodies a repair's answer carried."""
        if addr is None:
            return
        with self._lock:
            self.failed.discard(addr)
            self._bind(addr, sender)
            led = self.ledger.get(addr)
            if led is not None:
                led.last_ok_at = self.clock.monotonic()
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

    def on_refused(self, addr: Optional[str], status: int, bytes_in: int = 0, bytes_out: int = 0) -> None:
        """A request from a discovered address that this grange refused: it is
        the most recent request between the two (R5.22), and nothing more."""
        with self._lock:
            led = self.ledger.get(addr) if addr is not None else None
            if led is not None:
                led.last_status = status
                led.bytes_in += bytes_in
                led.bytes_out += bytes_out

    # ------------------------------------------------------------------ sending

    def _can_send(self) -> bool:
        return not self.stale

    def _send(self, addr: str, msg: GossipMessage, kind: str, on_done=None) -> None:
        with self._lock:
            self.outstanding += 1
            self.sent[kind] += 1
            led = self.ledger.get(addr)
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
        followup, events = None, []
        if result.ok and kind != "push" and result.response is not None:
            # The response is merged before anything is recorded about the exchange, because
            # the merge is what can still refuse it. Its events wait until the address is
            # bound, as they always have.
            try:
                followup, events = self.store.merge_repair_response(result.response, source=addr)
            except OlderKey as older:                     # R5.35: not used, and the exchange has failed
                result = Result(False, result.status, None, str(older), result.bytes_out, result.bytes_in)
        with self._lock:
            led = self.ledger.get(addr)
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
                self.failed.add(addr)                 # R6.20
                return
            self.failed.discard(addr)
            if result.response is not None:
                self._bind(addr, result.response.sender)
        if self.stats is not None:
            self.stats.gossip_ok()
        if followup is not None:
            self.store.dispatch(events)
            with self._lock:
                led = self.ledger.get(addr)
                if led is not None:
                    led.lag = len(followup)           # what the other side lacked or held older
            if followup and self._can_send() and not self.leaving:
                self.push(addr, followup)

    def push(self, addr: str, records: list, entries=()) -> None:
        """`entries` go beside the records. The grange at `addr`, when an id is
        bound to it, also gets its own entry if R5.38 says so."""
        for msg in self.store.push_messages(records, self.bound_id(addr), entries):
            self._send(addr, msg, "push")

    def repair(self, addr: str, kind: str = "repair", on_done=None) -> None:
        self._send(addr, self.store.repair_request(self.bound_id(addr)), kind, on_done)

    def on_store_events(self, events: list) -> None:
        """R6.11, R6.12, and R6.23: event-driven, no scheduler tick involved.
        A body or a key entry goes to every neighbour but the one it came
        from."""
        if not self._can_send() or self.leaving:
            return
        targets = {}
        for n in self.neighbours():
            records = [ev.record for ev in events
                       if ev.kind != ENTRY and not (ev.kind == FORWARD and ev.source == n)]
            entries = [ev.entry for ev in events if ev.kind == ENTRY and ev.source != n]
            if records or entries:
                targets[n] = (records, entries)
        for n, (records, entries) in targets.items():
            self.push(n, records, entries)

    # ------------------------------------------------------------------- timers

    def probe(self) -> Optional[str]:
        """One repair attempt to a random discovered address outside the live
        set, whatever its hint and mark say (R6.10)."""
        outside = self.outside()
        if not outside or not self._can_send():
            return None
        addr = self.rng.choice(outside)
        self.repair(addr, kind="probe")
        return addr

    def offer_pending(self) -> list:
        """R6.23: once every DISCOVERY_SECONDS, a push to each live grange that
        is still owed its key entry. The push has no records; R5.38 puts the
        entry in it. It is what makes up for a hand-on that was lost: a grange
        repairs with a neighbour only when it has no other live peer, so in a
        quiet mesh nothing else would send it. Returns the addresses pushed
        to."""
        if not self._can_send():
            return []
        live = set(self.live())
        owed = []
        for gid in self.store.pending():
            addr = self.find_address(gid)                 # the address the id is bound to, if any
            if addr in live:
                self.push(addr, [])
                owed.append(addr)
        return owed

    def repair_tick(self) -> Optional[str]:
        if not self._can_send():
            return None
        addr = self.repair_peer()
        if addr is None:
            return self.probe()                       # every repair tick while the live set is empty
        self.repair(addr)
        return addr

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
            self.probe()                              # every DISCOVERY_SECONDS
            self.offer_pending()
        if now >= self.next_repair:
            self.next_repair = self._next(self.next_repair, self.cfg.repair_s, now)
            self.repair_tick()
        else:
            self.neighbours()                         # keep the live set and the counts current
        return min(self.next_heartbeat, self.next_repair, self.next_discovery)

    @staticmethod
    def _next(deadline: float, period: float, now: float) -> float:
        deadline += period
        if deadline <= now:                           # missed ticks are skipped, not replayed
            deadline = now + period
        return deadline

    def on_resume(self, gap: float = 0.0) -> None:
        """R6.22: bump and repair at once."""
        self.store.bump()
        self.next_heartbeat = self.clock.monotonic() + self.cfg.heartbeat_s
        self.repair_tick()

    # --------------------------------------------------------------- lifecycle

    def start(self) -> int:
        """Startup step 5: discovery once, then repairs with up to FANOUT peers
        in parallel. Their follow-up pushes deliver this grange's first record.
        Returns the number of repairs sent; `startup_pending` counts down."""
        self.refresh_discovery()
        targets = self.neighbours()[: self.cfg.fanout]
        with self._lock:
            self.startup_pending = len(targets)
            self.startup_ok = 0

        def one_done(result):
            with self._lock:
                self.startup_pending -= 1
                if result is not None and result.ok:
                    self.startup_ok += 1
        for addr in targets:
            if self._can_send():
                self.repair(addr, on_done=one_done)
            else:
                one_done(None)
        now = self.clock.monotonic()
        self.next_repair = now + self.cfg.repair_s
        self.next_discovery = now + self.cfg.discovery_s
        return len(targets)

    def leave(self) -> int:
        """R6.16: a leaving body to all neighbours. Returns the number of pushes;
        the runtime waits at most two seconds for `outstanding` to drain."""
        body = self.store.leave()
        nbrs = self.neighbours()
        with self._lock:
            self.leaving = True
        if not self._can_send():
            return 0
        for n in nbrs:
            self.push(n, [body])                  # the last message to a grange is a message to it (R5.38)
        return len(nbrs)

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
