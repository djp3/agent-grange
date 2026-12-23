"""The Store: everything one grange knows, and the rules for changing it.

Pure Python, no sockets, no threads of its own. Thread-safe: the local API,
the ticker, and the gossip workers all call in. Time comes from the clock
object (monotonic for ages, wall only for the incarnation).

Rules implemented here:
  R4.5   merge, in two parts: content by (incarnation, rev), liveness by
         counter within the stored body's incarnation
  R4.8   incarnation correction, with duplicate-id damping
  R4.9   counter and rev start at 1 and never decrease within an incarnation
  R4.14  the newest key entry taken for each id, and no entry below its serial
  R5.3   farm pushes: what is and is not a content change
  R5.5   the picture: local grange first, then the others by id
  R5.6-8 the cursor and the long-poll wait
  R5.10  repair request and response bodies, stamped with stored liveness (4.2)
  R5.17  the record cap and trimming to the message caps
  R5.36  what gossip carries about one grange, for the local API
  R5.37  key entries beside the records: an own one taken, another's remembered
  R5.38  a message carries the entry remembered for the grange it is sent to
  R5.18  digest entries refresh only a stored body of the same incarnation
  R6.3   farm_stale, owned by the origin, including the never-pushed case
  R6.4-7 expiry, leaving, the forget map, restart by a greater incarnation

Events: a content change to the own record, an incarnation correction, and
every body accepted with new content are reported to listeners after the
lock is released. The gossip core turns them into pushes (R6.11, R6.12).
"""
from __future__ import annotations

import copy
import sys
import threading
from dataclasses import dataclass, replace
from typing import Callable, Optional

from .config import (MAX_BODIES_PER_MESSAGE, MAX_GOSSIP_BYTES, MAX_KEY_ENTRIES_PER_MESSAGE, MAX_RECORDS,
                     PROTO, Config)
from .model import DigestEntry, GossipMessage, KeyEntry, Record, json_size, same_agents

LOCAL = "local"          # event: own record's content changed, or its incarnation was corrected
FORWARD = "forward"      # event: a peer body with new content was accepted
ENTRY = "entry"          # event: a key entry for another grange, newer than the one remembered, was taken

# apply_body outcomes
ACCEPTED = "accepted"    # new content stored (or a leaving body accepted)
REFRESHED = "refreshed"  # liveness only
IGNORED = "ignored"
OWN = "own"              # a version of this grange's own id; see R4.8
OVERFLOW = "overflow"    # a new id beyond the record cap
OLDER_KEY = "older-key"  # new content whose key entry has a lower serial than one taken (R4.14)


class OlderKey(Exception):
    """An entry with a lower serial than that of the entry this grange
    remembers for that id (R4.14). The message gives both serials and neither
    long string."""

    def __init__(self, grange: str, serial: int, taken: int):
        super().__init__(f"the key entry for {grange} has serial {serial}; this grange has taken serial {taken}")
        self.grange, self.serial, self.taken = grange, serial, taken


@dataclass(frozen=True)
class Event:
    kind: str
    record: Optional[Record]          # the body, for LOCAL and FORWARD
    source: Optional[str] = None      # address it came from, for FORWARD and ENTRY
    entry: Optional[KeyEntry] = None  # the key entry, for ENTRY (R6.23)


@dataclass
class _Peer:
    body: Record                      # content as accepted; its counter/farm_age_s are not used
    counter: int                      # stored liveness (R4.5)
    farm_age_s: Optional[float]
    farm_age_at: float                # monotonic time farm_age_s was received
    seen_at: float                    # monotonic time of the last liveness refresh
    held_at: float = 0.0              # monotonic time this incarnation was admitted (R5.23)
    admitted: str = "first"           # first | restart | readmit (R5.23)


def _stderr(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


class Store:
    def __init__(self, cfg: Config, clock, log: Callable[[str], None] = _stderr):
        self.cfg = cfg
        self.clock = clock
        self.log = log
        self._lock = threading.RLock()
        self._changed = threading.Condition(self._lock)
        self._listeners: list = []
        self._batch_listeners: list = []

        now = clock.monotonic()
        self.cursor = 1                                  # R5.8: starts again from 1
        self.incarnation = int(clock.wall() * 1000)      # R6.17
        self.counter = 1                                 # R4.9
        self.rev = 1
        self.agents: tuple = ()
        self.farm_stale = False
        self.leaving = False
        self.key: Optional[KeyEntry] = None              # R5.31: in memory only
        self.started_at = now
        self.last_push_at: Optional[float] = None

        self._peers: dict = {}                           # grange id -> _Peer
        # grange id -> the newest key entry taken (R4.14), own id included. It outlives the
        # record, and holds one entry for each id the super user has signed for: the routes hand
        # the Store only verified entries.
        self._key_entries: dict = {}
        # grange id -> the highest serial that grange's own record has shown here, for every
        # grange but this one. A record is held against this (R5.35), and not against an entry that has
        # only been offered: put to this grange, or carried beside the records. Until its grange
        # takes such an entry, that grange's record goes on carrying the older one, rightly.
        self._published: dict = {}
        self._forget: dict = {}                          # grange id -> ((inc, counter), removed_at, why)

        self.duplicate_id = False                        # R4.8 damping
        self.duplicate_source: Optional[str] = None
        self.corrections = 0
        self._last_correction_at: Optional[float] = None
        self._last_foreign_at: Optional[float] = None

        self.overflow = 0                                # ids ignored beyond the record cap
        self.pushes = 0                                  # farm pushes received (R5.20)
        self.long_polls = 0                              # requests held open on the cursor now

    # ------------------------------------------------------------------ plumbing

    @property
    def grange_id(self) -> str:
        return self.cfg.grange_id

    def subscribe(self, fn: Callable[[Event], None]) -> None:
        """fn(event), once per event."""
        self._listeners.append(fn)

    def subscribe_batch(self, fn: Callable[[list], None]) -> None:
        """fn(events), once per operation that produced any: one repair
        response that brings many bodies becomes one push per neighbour."""
        self._batch_listeners.append(fn)

    def dispatch(self, events: list) -> None:
        """For the events `merge_repair_response` returned."""
        self._dispatch(events)

    def _dispatch(self, events: list) -> None:
        if not events:
            return
        for ev in events:
            for fn in list(self._listeners):
                fn(ev)
        for fn in list(self._batch_listeners):
            fn(list(events))

    def _move_cursor(self) -> None:
        self.cursor += 1
        self._changed.notify_all()

    def _now(self) -> float:
        return self.clock.monotonic()

    # ---------------------------------------------------------------- own record

    def _own_farm_age(self, now: float) -> Optional[float]:
        return None if self.last_push_at is None else max(0.0, now - self.last_push_at)

    def _own_body(self, now: float) -> Record:
        return Record(grange=self.grange_id, incarnation=self.incarnation, counter=self.counter,
                      rev=self.rev, farm_age_s=self._own_farm_age(now), farm_stale=self.farm_stale,
                      leaving=self.leaving, agents=self.agents, proto=PROTO, group=self.cfg.group,
                      key=self.key)

    def own_body(self) -> Record:
        with self._lock:
            return self._own_body(self._now())

    def _content_change(self, events: list, now: float) -> None:
        self.rev += 1
        self.counter += 1
        events.append(Event(LOCAL, self._own_body(now)))

    def set_agents(self, agents) -> bool:
        """A farm push (R5.1 to R5.3). Returns True if it was a content change."""
        agents = tuple(agents)
        events: list = []
        with self._lock:
            now = self._now()
            self.last_push_at = now
            self.pushes += 1
            if self.leaving:
                return False
            list_changed = not same_agents(agents, self.agents)
            if not list_changed and not self.farm_stale:
                return False                              # liveness is the heartbeat's job
            if list_changed:
                self.agents = agents                      # a reorder alone keeps the stored order
            self.farm_stale = False
            self._content_change(events, now)
            self._move_cursor()
        self._dispatch(events)
        return True

    def _serial(self, gid: str) -> int:
        """The serial of the entry remembered for an id, or 0."""
        entry = self._key_entries.get(gid)
        return 0 if entry is None else entry.key_serial

    def set_key(self, entry: KeyEntry) -> bool:
        """A verified entry put to this grange (R5.29, R5.30), for its own id
        or for another grange's. OlderKey if its serial is lower than that of
        the entry remembered for the id (R4.14); nothing changes then. Returns
        True if anything changed."""
        events: list = []
        with self._lock:
            if entry.key_serial < self._serial(entry.grange):
                raise OlderKey(entry.grange, entry.key_serial, self._serial(entry.grange))
            changed = self._take_entry(entry, None, events, self._now(), put=True)
        self._dispatch(events)
        return changed

    def _take_entry(self, entry: KeyEntry, source, events: list, now: float, put: bool = False) -> bool:
        """An entry put to this grange, or one from beside the records of a
        message (R5.37). True if it was taken and anything changed.

        For this grange's own id the rule is that of the route either way: a
        serial not lower than the one remembered, and a different entry from
        the one in the record is a content change. For another grange's, it
        is remembered and handed on (R6.23) when it is newer than the one
        remembered or the first for that id. Of two different entries with
        one serial, the one put last is remembered and is not handed on; one
        from beside the records is passed over, so that two granges do not
        pass a pair of them back and forth. The entry remembered, put again
        while its grange's record does not show it, is handed on again: that
        is the super user trying once more."""
        gid = entry.grange
        remembered = self._key_entries.get(gid)
        if gid == self.grange_id:
            if self.leaving or entry.key_serial < self._serial(gid) or entry == self.key:
                return False
            self._key_entries[gid] = self.key = entry
            self._content_change(events, now)
            self._move_cursor()
            return True
        if remembered is None or entry.key_serial > remembered.key_serial:
            self._key_entries[gid] = entry
            events.append(Event(ENTRY, None, source, entry))
            return True
        if put and entry == remembered and self._entry_for(gid) is not None:
            events.append(Event(ENTRY, None, source, entry))
            return False
        if put and entry.key_serial == remembered.key_serial and entry != remembered:
            self._key_entries[gid] = entry
            return True
        return False

    def pending(self) -> list:
        """The ids of the other granges whose entry is remembered here and is
        not shown by their record (R5.38), in order: the ones still owed it."""
        with self._lock:
            return [gid for gid in sorted(self._key_entries) if self._entry_for(gid) is not None]

    def _entry_for(self, gid: Optional[str], digest: Optional[dict] = None) -> Optional[KeyEntry]:
        """R5.38: the entry to add to a message sent to `gid`, or None: the one
        remembered for it, when nothing here shows that it holds it. `digest`
        is that grange's own, when the message answers its repair request."""
        entry = self._key_entries.get(gid) if gid is not None and gid != self.grange_id else None
        if entry is None:
            return None
        peer = self._peers.get(gid)
        if peer is None or peer.body.key is None or peer.body.key.key_serial < entry.key_serial:
            return entry
        theirs = digest.get(gid) if digest else None
        if theirs is not None and theirs.incarnation > peer.body.incarnation:
            return entry                                  # it has restarted, and starts with none
        return None

    def bump(self) -> None:
        """Heartbeat (R6.2): counter only; nothing is sent, the cursor stays."""
        with self._lock:
            self.counter += 1

    def evaluate_farm_stale(self) -> bool:
        """R6.3. Returns True if the flag flipped to stale now."""
        events: list = []
        with self._lock:
            now = self._now()
            if self.farm_stale or self.leaving:
                return False
            since = self.last_push_at if self.last_push_at is not None else self.started_at
            if now - since < self.cfg.farm_stale_s:
                return False
            self.farm_stale = True
            self._content_change(events, now)
            self._move_cursor()
        self._dispatch(events)
        return True

    def leave(self) -> Record:
        """The final body sent on SIGTERM (R6.16). Not dispatched as an event:
        the runtime pushes it itself and waits for the pushes."""
        with self._lock:
            now = self._now()
            if not self.leaving:
                self.leaving = True
                self.rev += 1
                self.counter += 1
            return self._own_body(now)

    # ------------------------------------------------------ incarnation correction

    def _seen_own(self, version: tuple, source: Optional[str], events: list, now: float) -> None:
        """A version of our own id arrived from elsewhere (R4.8)."""
        if version <= (self.incarnation, self.counter):
            return                                        # our echo, or lag
        self._last_foreign_at = now
        if self.duplicate_id:
            return                                        # flagged: no further correction
        recent = (self._last_correction_at is not None
                  and now - self._last_correction_at <= self.cfg.forget_s)
        if recent:
            self.duplicate_id = True
            self.duplicate_source = source
            self.log(f"duplicate grange id {self.grange_id!r}: a second greater version arrived "
                     f"within FORGET_SECONDS of a correction, from {source or 'unknown'} "
                     f"(possibly a relay); not correcting again")
            return
        seen_inc = version[0]
        old = self.incarnation
        self.incarnation = max(int(self.clock.wall() * 1000), seen_inc + 1)
        self.counter = 1
        self.rev = 1
        self.corrections += 1
        self._last_correction_at = now
        self.log(f"incarnation corrected from {old} to {self.incarnation}: saw {version} for our own id "
                 f"from {source or 'unknown'}")
        events.append(Event(LOCAL, self._own_body(now)))

    # ------------------------------------------------------------------- merging

    def apply_body(self, record: Record, source: Optional[str] = None) -> str:
        events: list = []
        with self._lock:
            outcome = self._apply_body(record, source, events, self._now())
        self._dispatch(events)
        return outcome

    def _would_take(self, rec: Record, peer, now: float) -> bool:
        """Whether `_apply_body` would take this body's content: the same
        conditions, in the same order, changing nothing. Not for our own id."""
        if peer is not None:
            return rec.content_version() > peer.body.content_version()
        forgotten = self._forget.get(rec.grange)
        if forgotten is not None:
            remembered, removed_at, _ = forgotten
            if now - removed_at <= self.cfg.forget_s and rec.liveness_version() <= remembered:
                return False                              # R6.6
        return rec.leaving or len(self._peers) + 1 < MAX_RECORDS

    def _older_key(self, rec: Record, peer, now: float) -> Optional[OlderKey]:
        """R5.35: set when this body would be taken and its entry has a lower
        serial than the highest this grange's record has shown here. An entry
        that has only been offered does not count: its grange has not taken it
        yet. A body that would not be taken anyway is late, and no fault. Not
        for our own id, which `_apply_body` never brings here."""
        if rec.key is None:
            return None
        taken = self._published.get(rec.grange, 0)
        if rec.key.key_serial >= taken or not self._would_take(rec, peer, now):
            return None
        return OlderKey(rec.grange, rec.key.key_serial, taken)

    def _older_in(self, records, now: float) -> Optional[OlderKey]:
        """R5.35: the first body of a message that makes the whole message one
        to refuse, or None. The bodies are taken in their order, as the merge
        takes them: an earlier one can raise a serial, fill the last place
        under the record cap, or leave and free one, and each changes what a
        later one meets. So the merge itself is run, on a copy that is thrown
        away, and only for a message that could hold such a body."""
        top: dict = {}
        for rec in records:
            if rec.key is None or rec.grange == self.grange_id:
                continue
            if rec.key.key_serial < max(self._published.get(rec.grange, 0), top.get(rec.grange, 0)):
                break                                     # below one shown, or one earlier in this message
            top[rec.grange] = rec.key.key_serial
        else:
            return None
        trial = copy.copy(self)                           # the numbers are its own; these four are shared
        trial._peers = {gid: replace(peer) for gid, peer in self._peers.items()}
        trial._forget, trial._key_entries = dict(self._forget), dict(self._key_entries)
        trial._published = dict(self._published)
        trial.log = trial._move_cursor = lambda *a: None  # it says nothing and wakes nobody
        for rec in records:
            if trial._apply_body(rec, None, [], now) == OLDER_KEY:
                return OlderKey(rec.grange, rec.key.key_serial, trial._published[rec.grange])
        return None

    def older_key(self, records) -> Optional[OlderKey]:
        """What taking these bodies as one message would be refused for, or
        None. A question only: `take_push` and `merge_repair_response` ask it
        again themselves, in the same hold of the lock as their merge."""
        with self._lock:
            return self._older_in(records, self._now())

    def _took_key(self, rec: Record) -> None:
        """The body is being taken, so `_older_key` has passed it: its entry's
        serial is the highest its grange's record has shown, or equal to it.
        It is the entry remembered too (R4.14), unless a newer one has been
        offered and is still on its way to that grange. Of two with one
        serial the one taken last is the one remembered."""
        if rec.key is not None:
            self._published[rec.grange] = rec.key.key_serial
            if rec.key.key_serial >= self._serial(rec.grange):
                self._key_entries[rec.grange] = rec.key

    def _apply_body(self, rec: Record, source, events: list, now: float) -> str:
        gid = rec.grange
        if gid == self.grange_id:
            self._seen_own(rec.liveness_version(), source, events, now)
            return OWN

        peer = self._peers.get(gid)
        if self._older_key(rec, peer, now) is not None:
            return OLDER_KEY                              # R4.14: never taken, by any way in
        if peer is None:
            admitted = "first"                            # nothing remembered for the id (R5.23)
            forgotten = self._forget.get(gid)
            if forgotten is not None:
                remembered, removed_at, _ = forgotten
                if now - removed_at <= self.cfg.forget_s:
                    if rec.liveness_version() <= remembered:
                        return IGNORED                    # R6.6: a lagging copy cannot resurrect it
                    admitted = "restart" if rec.incarnation > remembered[0] else "readmit"
                del self._forget[gid]
            if rec.leaving:
                # Accepted under R4.5 (no body stored) and removed at once (R6.5).
                self._took_key(rec)
                self._forget[gid] = (rec.liveness_version(), now, "left")
                events.append(Event(FORWARD, self._stamp(rec, rec.counter, rec.farm_age_s, 0.0), source))
                return ACCEPTED
            if len(self._peers) + 1 >= MAX_RECORDS:
                self.overflow += 1
                return OVERFLOW
            self._took_key(rec)
            self._peers[gid] = _Peer(body=rec, counter=rec.counter, farm_age_s=rec.farm_age_s,
                                     farm_age_at=now, seen_at=now, held_at=now, admitted=admitted)
            self._move_cursor()                           # first body, or readmitted
            events.append(Event(FORWARD, self._stamp_peer(gid, now), source))
            return ACCEPTED

        outcome = IGNORED
        stored_inc = peer.body.incarnation
        if rec.content_version() > peer.body.content_version():
            self._took_key(rec)
            peer.body = rec
            if rec.incarnation > stored_inc:              # a new life: liveness taken whole
                peer.counter, peer.farm_age_s = rec.counter, rec.farm_age_s
                peer.farm_age_at = peer.seen_at = now
                peer.held_at, peer.admitted = now, "restart"
            outcome = ACCEPTED
        if rec.incarnation == peer.body.incarnation and rec.counter > peer.counter:
            peer.counter, peer.farm_age_s = rec.counter, rec.farm_age_s
            peer.farm_age_at = peer.seen_at = now
            outcome = outcome if outcome == ACCEPTED else REFRESHED
        if outcome != ACCEPTED:
            return outcome

        stamped = self._stamp_peer(gid, now)
        if rec.leaving:                                   # R6.5
            del self._peers[gid]
            self._forget[gid] = ((peer.body.incarnation, peer.counter), now, "left")
        self._move_cursor()
        events.append(Event(FORWARD, stamped, source))
        return ACCEPTED

    def apply_digest(self, digest: dict, source: Optional[str] = None) -> int:
        """Liveness half of R4.5 and R5.18. Returns the number of peers refreshed."""
        events: list = []
        with self._lock:
            refreshed = self._apply_digest(digest, source, events, self._now())
        self._dispatch(events)
        return refreshed

    def _apply_digest(self, digest: dict, source, events: list, now: float) -> int:
        refreshed = 0
        for gid, entry in digest.items():
            if gid == self.grange_id:
                self._seen_own(entry.liveness_version(), source, events, now)
                continue
            peer = self._peers.get(gid)
            if peer is None or entry.incarnation != peer.body.incarnation:
                continue                                  # creates, readmits, and refreshes nothing
            if entry.counter > peer.counter:
                peer.counter, peer.farm_age_s = entry.counter, entry.farm_age_s
                peer.farm_age_at = peer.seen_at = now
                refreshed += 1
        return refreshed

    # -------------------------------------------------------------------- expiry

    def expire(self) -> list:
        """R6.4: remove peers whose seen age exceeds EXPIRE_SECONDS. Also ages out
        the forget map and the duplicate-id flag. Returns the ids removed."""
        with self._lock:
            now = self._now()
            gone = [gid for gid, p in self._peers.items() if now - p.seen_at > self.cfg.expire_s]
            for gid in gone:
                peer = self._peers.pop(gid)
                self._forget[gid] = ((peer.body.incarnation, peer.counter), now, "expired")
                self._move_cursor()
            for gid in [g for g, (_, at, _why) in self._forget.items() if now - at > self.cfg.forget_s]:
                del self._forget[gid]
            if (self.duplicate_id and self._last_foreign_at is not None
                    and now - self._last_foreign_at > self.cfg.forget_s):
                self.duplicate_id = False
                self.duplicate_source = None
                self.log("duplicate grange id flag cleared: no foreign greater version for FORGET_SECONDS")
            return gone

    # ----------------------------------------------------------------- outgoing

    def _stamp(self, rec: Record, counter: int, farm_age_s, held_for: float) -> Record:
        age = None if farm_age_s is None else farm_age_s + max(0.0, held_for)
        return replace(rec, counter=counter, farm_age_s=age, group=self.cfg.group, proto=PROTO)

    def _stamp_peer(self, gid: str, now: float) -> Record:
        p = self._peers[gid]
        return self._stamp(p.body, p.counter, p.farm_age_s, now - p.farm_age_at)

    def _entries(self, now: float) -> dict:
        """grange id -> (stamped body) for everything held, own record first."""
        out = {self.grange_id: self._own_body(now)}
        for gid in sorted(self._peers):
            out[gid] = self._stamp_peer(gid, now)
        return out

    def digest(self) -> dict:
        with self._lock:
            return self._digest(self._now())

    def _digest(self, now: float) -> dict:
        own_age = self._own_farm_age(now)
        out = {self.grange_id: DigestEntry(self.incarnation, self.counter, self.rev, own_age)}
        for gid in sorted(self._peers):
            p = self._peers[gid]
            age = None if p.farm_age_s is None else p.farm_age_s + max(0.0, now - p.farm_age_at)
            out[gid] = DigestEntry(p.body.incarnation, p.counter, p.body.rev, age)
        return out

    def body(self, gid: str) -> Optional[Record]:
        """The stamped body held for an id, own included, or None."""
        with self._lock:
            now = self._now()
            if gid == self.grange_id:
                return self._own_body(now)
            return self._stamp_peer(gid, now) if gid in self._peers else None

    def bodies_newer_than(self, digest: dict) -> list:
        """Bodies whose (incarnation, rev) is greater than the digest's entry."""
        with self._lock:
            return [r for gid, r in self._entries(self._now()).items()
                    if gid in digest and r.content_version() > digest[gid].content_version()]

    def bodies_missing_from(self, digest: dict) -> list:
        with self._lock:
            return [r for gid, r in self._entries(self._now()).items() if gid not in digest]

    def _bodies_for(self, digest: dict, now: float) -> list:
        """Newer or missing bodies, own record first (R5.10)."""
        return [r for gid, r in self._entries(now).items()
                if gid not in digest or r.content_version() > digest[gid].content_version()]

    # ------------------------------------------------------------ gossip messages

    def _message(self, digest: Optional[dict], records: list, entries=()) -> GossipMessage:
        return GossipMessage(proto=PROTO, group=self.cfg.group, sender=self.grange_id,
                             digest=digest, records=records, superuser_hash=self.cfg.superuser_hash,
                             key_entries=tuple(entries))

    def trim(self, digest: Optional[dict], records: list, entries=()) -> GossipMessage:
        """As many bodies as fit the caps go now; the rest follow later (R5.17).
        The key entries beside them, at most MAX_KEY_ENTRIES_PER_MESSAGE, are
        counted first."""
        msg = self._message(digest, [], entries)
        budget = MAX_GOSSIP_BYTES - json_size(msg.to_json()) - 64
        kept = []
        for rec in records:
            if len(kept) >= MAX_BODIES_PER_MESSAGE:
                break
            size = json_size(rec.to_json()) + 1
            if size > budget:
                continue
            kept.append(rec)
            budget -= size
        msg.records = kept
        return msg

    def push_message(self, records: list, to: Optional[str] = None, entries=()) -> GossipMessage:
        """One push, for a caller that knows it all fits one message."""
        messages = self.push_messages(records, to, entries)
        return messages[0] if messages else self.trim(None, [])

    def push_messages(self, records: list, to: Optional[str] = None, entries=()) -> list:
        """Push messages carrying all of `records` and `entries`, split to fit
        the caps. `to` is the grange they go to, when its id is known: the
        entry remembered for it goes first, if R5.38 says so."""
        with self._lock:
            mine = self._entry_for(to)
        first = [] if mine is None else [mine]            # in every message of the push, not the first alone
        room = MAX_KEY_ENTRIES_PER_MESSAGE - len(first)
        entries = [e for e in entries if e != mine]
        out, remaining = [], list(records)
        while remaining or entries or (first and not out):
            beside, entries = first + entries[:room], entries[room:]
            msg = self.trim(None, remaining, beside)
            if not msg.records and not beside:
                self.log(f"push: {len(remaining)} body(ies) too large for one message; dropped")
                break
            out.append(msg)
            sent = {id(r) for r in msg.records}
            remaining = [r for r in remaining if id(r) not in sent]
        return out

    def gossip_view(self, gid: str) -> GossipMessage:
        """GET /v1/mesh/gossip (R5.36): the full digest, and the body held for
        `gid`, this grange's own included, as both would be sent. One moment
        for the two, so the digest's entry for `gid` has the body's versions.
        Not trimmed: the caps are for the tailnet, and this is one body. It
        changes nothing."""
        with self._lock:
            now = self._now()
            if gid == self.grange_id:
                records = [self._own_body(now)]
            elif gid in self._peers:
                records = [self._stamp_peer(gid, now)]
            else:
                records = []                              # never heard of, expired, or left
            mine = self._entry_for(gid)                   # what a message sent to it would carry (R5.38)
            return self._message(self._digest(now), records, () if mine is None else (mine,))

    def repair_request(self, to: Optional[str] = None) -> GossipMessage:
        """`to` is the grange it goes to, when its id is known (R5.38)."""
        with self._lock:
            mine = self._entry_for(to)
            return self._message(self._digest(self._now()), [], () if mine is None else (mine,))

    def answer_repair(self, msg: GossipMessage, source: Optional[str] = None) -> GossipMessage:
        """Receiver side of a repair (R5.10): merge the digest, take the key
        entries beside it (R5.37), and answer with our digest plus every body
        the requester lacks or holds older, and its own entry if nothing shows
        that it holds it (R5.38)."""
        events: list = []
        with self._lock:
            now = self._now()
            self._apply_digest(msg.digest or {}, source, events, now)
            for entry in msg.key_entries:
                self._take_entry(entry, source, events, now)
            mine = self._entry_for(msg.sender, msg.digest)
            reply = self.trim(self._digest(now), self._bodies_for(msg.digest or {}, now),
                              () if mine is None else (mine,))
        self._dispatch(events)
        return reply

    def merge_repair_response(self, msg: GossipMessage, source: Optional[str] = None) -> tuple:
        """Requester side: merge the response. Returns the follow-up bodies to
        push back, those greater than or missing from its digest, and the
        events, which the caller hands to `dispatch` when it is ready for the
        pushes they cause. OlderKey, with nothing merged, if a body in it has
        an older key entry (R5.35): the check and the merge are one hold of
        the lock, so no other message comes between them."""
        events: list = []
        with self._lock:
            now = self._now()
            older = self._older_in(msg.records, now)
            if older is not None:
                raise older
            for rec in msg.records:
                self._apply_body(rec, source, events, now)
            self._apply_digest(msg.digest or {}, source, events, now)
            for entry in msg.key_entries:                 # R5.37: after the records
                self._take_entry(entry, source, events, now)
            followup = self._bodies_for(msg.digest or {}, now)
        return followup, events

    def take_repair_response(self, msg: GossipMessage, source: Optional[str] = None) -> list:
        """`merge_repair_response`, with its events dispatched at once."""
        followup, events = self.merge_repair_response(msg, source)
        self._dispatch(events)
        return followup

    def take_push(self, msg: GossipMessage, source: Optional[str] = None) -> list:
        """Receiver side of a push. Returns the outcomes, in order. OlderKey,
        with nothing merged, if a body in it has an older key entry (R5.35),
        checked in the same hold of the lock as the merge."""
        events: list = []
        with self._lock:
            now = self._now()
            older = self._older_in(msg.records, now)
            if older is not None:
                raise older
            outcomes = [self._apply_body(rec, source, events, now) for rec in msg.records]
            for entry in msg.key_entries:                 # R5.37: after the records
                self._take_entry(entry, source, events, now)
        self._dispatch(events)
        return outcomes

    # ----------------------------------------------------------------- reading

    def is_live_record(self, gid: str) -> bool:
        with self._lock:
            return gid in self._peers

    def peer_id_set(self) -> set:
        """Ids with an unexpired record, for the live set (R6.10)."""
        with self._lock:
            return set(self._peers)

    def peer_ids(self) -> list:
        with self._lock:
            return sorted(self._peers)

    def remembered(self, gid: str):
        """The forget map's (incarnation, counter) for an id, or None."""
        with self._lock:
            entry = self._forget.get(gid)
            return None if entry is None else entry[0]

    def seen_age(self, gid: str) -> Optional[float]:
        with self._lock:
            p = self._peers.get(gid)
            return None if p is None else self._now() - p.seen_at

    def picture(self) -> dict:
        with self._lock:
            return self._picture(self._now())

    def _picture(self, now: float) -> dict:
        own_age = self._own_farm_age(now)
        granges = [{
            "grange": self.grange_id,
            "seen_age_s": 0.0,
            "farm_age_s": None if own_age is None else round(own_age, 1),
            "farm_stale": self.farm_stale,
            "key": None if self.key is None else self.key.to_json(),
            "agents": [a.to_json() for a in self.agents],
        }]
        for gid in sorted(self._peers):
            p = self._peers[gid]
            age = None if p.farm_age_s is None else p.farm_age_s + (now - p.farm_age_at)
            granges.append({
                "grange": gid,
                "seen_age_s": round(now - p.seen_at, 1),
                "farm_age_s": None if age is None else round(age, 1),
                "farm_stale": p.body.farm_stale,
                "key": None if p.body.key is None else p.body.key.to_json(),
                "agents": [a.to_json() for a in p.body.agents],
            })
        return {"cursor": self.cursor, "grange": self.grange_id,
                "incarnation": self.incarnation, "granges": granges}

    def wait_for(self, after: Optional[int], timeout: float) -> dict:
        """R5.7, R5.8: only `after` equal to the cursor waits, up to `timeout`."""
        with self._lock:
            if after is not None and after == self.cursor and timeout > 0:
                self.long_polls += 1
                try:
                    self._changed.wait_for(lambda: self.cursor != after, timeout)
                finally:
                    self.long_polls -= 1
            return self._picture(self._now())

    def mesh_view(self) -> dict:
        """What /v1/mesh takes from the Store (R5.20, R5.23, R5.24, R5.33):
        this grange's own numbers, the record held for each id with agents as
        a count, the forget map, and the key entries remembered. Ages are as
        of this call."""
        with self._lock:
            now = self._now()
            own_age = self._own_farm_age(now)
            records = {}
            for gid, p in self._peers.items():
                age = None if p.farm_age_s is None else p.farm_age_s + (now - p.farm_age_at)
                records[gid] = {
                    "incarnation": p.body.incarnation, "rev": p.body.rev, "counter": p.counter,
                    "seen_age_s": round(now - p.seen_at, 1),
                    "farm_age_s": None if age is None else round(age, 1),
                    "farm_stale": p.body.farm_stale, "agents": len(p.body.agents),
                    "held_for_s": round(now - p.held_at, 1), "admitted": p.admitted,
                    "key": p.body.key is not None,
                }

            def carried(gid: str) -> Optional[KeyEntry]:
                """The entry in the record held for an id, this grange's own included."""
                if gid == self.grange_id:
                    return self.key
                return self._peers[gid].body.key if gid in self._peers else None
            forgotten = [{
                "id": gid, "why": why, "removed_age_s": round(now - at, 1),
                "forget_left_s": round(max(0.0, self.cfg.forget_s - (now - at)), 1),
                "incarnation": version[0], "counter": version[1],
            } for gid, (version, at, why) in sorted(self._forget.items())]
            return {
                "incarnation": self.incarnation, "rev": self.rev, "counter": self.counter,
                "key": self.key is not None,
                "cursor": self.cursor, "uptime_s": round(now - self.started_at, 1),
                "farm": {"last_push_age_s": None if own_age is None else round(own_age, 1),
                         "pushes": self.pushes, "stale": self.farm_stale, "agents": len(self.agents)},
                "long_polls": self.long_polls,
                "duplicate_id": self.duplicate_id, "duplicate_source": self.duplicate_source,
                "corrections": self.corrections, "overflow_ids": self.overflow,
                "records": records, "forgotten": forgotten,
                "key_entries": [{"grange": gid, "key_serial": entry.key_serial, "in_record": carried(gid) == entry}
                                for gid, entry in sorted(self._key_entries.items())],
            }

    def health(self) -> dict:
        with self._lock:
            return {"cursor": self.cursor, "incarnation": self.incarnation,
                    "duplicate_id": self.duplicate_id, "records": len(self._peers) + 1,
                    "overflow_ids": self.overflow}
