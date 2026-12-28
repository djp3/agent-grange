"""The Store: everything one grange knows, and the rules for changing it.

Pure Python, no sockets, no threads of its own. Thread-safe: the local API,
the ticker, and the gossip workers all call in. Time comes from the clock
object: monotonic for ages, wall for the incarnation and for the time a
statement expires at (R4.20).

A grange carries one or more groups, and each is a mesh of its own (R5.39):
its granges, its key entries, and its statements are held apart. The grange's
own incarnation and counter are the same in every group.

Rules implemented here:
  R4.5   one list of granges: the greater (incarnation, counter) is the newer entry
  R4.8   incarnation correction, with duplicate-id damping
  R4.9   the counter starts at 1 and never decreases within an incarnation
  R4.14  the newest key entry taken for each lead agent; a newer one drops the
         statement the older key signed
  R4.17  a statement is checked against the entry with its key serial
  R4.19  the newer statement, and the serials of the newest taken
  R4.23  a removal: a key entry with no key, taken with a higher serial, after
         which the lead agent has no key here
  R4.24  read-only agents' key entries, remembered apart from lead agents',
         each kind with its own ids, serials, and cap; they have no statement
  R4.20  a statement is dropped when it expires, and none is taken that has
         expired or expires more than 72 hours ahead
  R5.1   what is taken through PUT /v1/statement, in order
  R5.3   a change and a refresh
  R5.5   the board: one group's, the lead agents with a statement
  R5.6-8 the cursor and the long-poll wait
  R5.10  repair request and answer
  R5.17  the caps, and trimming to them
  R5.29  what is taken through PUT /v1/key, in order
  R5.36  what gossip carries about one lead agent, for the local API
  R5.43  what is taken through DELETE /v1/key, in order
  R5.40  the digests of lead agents and of read-only agents, and what a
         requester lacks
  R5.41  what in a message refuses the whole of it, and what is passed over
  R6.4-7 expiry, leaving, the forget map, restart by a greater incarnation

Events: the own entry when it is to be pushed, and every entry, key entry, and
changed statement that is to be pushed on, are reported to listeners after the
lock is released. The gossip core turns them into pushes (R6.11, R6.12, R6.23).
"""
from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from typing import Callable, Optional

from . import keys
from .config import (MAX_EXPIRES_AHEAD_MS, MAX_GOSSIP_BYTES, MAX_GRANGES, MAX_KEY_ENTRIES_PER_MESSAGE,
                     MAX_LEAD_AGENTS, MAX_READ_ONLY_AGENTS, MAX_STATEMENTS_PER_MESSAGE, PROTO, Config)
from .model import INT_LIMIT, GossipMessage, GrangeEntry, KeyEntry, Statement, json_size, same_agents

LOCAL = "local"            # event: this grange's own entry is to be pushed, in every group (R6.11)
GRANGE = "grange"          # event: an entry for another grange is to be pushed on (R6.12)
KEY = "key"                # event: a key entry is to be pushed on (R6.23)
STATEMENT = "statement"    # event: a statement that is a change is to be pushed on (R6.23)


# Why a call or a put is refused, as a program reads it (R5.42). The words of a refusal may change;
# these do not.
BODY_TOO_LARGE = "body_too_large"
MALFORMED = "malformed"
GROUP_NOT_CARRIED = "group_not_carried"
GROUP_WITHOUT_SUPERUSER_KEY = "group_without_superuser_key"
NO_KEY_ENTRY = "no_key_entry"
KEY_REMOVED = "key_removed"
KEY_SERIAL_MISMATCH = "key_serial_mismatch"
SIGNATURE_INVALID = "signature_invalid"
EXPIRED = "expired"
EXPIRES_TOO_FAR_AHEAD = "expires_too_far_ahead"
NOT_NEWER = "not_newer"
KEY_SERIAL_LOWER = "key_serial_lower"
KEY_SERIAL_NOT_HIGHER = "key_serial_not_higher"
TOO_MANY_LEAD_AGENTS = "too_many_lead_agents"
TOO_MANY_READ_ONLY_AGENTS = "too_many_read_only_agents"

# What a key entry's kind is called in words, and the code and the field of the refusal at its cap (R5.17).
_KIND_WORDS = {keys.LEAD_AGENT: "lead agent", keys.READ_ONLY_AGENT: "read-only agent"}
_AT_THE_CAP = {keys.LEAD_AGENT: (TOO_MANY_LEAD_AGENTS, "lead_agents_remembered"),
               keys.READ_ONLY_AGENT: (TOO_MANY_READ_ONLY_AGENTS, "read_only_agents_remembered")}


class Refusal(Exception):
    """Why something put to this grange, or a whole gossip message, is not
    taken. `status` is the HTTP status, and `counter` the /health counter it
    falls under, if any. For a put, `reason` is the code of R5.42 and
    `detail` the numbers the refusal speaks of, each a field of its own."""

    def __init__(self, status: int, message: str, counter: Optional[str] = None, reason: Optional[str] = None,
                 **detail):
        super().__init__(message)
        self.status, self.message, self.counter = status, message, counter
        self.reason, self.detail = reason, detail

    def body(self) -> dict:
        """What a refused put is answered with (R5.42)."""
        out = {"error": self.message}
        if self.reason is not None:
            out["refusal_reason"] = self.reason
        out.update(self.detail)
        return out


@dataclass(frozen=True)
class Event:
    kind: str
    group: Optional[str] = None               # None for LOCAL: every group
    source: Optional[str] = None              # the address it came from, if it came by gossip
    grange: Optional[str] = None              # GRANGE: the id
    entry: Optional[GrangeEntry] = None       # LOCAL, GRANGE
    key_entry: Optional[KeyEntry] = None      # KEY
    statement: Optional[Statement] = None     # STATEMENT


@dataclass
class _Peer:
    incarnation: int
    counter: int
    seen_at: float                    # monotonic time a newer entry was last taken
    held_at: float                    # monotonic time this incarnation was admitted (R5.23)
    admitted: str = "first"           # first | restart | readmit (R5.23)

    def version(self) -> tuple:
        return (self.incarnation, self.counter)


class _Group:
    """One group this grange carries: a mesh of its own (R5.39)."""

    def __init__(self, name: str):
        self.name = name
        self.peers: dict = {}             # grange id -> _Peer, for every grange but this one
        self.forget: dict = {}            # grange id -> ((incarnation, counter), removed_at, why)
        self.key_entries: dict = {}       # lead agent id -> the newest KeyEntry taken (R4.14), a removal or not
        self.read_only_entries: dict = {}     # read-only agent id -> the same, in a list of their own (R4.24)
        self.statements: dict = {}        # lead agent id -> the Statement held (R4.19)
        self.taken: dict = {}             # lead agent id -> (key_serial, statement_serial), newest taken
        self.overflow = 0                 # ids ignored beyond the caps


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
        self.leaving = False
        self.started_at = now
        self._groups = {name: _Group(name) for name in cfg.group_names}

        self.duplicate_id = False                        # R4.8 damping
        self.duplicate_source: Optional[str] = None
        self.corrections = 0
        self._last_correction_at: Optional[float] = None
        self._outranked_logged_at: Optional[float] = None    # an own-id entry at the limit (R4.8)
        self._last_foreign_at: Optional[float] = None

        self.statements_put = 0                          # taken through PUT /v1/statement (R5.20)
        self.last_put_at: Optional[float] = None
        self.long_polls = 0                              # requests held open on the cursor now

    # ------------------------------------------------------------------ plumbing

    @property
    def grange_id(self) -> str:
        return self.cfg.grange_id

    def subscribe(self, fn: Callable[[Event], None]) -> None:
        """fn(event), once per event."""
        self._listeners.append(fn)

    def subscribe_batch(self, fn: Callable[[list], None]) -> None:
        """fn(events), once per operation that produced any: one repair answer
        that brings many statements becomes one push per neighbour."""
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

    def now_ms(self) -> int:
        """This grange's wall clock, in the unit `expires_at` is in (R4.20)."""
        return int(self.clock.wall() * 1000)

    def _group(self, name: str) -> _Group:
        return self._groups[name]

    @staticmethod
    def _entries(g: _Group, kind: str) -> dict:
        """What is remembered for one kind of agent. An id means one thing
        among lead agents and another among read-only agents (R4.24)."""
        return g.key_entries if kind == keys.LEAD_AGENT else g.read_only_entries

    # ----------------------------------------------------------------- own entry

    def _own_entry(self) -> GrangeEntry:
        return GrangeEntry(self.incarnation, self.counter, self.leaving)

    def own_entry(self) -> GrangeEntry:
        with self._lock:
            return self._own_entry()

    def bump(self) -> None:
        """Heartbeat (R6.2): counter only; nothing is pushed, the cursor stays."""
        with self._lock:
            self.counter += 1

    def leave(self) -> GrangeEntry:
        """The last entry, sent on SIGTERM (R6.16). Not dispatched as an event:
        the runtime pushes it itself and waits for the pushes."""
        with self._lock:
            if not self.leaving:
                self.leaving = True
                self.counter += 1
            return self._own_entry()

    # ------------------------------------------------------ incarnation correction

    def _seen_own(self, version: tuple, source: Optional[str], events: list, now: float) -> None:
        """An entry for our own id arrived from elsewhere (R4.8)."""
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
            self.log(f"duplicate grange id {self.grange_id!r}: a second greater entry arrived "
                     f"within FORGET_SECONDS of a correction, from {source or 'unknown'} "
                     f"(possibly a relay); not correcting again")
            return
        old = self.incarnation
        wanted = max(self.now_ms(), version[0] + 1)
        if wanted >= INT_LIMIT:
            # R4.8: nothing a message may carry outranks this entry, and an incarnation past the
            # limit would have every message of ours refused by every peer. Ours is kept. The
            # entry expires and is forgotten like any other that no grange refreshes.
            if self._outranked_logged_at is None or now - self._outranked_logged_at > self.cfg.forget_s:
                self._outranked_logged_at = now
                self.log(f"an entry for our own id {self.grange_id!r} with the greatest incarnation there is, "
                         f"{version[0]}, arrived from {source or 'unknown'}; it cannot be outranked, so our "
                         f"own incarnation {old} is kept")
            return
        self.incarnation = wanted
        self.counter = 1
        self.corrections += 1
        self._last_correction_at = now
        self.log(f"incarnation corrected from {old} to {self.incarnation}: saw {version} for our own id "
                 f"from {source or 'unknown'}")
        events.append(Event(LOCAL, entry=self._own_entry()))          # pushed in every group (R4.8)

    # ------------------------------------------------------------------- granges

    def _merge_granges(self, g: _Group, granges: dict, source, events: list, now: float) -> None:
        """R4.5: for each grange the newer entry takes the place of the one
        held, and anything else is ignored. What is to be pushed on is an
        entry that makes a grange known, brings a later incarnation, brings
        back one that was removed, or says it is leaving (R6.12); a later
        counter alone is a heartbeat."""
        for gid, entry in granges.items():
            if gid == self.grange_id:
                self._seen_own(entry.version(), source, events, now)
                continue
            peer = g.peers.get(gid)
            if peer is None:
                admitted = "first"                            # nothing remembered for the id (R5.23)
                forgotten = g.forget.get(gid)
                if forgotten is not None:
                    remembered, removed_at, _ = forgotten
                    if now - removed_at <= self.cfg.forget_s:
                        if entry.version() <= remembered:
                            continue                          # R6.6: a lagging copy cannot resurrect it
                        admitted = "restart" if entry.incarnation > remembered[0] else "readmit"
                    del g.forget[gid]
                if entry.leaving:                             # taken, and removed at once (R6.5)
                    if self._note_removed(g, gid, entry.version(), now, "left", held=False):
                        events.append(Event(GRANGE, g.name, source, gid, entry))
                    continue
                if len(g.peers) + 1 >= MAX_GRANGES:
                    g.overflow += 1
                    continue
                g.peers[gid] = _Peer(entry.incarnation, entry.counter, now, now, admitted)
                events.append(Event(GRANGE, g.name, source, gid, entry))
                continue
            if entry.version() <= peer.version():
                continue
            restart = entry.incarnation > peer.incarnation
            peer.incarnation, peer.counter, peer.seen_at = entry.incarnation, entry.counter, now
            if restart:                                       # R6.7: a new life of the same grange
                peer.held_at, peer.admitted = now, "restart"
            if entry.leaving:                                 # R6.5
                del g.peers[gid]
                self._note_removed(g, gid, entry.version(), now, "left", held=True)
            if entry.leaving or restart:
                events.append(Event(GRANGE, g.name, source, gid, entry))

    @staticmethod
    def _note_removed(g: _Group, gid: str, version: tuple, now: float, why: str, held: bool) -> bool:
        """The forget map's note of a grange removed (R6.6). The map holds at
        most MAX_GRANGES notes for a group (R5.17). A grange this one held is
        always noted, in place of the oldest note when the map is full. A
        `leaving` entry for an id it never held is noted only while there is
        room, and is otherwise passed over and counted: False then."""
        if gid not in g.forget and len(g.forget) >= MAX_GRANGES:
            if not held:
                g.overflow += 1
                return False
            del g.forget[min(g.forget, key=lambda other: g.forget[other][1])]
        g.forget[gid] = (version, now, why)
        return True

    def _granges(self, g: _Group) -> dict:
        """The whole list as it is sent: this grange's own entry first."""
        out = {self.grange_id: self._own_entry()}
        for gid in sorted(g.peers):
            p = g.peers[gid]
            out[gid] = GrangeEntry(p.incarnation, p.counter, False)
        return out

    # --------------------------------------------------------------- key entries

    def _drop_statement(self, g: _Group, lead: str) -> None:
        if g.statements.pop(lead, None) is not None:
            self._move_cursor()

    def _drop_expired(self, g: _Group, now_ms: int) -> None:
        """R4.20: a statement is held while this grange's clock reads earlier
        than its `expires_at`. This runs once a second, and before anything is
        taken, so that a statement which comes after the one held has expired
        is the first held of its lead agent, and so a change (R5.3)."""
        for lead in [lead for lead, s in g.statements.items() if s.expires_at <= now_ms]:
            del g.statements[lead]                            # the serials stay in `taken` (R4.19)
            self._move_cursor()

    @staticmethod
    def _held(g: _Group, lead: str, now_ms: int) -> Optional[Statement]:
        """The statement held of a lead agent, for a reader: none whose time
        has come, whether or not it has been dropped yet. Reading drops nothing."""
        stmt = g.statements.get(lead)
        return stmt if stmt is not None and stmt.expires_at > now_ms else None

    def _take_key(self, g: _Group, entry: KeyEntry, source, events: list, put: bool = False) -> bool:
        """A verified key entry, put to this grange or come by gossip (R4.14).
        True if what is remembered changed. One that is put is taken when its
        serial is not lower; one from gossip when it is higher, or the first.
        A higher serial drops the statement the older key signed. A removal
        is an entry with no key and goes the same way (R4.23), and gives way
        only to a higher serial: remove_key() has already turned away a
        removal whose serial is not higher, and put_key() an entry with the
        serial of a removal remembered, so two entries with one serial taken
        here as the one put last both have a key (R4.14). A read-only agent's
        entry is held against what is remembered for read-only agents, under
        their own cap, and has no statement to drop (R4.24)."""
        agent, lead = entry.agent_id, entry.kind == keys.LEAD_AGENT
        held = self._entries(g, entry.kind)
        remembered = held.get(agent)
        if remembered is None:
            cap = MAX_LEAD_AGENTS if lead else MAX_READ_ONLY_AGENTS         # each kind has its own (R5.17)
            if len(held) >= cap:
                g.overflow += 1
                if put:                                       # said to the one who put it (R5.29)
                    words, (code, field) = _KIND_WORDS[entry.kind], _AT_THE_CAP[entry.kind]
                    raise Refusal(409, f"this grange remembers key entries for {cap} {words}s in {g.name}, the "
                                       f"most it holds, and {agent} would be one more",
                                  reason=code, **{field: len(held)})
                return False
            held[agent] = entry
            events.append(Event(KEY, g.name, source, key_entry=entry))
            return True
        if entry.key_serial > remembered.key_serial:
            held[agent] = entry
            if lead:
                self._drop_statement(g, agent)
            events.append(Event(KEY, g.name, source, key_entry=entry))
            return True
        if put and entry.key_serial == remembered.key_serial:
            if entry.public_key == remembered.public_key:
                events.append(Event(KEY, g.name, source, key_entry=remembered))   # pushed again (R5.30)
                return False
            held[agent] = entry                               # two keys with one serial: the one put last
            if lead:
                g.taken.pop(agent, None)
                self._drop_statement(g, agent)
            events.append(Event(KEY, g.name, source, key_entry=entry))
            return True
        return False

    def put_key(self, entry: KeyEntry) -> bool:
        """PUT /v1/key (R5.29, R5.30): the checks in their order, then the
        entry taken. Refusal if one fails. True if what is remembered changed."""
        events: list = []
        if entry.removed:
            raise Refusal(400, "this is a removal: it has null for its public key, and is sent with DELETE /v1/key",
                          reason=MALFORMED)
        with self._lock:
            key = self._key_for_a_put(entry.group, "key entry")
            if not entry.verified_by(key):
                raise Refusal(403, "the entry is not signed by that group's super user", reason=SIGNATURE_INVALID)
            g = self._group(entry.group)
            self._drop_expired(g, self.now_ms())
            remembered = self._entries(g, entry.kind).get(entry.agent_id)
            if remembered is not None and entry.key_serial < remembered.key_serial:
                raise Refusal(409, f"the entry has serial {entry.key_serial}, and this grange remembers serial "
                                   f"{remembered.key_serial} for {entry.agent_id}",
                              reason=KEY_SERIAL_LOWER, key_serial_remembered=remembered.key_serial)
            if remembered is not None and remembered.removed and entry.key_serial == remembered.key_serial:
                raise Refusal(409, f"the entry has serial {entry.key_serial}, the serial of the removal this grange "
                                   f"remembers for {entry.agent_id}; a key after a removal needs a higher one",
                              reason=KEY_SERIAL_NOT_HIGHER, key_serial_remembered=remembered.key_serial)
            changed = self._take_key(g, entry, None, events, put=True)
        self._dispatch(events)
        return changed

    def remove_key(self, removal: KeyEntry) -> bool:
        """DELETE /v1/key (R5.43): the checks in their order, then the removal
        taken in the place of the entry. Refusal if one fails. True if what is
        remembered changed. The removal already remembered is pushed again and
        changes nothing."""
        events: list = []
        if not removal.removed:
            raise Refusal(400, "this is no removal: it has a public key, and an entry with one is put with "
                               "PUT /v1/key", reason=MALFORMED)
        with self._lock:
            key = self._key_for_a_put(removal.group, "removal")
            if not removal.verified_by(key):
                raise Refusal(403, "the removal is not signed by that group's super user", reason=SIGNATURE_INVALID)
            g = self._group(removal.group)
            self._drop_expired(g, self.now_ms())
            remembered = self._entries(g, removal.kind).get(removal.agent_id)
            if remembered is not None and removal.key_serial <= remembered.key_serial and not (
                    remembered.removed and removal.key_serial == remembered.key_serial):
                raise Refusal(409, f"the removal has serial {removal.key_serial}, and this grange remembers serial "
                                   f"{remembered.key_serial} for {removal.agent_id}; a removal needs a higher one",
                              reason=KEY_SERIAL_NOT_HIGHER, key_serial_remembered=remembered.key_serial)
            changed = self._take_key(g, removal, None, events, put=True)
        self._dispatch(events)
        return changed

    # ---------------------------------------------------------------- statements

    def _too_old_or_far(self, stmt: Statement, now_ms: int) -> Optional[tuple]:
        """R4.20: why a statement is not taken for its time, as (the code of
        R5.42, the words), or None."""
        if stmt.expires_at <= now_ms:
            return EXPIRED, (f"the statement expired at {stmt.expires_at}, and this grange's clock reads {now_ms} "
                             f"(milliseconds since 1970)")
        if stmt.expires_at > now_ms + MAX_EXPIRES_AHEAD_MS:
            return EXPIRES_TOO_FAR_AHEAD, (f"the statement expires at {stmt.expires_at}, more than 72 hours ahead "
                                           f"of this grange's clock, which reads {now_ms} (milliseconds since 1970)")
        return None

    def _key_for_a_put(self, group: str, what: str) -> str:
        """The super user key of the group something put is for, or the
        Refusal that says why this grange takes nothing for it (R5.1, R5.29).
        No call reaches either refusal: a call is signed for a group this
        grange carries with a super user key, or it is refused with 401
        before anything it carries is looked at (R5.46), and what it carries
        is for that group (R5.47). They stand for whatever else asks the
        Store, and name no group but the one asked about (R5.42)."""
        if not self.cfg.carries(group):
            raise Refusal(409, f"this grange does not carry the group {group!r}, so it takes no {what} for it",
                          reason=GROUP_NOT_CARRIED)
        key = self.cfg.superuser_key(group)
        if not key:
            raise Refusal(409, f"this grange has no super user key for the group {group!r}, so it takes no {what} "
                               f"for it", reason=GROUP_WITHOUT_SUPERUSER_KEY)
        return key

    def _take_statement(self, g: _Group, stmt: Statement, source, events: list) -> bool:
        """A verified statement, newer than the newest taken (R4.19). True if
        it is a change, which moves the cursor and is pushed on; a refresh
        does neither (R5.3)."""
        held = g.statements.get(stmt.lead_agent)
        change = held is None or not same_agents(held.agents, stmt.agents)
        g.statements[stmt.lead_agent] = stmt
        g.taken[stmt.lead_agent] = stmt.version()
        if change:
            self._move_cursor()
            events.append(Event(STATEMENT, g.name, source, statement=stmt))
        return change

    def put_statement(self, stmt: Statement) -> bool:
        """PUT /v1/statement (R5.1, R5.3): the checks in their order, then the
        statement taken. Refusal if one fails. True if it was a change."""
        events: list = []
        with self._lock:
            self._key_for_a_put(stmt.group, "statement")
            g = self._group(stmt.group)
            entry = g.key_entries.get(stmt.lead_agent)
            if entry is None:
                raise Refusal(409, f"this grange remembers no key entry for {stmt.lead_agent} in {stmt.group}; "
                                   f"the entry has to be put first", reason=NO_KEY_ENTRY)
            if entry.removed:
                raise Refusal(409, f"the key of {stmt.lead_agent} in {stmt.group} was removed, with serial "
                                   f"{entry.key_serial}; its group's super user has to sign it a key again",
                              reason=KEY_REMOVED, key_serial_remembered=entry.key_serial)
            if entry.key_serial != stmt.key_serial:
                raise Refusal(409, f"the statement names key serial {stmt.key_serial}, and this grange remembers "
                                   f"key serial {entry.key_serial} for {stmt.lead_agent}",
                              reason=KEY_SERIAL_MISMATCH, key_serial_remembered=entry.key_serial)
            if not stmt.verified_by(entry):
                raise Refusal(403, f"the signature does not check against the key of {stmt.lead_agent}, "
                                   f"serial {entry.key_serial}", reason=SIGNATURE_INVALID)
            now_ms = self.now_ms()
            self._drop_expired(g, now_ms)
            when = self._too_old_or_far(stmt, now_ms)
            if when is not None:
                raise Refusal(409, when[1], reason=when[0], expires_at=stmt.expires_at, grange_clock=now_ms)
            taken = g.taken.get(stmt.lead_agent)
            if taken is not None and stmt.version() <= taken:
                raise Refusal(409, f"the statement has key serial {stmt.key_serial} and statement serial "
                                   f"{stmt.statement_serial}; the newest this grange has taken for "
                                   f"{stmt.lead_agent} has {taken[0]} and {taken[1]}",
                              reason=NOT_NEWER, key_serial_taken=taken[0], statement_serial_taken=taken[1])
            change = self._take_statement(g, stmt, None, events)
            self.statements_put += 1
            self.last_put_at = self._now()
        self._dispatch(events)
        return change

    # ------------------------------------------------------------------- merging

    def _absorb(self, g: _Group, msg: GossipMessage, source, events: list, now: float) -> int:
        """What a message brings, taken as R5.41 says: `granges` merged first,
        then the key entries, then the statements, each in its order. Before
        anything is merged, the signature of every key entry and statement
        that would be taken is checked, and a Refusal with nothing merged is
        raised for one that does not check. What would be passed over is
        passed over unchecked. Returns the number of key entries and
        statements taken."""
        key = self.cfg.superuser_key(g.name)
        now_ms = self.now_ms()
        self._drop_expired(g, now_ms)
        entries, taken, accept = {}, dict(g.taken), []        # entries: (kind, id) -> KeyEntry, each kind apart
        for kind in keys.AGENT_KINDS:
            entries.update(((kind, agent), entry) for agent, entry in self._entries(g, kind).items())
        for entry in msg.key_entries:                         # as they will stand once these are taken
            cur = entries.get((entry.kind, entry.agent_id))
            if cur is not None and entry.key_serial <= cur.key_serial:
                continue                                      # not newer: passed over before any check
            if not entry.verified_by(key):
                raise Refusal(403, f"the key entry for {entry.agent_id} is not signed by this group's super user",
                              "key")
            entries[(entry.kind, entry.agent_id)] = entry
        for stmt in msg.statements:
            newest = taken.get(stmt.lead_agent)
            if newest is not None and stmt.version() <= newest:
                continue                                      # not newer: passed over before any check
            entry = entries.get((keys.LEAD_AGENT, stmt.lead_agent))
            if entry is None or entry.removed or entry.key_serial != stmt.key_serial:
                continue                                      # a replaced key, a removed one, or an entry not here yet
            if self._too_old_or_far(stmt, now_ms) is not None:
                continue
            if not stmt.verified_by(entry):
                raise Refusal(403, f"the signature of a statement of {stmt.lead_agent} does not check against "
                                   f"its key, serial {entry.key_serial}", "statement")
            accept.append((stmt, entry))
            taken[stmt.lead_agent] = stmt.version()

        self._merge_granges(g, msg.granges, source, events, now)
        count = 0
        for entry in msg.key_entries:
            count += self._take_key(g, entry, source, events)
        for stmt, entry in accept:
            if g.key_entries.get(stmt.lead_agent) != entry:
                continue                                      # its entry was not taken: the cap on lead agents
            self._take_statement(g, stmt, source, events)
            count += 1
        return count

    def take_push(self, msg: GossipMessage, source: Optional[str] = None) -> int:
        """Receiver side of a push. Refusal, with nothing merged, as R5.41 says."""
        events: list = []
        with self._lock:
            count = self._absorb(self._group(msg.group), msg, source, events, self._now())
        self._dispatch(events)
        return count

    def answer_repair(self, msg: GossipMessage, source: Optional[str] = None) -> GossipMessage:
        """Receiver side of a repair (R5.10): merge what the request brings,
        and answer with our whole list of granges, our digest, and the key
        entries and statements the requester lacks (R5.40)."""
        events: list = []
        with self._lock:
            g = self._group(msg.group)
            self._absorb(g, msg, source, events, self._now())
            entries, statements = self._lacking(g, msg.digest or {}, msg.read_only_digest or {})
            reply = self._trim(g, entries, statements)
        self._dispatch(events)
        return reply

    def merge_repair_response(self, msg: GossipMessage, source: Optional[str] = None) -> tuple:
        """Requester side: merge the answer. Returns the follow-up, the key
        entries and statements its digest shows the peer to lack, and the
        events, which the caller hands to `dispatch` when it is ready for the
        pushes they cause. Refusal, with nothing merged, as R5.41 says."""
        events: list = []
        with self._lock:
            g = self._group(msg.group)
            self._absorb(g, msg, source, events, self._now())
            followup = self._lacking(g, msg.digest or {}, msg.read_only_digest or {})
        return followup, events

    def take_repair_response(self, msg: GossipMessage, source: Optional[str] = None) -> tuple:
        """`merge_repair_response`, with its events dispatched at once."""
        followup, events = self.merge_repair_response(msg, source)
        self._dispatch(events)
        return followup

    # -------------------------------------------------------------------- expiry

    def expire(self) -> list:
        """R6.4: remove granges whose seen age exceeds EXPIRE_SECONDS. R4.20:
        drop statements whose time has come. Also ages out the forget maps and
        the duplicate-id flag. Returns the grange ids removed, in any group."""
        with self._lock:
            now, now_ms = self._now(), self.now_ms()
            gone = []
            for g in self._groups.values():
                for gid in [gid for gid, p in g.peers.items() if now - p.seen_at > self.cfg.expire_s]:
                    peer = g.peers.pop(gid)
                    self._note_removed(g, gid, peer.version(), now, "expired", held=True)
                    gone.append(gid)
                for gid in [gid for gid, (_, at, _why) in g.forget.items() if now - at > self.cfg.forget_s]:
                    del g.forget[gid]
                self._drop_expired(g, now_ms)
            if (self.duplicate_id and self._last_foreign_at is not None
                    and now - self._last_foreign_at > self.cfg.forget_s):
                self.duplicate_id = False
                self.duplicate_source = None
                self.log("duplicate grange id flag cleared: no foreign greater entry for FORGET_SECONDS")
            return gone

    # ----------------------------------------------------------------- outgoing

    def _digest(self, g: _Group) -> dict:
        """R5.40: for each lead agent an entry is remembered for, the entry's
        serial, and the statement serial of the newest statement taken under
        that key, or 0."""
        out = {}
        for lead in sorted(g.key_entries):
            serial = g.key_entries[lead].key_serial
            taken = g.taken.get(lead)
            out[lead] = (serial, taken[1] if taken is not None and taken[0] == serial else 0)
        return out

    @staticmethod
    def _read_only_digest(g: _Group) -> dict:
        """R5.40: for each read-only agent an entry is remembered for, the
        entry's serial, and nothing else: a read-only agent has no statement."""
        return {agent: g.read_only_entries[agent].key_serial for agent in sorted(g.read_only_entries)}

    def _lacking(self, g: _Group, digest: dict, read_only_digest: dict) -> tuple:
        """(key entries, statements) that a grange with these digests lacks:
        each entry with a higher serial than they give, or for an agent they
        do not list, the entries of lead agents before those of read-only
        agents (R5.17), and each statement held that is newer than the digest
        of lead agents gives."""
        now_ms = self.now_ms()
        entries, statements = [], []
        for lead in sorted(g.key_entries):
            theirs = digest.get(lead)
            if theirs is None or g.key_entries[lead].key_serial > theirs[0]:
                entries.append(g.key_entries[lead])
        for agent in sorted(g.read_only_entries):
            theirs = read_only_digest.get(agent)
            if theirs is None or g.read_only_entries[agent].key_serial > theirs:
                entries.append(g.read_only_entries[agent])
        for lead in sorted(g.statements):
            stmt = g.statements[lead]
            if stmt.expires_at <= now_ms:
                continue                                      # none that has expired by our own clock
            theirs = digest.get(lead)
            if theirs is None or stmt.version() > tuple(theirs):
                statements.append(stmt)
        return entries, statements

    def _message(self, g: _Group, granges: dict, repair: bool, entries=(), statements=()) -> GossipMessage:
        """A message of this grange about `g`. A repair, request or answer,
        carries both digests whole, and a push neither (R5.10)."""
        return GossipMessage(proto=PROTO, group=g.name, sender=self.grange_id, granges=granges,
                             digest=self._digest(g) if repair else None,
                             read_only_digest=self._read_only_digest(g) if repair else None,
                             key_entries=tuple(entries), statements=tuple(statements),
                             superuser_hash=self.cfg.superuser_hash(g.name))

    def _fit(self, msg: GossipMessage, entries: list, statements: list) -> tuple:
        """As many key entries and statements as fit the caps go in `msg` now
        (R5.17). Lead agents' entries go first, since a statement needs its
        entry; then the statements, which are what a board shows; and then
        read-only agents' entries, in what room is left, so that a grange
        which has just started has its whole board from its first answer
        however many read-only agents there are. Returns what is left over."""
        budget = MAX_GOSSIP_BYTES - json_size(msg.to_json()) - 64
        kept_e, kept_s, left_e, left_s = [], [], [], []

        def take(items, kept, left, most, counted) -> None:
            nonlocal budget
            for item in items:
                size = json_size(item.to_json()) + 1
                if len(counted) < most and size <= budget:
                    kept.append(item)
                    budget -= size
                else:
                    left.append(item)

        take([e for e in entries if not e.read_only], kept_e, left_e, MAX_KEY_ENTRIES_PER_MESSAGE, kept_e)
        take(statements, kept_s, left_s, MAX_STATEMENTS_PER_MESSAGE, kept_s)
        take([e for e in entries if e.read_only], kept_e, left_e, MAX_KEY_ENTRIES_PER_MESSAGE, kept_e)
        msg.key_entries, msg.statements = tuple(kept_e), tuple(kept_s)
        return left_e, left_s

    def _trim(self, g: _Group, entries: list, statements: list) -> GossipMessage:
        """A repair answer: the whole list and the two digests, and as much of
        the rest as fits; what does not fit follows in a later exchange."""
        msg = self._message(g, self._granges(g), True)
        self._fit(msg, list(entries), list(statements))
        return msg

    def repair_request(self, group: str) -> GossipMessage:
        with self._lock:
            g = self._group(group)
            return self._message(g, self._granges(g), True)

    def push_messages(self, group: str, granges: Optional[dict] = None, entries=(), statements=()) -> list:
        """Push messages carrying all of what is given, split to fit the caps."""
        with self._lock:
            g = self._group(group)
            entries, statements = list(entries), list(statements)
            out = []
            first = True
            while first or entries or statements:
                msg = self._message(g, dict(granges or {}) if first else {}, False)
                left_e, left_s = self._fit(msg, entries, statements)
                if not first and not msg.key_entries and not msg.statements:
                    self.log(f"push: {len(left_e) + len(left_s)} item(s) too large for one message; dropped")
                    break
                out.append(msg)
                entries, statements, first = left_e, left_s, False
            return [m for m in out if m.granges or m.key_entries or m.statements]

    def gossip_view(self, group: str, agent_id: str, kind: str = keys.LEAD_AGENT) -> GossipMessage:
        """GET /v1/mesh/gossip (R5.36): the whole list of granges and the two
        digests whole, with the key entry remembered for one lead agent and the
        statement held of it, or the entry remembered for one read-only agent,
        which has no statement, as they would be sent. Not trimmed, and it
        changes nothing."""
        with self._lock:
            g = self._group(group)
            entry = self._entries(g, kind).get(agent_id)
            stmt = self._held(g, agent_id, self.now_ms()) if kind == keys.LEAD_AGENT else None
            return self._message(g, self._granges(g), True,
                                 () if entry is None else (entry,), () if stmt is None else (stmt,))

    # ----------------------------------------------------------------- reading

    def grange_ids(self, group: str) -> set:
        """Ids with an unexpired entry in a group, for its live set (R6.10)."""
        with self._lock:
            return set(self._group(group).peers)

    def peer_ids(self, group: Optional[str] = None) -> list:
        with self._lock:
            groups = [self._group(group)] if group is not None else list(self._groups.values())
            return sorted({gid for g in groups for gid in g.peers})

    def incarnation_of(self, group: str, gid: str) -> Optional[int]:
        with self._lock:
            p = self._group(group).peers.get(gid)
            return None if p is None else p.incarnation

    def remembered(self, group: str, gid: str):
        """The forget map's (incarnation, counter) for an id, or None."""
        with self._lock:
            entry = self._group(group).forget.get(gid)
            return None if entry is None else entry[0]

    def seen_age(self, group: str, gid: str) -> Optional[float]:
        with self._lock:
            p = self._group(group).peers.get(gid)
            return None if p is None else self._now() - p.seen_at

    def key_entry(self, group: str, agent_id: str, kind: str = keys.LEAD_AGENT) -> Optional[KeyEntry]:
        """The entry remembered for a lead agent, or with `kind` for a
        read-only agent, a removal or not; None when there is none, or when
        this grange does not carry the group."""
        with self._lock:
            g = self._groups.get(group)
            return None if g is None else self._entries(g, kind).get(agent_id)

    def statement(self, group: str, lead: str) -> Optional[Statement]:
        with self._lock:
            return self._held(self._group(group), lead, self.now_ms())

    def picture(self, group: Optional[str] = None) -> dict:
        with self._lock:
            return self._picture(group)

    def _picture(self, group: Optional[str] = None) -> dict:
        """The board (R5.5, R5.9) of one group, which is what a call is
        answered with: the lead agents this grange holds a statement of.
        `groups` is a list all the same. With no group named it holds every
        group this grange carries, in order of name, which no call is given."""
        groups, now_ms = [], self.now_ms()
        for name in sorted(self._groups) if group is None else (group,):
            g = self._groups[name]
            leads = []
            for lead in sorted(g.statements):
                stmt, entry = self._held(g, lead, now_ms), g.key_entries.get(lead)
                if stmt is None:
                    continue                                  # its time has come; the next tick drops it
                leads.append({"lead_agent": lead, "key_serial": stmt.key_serial,
                              "statement_serial": stmt.statement_serial, "expires_at": stmt.expires_at,
                              "key": None if entry is None else entry.to_json(),
                              "agents": [a.to_json() for a in stmt.agents]})
            groups.append({"name": name, "lead_agents": leads})
        return {"cursor": self.cursor, "grange": self.grange_id, "incarnation": self.incarnation, "groups": groups}

    def wait_for(self, after: Optional[int], timeout: float, group: Optional[str] = None) -> dict:
        """R5.7, R5.8: only `after` equal to the cursor waits, up to `timeout`.
        The answer is the board of `group` (R5.5). The cursor is the grange's
        and not a group's (R5.6), so a change in another group ends the wait."""
        with self._lock:
            if after is not None and after == self.cursor and timeout > 0:
                self.long_polls += 1
                try:
                    self._changed.wait_for(lambda: self.cursor != after, timeout)
                finally:
                    self.long_polls -= 1
            return self._picture(group)

    def mesh_view(self, group: str) -> dict:
        """What /v1/mesh takes from the Store for one group (R5.20, R5.23,
        R5.24): this grange's own numbers, the entry held for each grange, the
        forget map, and the lead agents a key entry is remembered for. Ages
        are as of this call."""
        with self._lock:
            now, now_ms = self._now(), self.now_ms()
            g = self._group(group)
            entries = {gid: {"incarnation": p.incarnation, "counter": p.counter,
                             "seen_age_s": round(now - p.seen_at, 1),
                             "held_for_s": round(now - p.held_at, 1), "admitted": p.admitted}
                       for gid, p in g.peers.items()}
            forgotten = [{
                "id": gid, "why": why, "removed_age_s": round(now - at, 1),
                "forget_left_s": round(max(0.0, self.cfg.forget_s - (now - at)), 1),
                "incarnation": version[0], "counter": version[1],
            } for gid, (version, at, why) in sorted(g.forget.items())]
            leads = []
            for lead in sorted(g.key_entries):
                serial = g.key_entries[lead].key_serial
                taken, stmt = g.taken.get(lead), self._held(g, lead, now_ms)
                leads.append({"lead_agent": lead, "key_serial": serial,
                              "public_key_hash": g.key_entries[lead].public_key_hash(),
                              "statement_serial": taken[1] if taken is not None and taken[0] == serial else 0,
                              "expires_at": None if stmt is None else stmt.expires_at,
                              "agents": None if stmt is None else len(stmt.agents)})
            read_only = [{"read_only_agent": agent, "key_serial": entry.key_serial,
                          "public_key_hash": entry.public_key_hash()}
                         for agent, entry in sorted(g.read_only_entries.items())]
            put_age = None if self.last_put_at is None else round(max(0.0, now - self.last_put_at), 1)
            return {
                "incarnation": self.incarnation, "counter": self.counter,
                "cursor": self.cursor, "uptime_s": round(now - self.started_at, 1),
                "long_polls": self.long_polls, "statements_put": self.statements_put, "last_put_age_s": put_age,
                "duplicate_id": self.duplicate_id, "duplicate_source": self.duplicate_source,
                "corrections": self.corrections,
                "entries": entries, "forgotten": forgotten, "lead_agents": leads, "read_only_agents": read_only,
            }

    def overflow(self) -> int:
        """Ids ignored beyond the caps, over every group (R5.14)."""
        with self._lock:
            return sum(g.overflow for g in self._groups.values())

    def health(self) -> dict:
        with self._lock:
            return {"cursor": self.cursor, "incarnation": self.incarnation,
                    "duplicate_id": self.duplicate_id,
                    "overflow_ids": sum(g.overflow for g in self._groups.values())}
