"""POST /v1/gossip: one endpoint, one body schema, two uses (5.3).

  push    what has changed in one group, and no digest: merge, answer 204
  repair  the sender's whole list of granges and its digest of lead agents:
          merge the list, answer 200 with our own list and digest, and the
          key entries and statements the requester lacks (R5.10, R5.40)

Checks, in order, before any field is used, and over HTTP before a path or a
method is looked at or a body read: the stale image (503, R5.16), the source
address (403, R5.12 or R6.9), the size cap (413, R5.17), in tailnet mode the
identity check (403, R5.13), then JSON and the group object (400,
R5.39), proto (409, R5.11), a group this grange does not carry (409, with the
groups it does carry, R5.11), the sender's super user key for the group (409,
R5.34), the schema and caps (400, 413), and last the signatures: every key
entry, and every statement that would be taken (403, R5.41). Each refusal
kind is logged once per peer and counted in /health, and the counted ones are
kept by reason, source, and group for /v1/mesh (R5.25).

`GossipApp.handle` is the whole of it without HTTP, so the simulation drives
exactly what the HTTP handler does. `parse_reply` is the client side.
"""
from __future__ import annotations

import threading
from typing import Callable, Optional
from urllib.parse import urlsplit

from .config import MAX_GOSSIP_BYTES, MAX_REFUSALS, PROTO
from .httpbase import JsonHandler
from .keys import is_key_hash
from .model import ValidationError, decode_json, gossip_header, json_size, parse_gossip
from .gossip import EVERY_GROUP
from .state import Refusal


def _hash_shown(value) -> str:
    """A hash short enough for a log line. What another grange sent is shown
    only when it is a hash."""
    if value is None:
        return "none"
    return value[:19] if is_key_hash(value) else "something that is not a hash"


def _proto_shown(value) -> str:
    """The `proto` of a refused message, for the answer, the log, and the
    refusal list: the number when it is a small whole one, and otherwise only
    what kind of thing it was. A sender may put anything there, of any
    length, and none of it is repeated."""
    if value is None:
        return "none"
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1_000_000:
        return str(value)
    return "something that is not a protocol number"


def other_superuser(theirs, cfg, group: str) -> Optional[str]:
    """R5.34: why a message is refused for the super user key its sender has
    for the group, or None when that is this grange's own."""
    mine = cfg.superuser_hash(group)
    if theirs == mine:
        return None
    return f"super user key {_hash_shown(theirs)} for {group} is not this grange's, {_hash_shown(mine)}"


class GossipApp:
    def __init__(self, store, core, stats, cfg, allow_source: Callable[[str], bool],
                 identity: Optional[Callable[[str], bool]] = None, log: Callable[[str], None] = None):
        self.store = store
        self.core = core
        self.stats = stats
        self.cfg = cfg
        self.allow_source = allow_source
        self.identity = identity
        self.log = log or (lambda m: None)
        self._logged: set = set()
        self._refusals: dict = {}         # (counter, source, group) -> [count, last at, status, message]
        self._lock = threading.Lock()

    def _refuse(self, kind: str, source: str, status: int, message: str, counter: Optional[str] = None,
                size: int = 0, group: Optional[str] = None, extra: Optional[dict] = None):
        """`counter` is the /health counter the refusal falls under; `size` is
        the refused body's length, for the address's ledger in `group`.
        `extra` goes into the refusal beside its `error` text."""
        if counter is not None and self.stats is not None:
            self.stats.count(counter)
        with self._lock:
            first = (kind, source) not in self._logged
            self._logged.add((kind, source))
            if counter is not None:
                self._note_refusal(counter, source, group, status, message)
        if first:
            self.log(f"gossip: refused {kind} from {source} with {status}: {message} (logged once per peer)")
        body = {"error": message}
        body.update(extra or {})
        if self.core is not None:
            self.core.on_refused(self.core.address_for_source(source), status, size, json_size(body), group)
        return status, body

    def _malformed(self, source: str, status: int, message: str, size: int, group: str):
        """A message that cannot be used. No counter of /health is for it, and
        it is in the ledger of its address all the same: the body read, and
        the refusal answered (R5.22)."""
        body = {"error": message}
        if self.core is not None:
            self.core.on_refused(self.core.address_for_source(source), status, size, json_size(body), group)
        return status, body

    def _note_refusal(self, counter: str, source: str, group: Optional[str], status: int, message: str) -> None:
        """R5.25: by reason, source, and group, at most MAX_REFUSALS sets;
        when a new one would make more, the one refused longest ago goes. A
        refusal about no group this grange carries is kept under None."""
        key = (counter, source, group if group is not None and self.cfg.carries(group) else None)
        entry = self._refusals.get(key)
        if entry is None:
            if len(self._refusals) >= MAX_REFUSALS:
                del self._refusals[min(self._refusals, key=lambda k: self._refusals[k][1])]
            entry = self._refusals[key] = [0, 0.0, status, message]
        entry[0] += 1
        entry[1], entry[2], entry[3] = self.store.clock.monotonic(), status, message

    def refusals(self, group: str) -> list:
        """The refusal list for /v1/mesh as a call of `group` is shown it,
        newest first: those about that group, and those about no group this
        grange carries. One about another group is left out (R5.25)."""
        with self._lock:
            now = self.store.clock.monotonic()
            rows = sorted(((key, entry) for key, entry in self._refusals.items() if key[2] in (None, group)),
                          key=lambda kv: kv[1][1], reverse=True)
        return [{"source": source,
                 "address": self.core.address_for_source(source) if self.core is not None else None,
                 "kind": counter, "status": status, "count": count,
                 "last_age_s": round(max(0.0, now - at), 1), "note": message}
                for (counter, source, _), (count, at, status, message) in rows]

    def handle(self, source_ip: str, raw: bytes):
        """(status, reply body or None) for one request from `source_ip`."""
        refusal = self.refuse_source(source_ip)
        if refusal is None and len(raw) > MAX_GOSSIP_BYTES:
            refusal = self.refuse_size(source_ip, "body exceeds 1 MiB", len(raw))
        if refusal is None:
            refusal = self.refuse_untagged(source_ip, len(raw))
        return refusal if refusal is not None else self.take(source_ip, raw)

    # The three answers given before anything a request says is looked at, in the order of R5.13.
    # The HTTP handler asks them itself, before it reads a body, and then calls `take`.

    def refuse_source(self, source_ip: str):
        """R5.12, R6.9: the refusal for a source that is no grange address, or None."""
        if self.allow_source(source_ip):
            return None
        return self._refuse("source", source_ip, 403, "source is not a grange address", "identity")

    def refuse_size(self, source_ip: str, message: str, read: int = 0):
        """R5.17: the refusal for a body over the cap. `read` is how much of it was read."""
        return self._refuse("size", source_ip, 413, message, "overflow", read, EVERY_GROUP)

    def refuse_untagged(self, source_ip: str, read: int = 0):
        """R5.13: the refusal for a device without the grange tag, whatever it sent, or None."""
        if self.identity is None or self.identity(source_ip):
            return None
        return self._refuse("identity", source_ip, 403, "source device does not carry the grange tag",
                            "identity", read, EVERY_GROUP)

    def take(self, source_ip: str, raw: bytes):
        """(status, reply body or None) for a request that has passed the three
        checks above: what it says is read from here on."""
        try:
            obj = decode_json(raw)
            proto, group, their_hash = gossip_header(obj)
        except ValidationError as e:
            return self._malformed(source_ip, e.status, e.message, len(raw), EVERY_GROUP)
        if proto != PROTO:
            return self._refuse("proto", source_ip, 409,
                                f"proto {_proto_shown(proto)}, this grange speaks {PROTO}", "proto", len(raw),
                                EVERY_GROUP)
        if not self.cfg.carries(group):
            # R5.11: the refusal names the groups this grange does carry, so that the sender need
            # not ask again. Its text does not name the group asked about, since every key may read it (R5.25).
            return self._refuse("group", source_ip, 409, "this grange does not carry the group the message is about",
                                "group", len(raw), extra={"groups": list(self.cfg.group_names)})
        mismatch = other_superuser(their_hash, self.cfg, group)
        if mismatch is not None:
            return self._refuse("superuser", source_ip, 409, mismatch, "superuser", len(raw), group)
        try:
            msg = parse_gossip(obj)
        except ValidationError as e:
            if e.status == 413:
                return self._refuse("caps", source_ip, 413, e.message, "overflow", len(raw), group)
            return self._malformed(source_ip, e.status, e.message, len(raw), group)
        if msg.digest is not None and (msg.key_entries or msg.statements):
            return self._malformed(source_ip, 400, "a repair request carries the list of granges and a digest, and "
                                   "no key entries or statements; this has both", len(raw), group)
        addr = self.core.address_for_source(source_ip) if self.core is not None else None
        addr = addr or source_ip
        try:
            if msg.digest is None:
                self.store.take_push(msg, source=addr)
                reply, lag, kind, status = None, None, "push", 204
            else:
                answer = self.store.answer_repair(msg, source=addr)
                lag = len(answer.key_entries) + len(answer.statements)
                reply, kind, status = answer.to_json(), "repair", 200
        except Refusal as refusal:                        # R5.41: a signature that does not check
            return self._refuse(refusal.counter or "key", source_ip, refusal.status, refusal.message,
                                refusal.counter, len(raw), group)
        if self.core is not None:
            self.core.on_incoming(addr, msg.sender, group, kind=kind, status=status, bytes_in=len(raw),
                                  bytes_out=json_size(reply) if reply is not None else 0, lag=lag)
        elif self.stats is not None:
            self.stats.gossip_ok()
        return status, reply


def parse_reply(raw: bytes, cfg, group: str):
    """A repair answer about `group`, validated as strictly as a request. None
    if unusable. Its signatures are checked when it is merged (R5.41)."""
    try:
        obj = decode_json(raw)
        proto, name, their_hash = gossip_header(obj)
        if proto != PROTO or name != group or other_superuser(their_hash, cfg, group) is not None:
            return None
        msg = parse_gossip(obj)
    except ValidationError:
        return None
    return msg if msg.digest is not None else None


def make_handler(app: GossipApp, fresh_cfg=None, fresh_state=None):
    stale_cfg, stale_state = fresh_cfg, fresh_state

    class GossipHandler(JsonHandler):
        fresh_cfg = stale_cfg
        fresh_state = stale_state

        def _admitted(self) -> bool:
            """The answers given before anything a request says is looked at,
            its path and its method included, in the order of R5.13: the 503
            of a stale image, the 403 for a source that is no grange address,
            the 413 for a declared length over the cap, and the 403 for a
            device without the tag. False if one of them has been sent.

            A body of a declared length within the cap is read before the tag
            is asked about, and thrown away if the answer is a refusal: an
            answer sent with the request still unread can reach the sender as
            a dropped connection in place of the 403. `self.body` is what was
            read, or None with `self.unreadable` saying why nothing could be."""
            self.body, self.unreadable = None, None
            if self.refuse_if_stale():
                return False
            source = self.client_address[0]
            refusal = app.refuse_source(source)          # before reading anything
            if refusal is None:
                try:
                    self.body = self.read_body(MAX_GOSSIP_BYTES)
                except ValidationError as e:
                    if e.status == 413:                  # declared over the cap: refused unread
                        refusal = app.refuse_size(source, e.message)
                    else:
                        self.unreadable = e              # no length, or chunked: said once the tag is known
            if refusal is None:
                refusal = app.refuse_untagged(source, len(self.body or b""))
            if refusal is None:
                return True
            self.send_json(*refusal, close=True)
            return False

        def do_POST(self):
            if not self._admitted():
                return
            if urlsplit(self.path).path != "/v1/gossip":
                return self.send_error_json(404, "no such route", close=self.body is None)
            source = self.client_address[0]
            if self.unreadable is not None:
                status, body = app._malformed(source, self.unreadable.status, self.unreadable.message, 0, EVERY_GROUP)
                return self.send_json(status, body, close=True)
            status, body = app.take(source, self.body)
            self.send_json(status, body)

        def do_GET(self):
            if not self._admitted():
                return
            self.send_error_json(405, "/v1/gossip accepts POST", close=self.body is None)

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = do_GET

    return GossipHandler
