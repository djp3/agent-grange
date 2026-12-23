"""POST /v1/gossip: one endpoint, one body schema, two uses (5.3).

  push    records in, no digest: merge, answer 204 (R5.10)
  repair  digest in, no records: merge the digest for liveness, answer 200
          with our digest plus every body the requester lacks or holds older

Checks, in order, before any field is used: the stale image (503, R5.16),
the source address (403, R5.12 or R6.9), the size cap (413, R5.17), JSON
(400), proto and group (409, R5.11), the sender's super user key (409, R5.34),
the schema and caps (400, 413), in tailnet mode the identity check (403,
R5.13), the signature on each key entry, in a record or beside the records
(403, R5.32, R5.37), and last the serial of an entry in a body that would be
taken (403, R5.35). Each refusal kind is
logged once per peer and counted in /health, and the counted ones are kept by
reason and source for /v1/mesh (R5.25).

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
from .model import HASH_FIELD, ValidationError, decode_json, gossip_header, json_size, parse_gossip
from .state import OlderKey


def _hash_shown(value) -> str:
    """A hash short enough for a log line. What another grange sent is shown
    only when it is a hash."""
    if value is None:
        return "none"
    return value[:19] if is_key_hash(value) else "something that is not a hash"


def other_superuser(theirs, cfg) -> Optional[str]:
    """R5.34: why a message is refused for the super user key its sender has,
    or None when that is this grange's own."""
    if theirs == cfg.superuser_hash:
        return None
    return f"super user key {_hash_shown(theirs)} is not this grange's, {_hash_shown(cfg.superuser_hash)}"


def unsigned_entry(records, cfg, beside=()) -> Optional[str]:
    """R5.32, R5.37: the id of the first key entry the super user did not
    sign, in a record or beside the records, or None. A grange with no super
    user key verifies nothing."""
    for rec in records:
        if rec.key is not None and not rec.key.verified_by(cfg.superuser_key):
            return rec.grange
    for entry in beside:
        if not entry.verified_by(cfg.superuser_key):
            return entry.grange
    return None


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
        self._refusals: dict = {}         # (counter, source) -> [count, last at, status, message]
        self._lock = threading.Lock()

    def _refuse(self, kind: str, source: str, status: int, message: str, counter: Optional[str] = None,
                size: int = 0):
        """`counter` is the /health counter the refusal falls under; `size` is
        the refused body's length, for the address's ledger."""
        if counter is not None and self.stats is not None:
            self.stats.count(counter)
        with self._lock:
            first = (kind, source) not in self._logged
            self._logged.add((kind, source))
            if counter is not None:
                self._note_refusal(counter, source, status, message)
        if first:
            self.log(f"gossip: refused {kind} from {source} with {status}: {message} (logged once per peer)")
        body = {"error": message}
        if self.core is not None:
            self.core.on_refused(self.core.address_for_source(source), status, size, json_size(body))
        return status, body

    def _note_refusal(self, counter: str, source: str, status: int, message: str) -> None:
        """R5.25: by reason and source, at most MAX_REFUSALS pairs; when a new
        pair would make more, the pair refused longest ago goes."""
        key = (counter, source)
        entry = self._refusals.get(key)
        if entry is None:
            if len(self._refusals) >= MAX_REFUSALS:
                del self._refusals[min(self._refusals, key=lambda k: self._refusals[k][1])]
            entry = self._refusals[key] = [0, 0.0, status, message]
        entry[0] += 1
        entry[1], entry[2], entry[3] = self.store.clock.monotonic(), status, message

    def refusals(self) -> list:
        """The refusal list for /v1/mesh, newest first."""
        with self._lock:
            now = self.store.clock.monotonic()
            rows = sorted(self._refusals.items(), key=lambda kv: kv[1][1], reverse=True)
        return [{"source": source,
                 "address": self.core.address_for_source(source) if self.core is not None else None,
                 "kind": counter, "status": status, "count": count,
                 "last_age_s": round(max(0.0, now - at), 1), "note": message}
                for (counter, source), (count, at, status, message) in rows]

    def handle(self, source_ip: str, raw: bytes):
        """(status, reply body or None) for one request from `source_ip`."""
        if not self.allow_source(source_ip):
            return self._refuse("source", source_ip, 403, "source is not a grange address", "identity")
        if len(raw) > MAX_GOSSIP_BYTES:
            return self._refuse("size", source_ip, 413, "body exceeds 1 MiB", "overflow", len(raw))
        try:
            obj = decode_json(raw)
            proto, group = gossip_header(obj)
        except ValidationError as e:
            return e.status, {"error": e.message}
        if proto != PROTO:
            return self._refuse("proto", source_ip, 409, f"proto {proto!r}, this grange speaks {PROTO}", "proto",
                                len(raw))
        if group != self.cfg.group:
            return self._refuse("group", source_ip, 409, f"group {group!r} is not {self.cfg.group!r}", "group",
                                len(raw))
        mismatch = other_superuser(obj.get(HASH_FIELD), self.cfg)
        if mismatch is not None:
            return self._refuse("superuser", source_ip, 409, mismatch, "superuser", len(raw))
        try:
            msg = parse_gossip(obj)
        except ValidationError as e:
            if e.status == 413:
                return self._refuse("caps", source_ip, 413, e.message, "overflow", len(raw))
            return e.status, {"error": e.message}
        for rec in msg.records:
            if rec.proto != PROTO or rec.group != self.cfg.group:
                kind = "proto" if rec.proto != PROTO else "group"
                return self._refuse(kind, source_ip, 409, f"a body carries {kind} that does not match", kind,
                                    len(raw))
        if msg.digest is not None and msg.records:
            return 400, {"error": "a repair request carries a digest and no records; this has both"}
        if self.identity is not None and not self.identity(source_ip):
            return self._refuse("identity", source_ip, 403, "source device does not carry the grange tag",
                                "identity", len(raw))
        unsigned = unsigned_entry(msg.records, self.cfg, msg.key_entries)
        if unsigned is not None:
            return self._refuse("key", source_ip, 403,
                                f"the key entry for {unsigned} is not signed by this mesh's super user",
                                "key", len(raw))

        addr = self.core.address_for_source(source_ip) if self.core is not None else None
        addr = addr or source_ip
        if msg.digest is None:
            try:
                self.store.take_push(msg, source=addr)
            except OlderKey as older:                     # R5.35, after the signatures: only a verified
                return self._refuse("key", source_ip, 403, str(older), "key", len(raw))   # entry gets this far
            reply, lag, kind = None, None, "push"
            status = 204
        else:
            answer = self.store.answer_repair(msg, source=addr)
            reply, lag, kind = answer.to_json(), len(answer.records), "repair"
            status = 200
        if self.core is not None:
            self.core.on_incoming(addr, msg.sender, kind=kind, status=status, bytes_in=len(raw),
                                  bytes_out=json_size(reply) if reply is not None else 0, lag=lag)
        elif self.stats is not None:
            self.stats.gossip_ok()
        return status, reply


def parse_reply(raw: bytes, cfg):
    """A repair response, validated as strictly as a request. None if unusable."""
    try:
        obj = decode_json(raw)
        proto, group = gossip_header(obj)
        if proto != PROTO or group != cfg.group or other_superuser(obj.get(HASH_FIELD), cfg) is not None:
            return None
        msg = parse_gossip(obj)
    except ValidationError:
        return None
    if msg.digest is None:
        return None
    if any(r.proto != PROTO or r.group != cfg.group for r in msg.records):
        return None
    if unsigned_entry(msg.records, cfg, msg.key_entries) is not None:
        return None
    return msg


def make_handler(app: GossipApp, fresh_cfg=None, fresh_state=None):
    stale_cfg, stale_state = fresh_cfg, fresh_state

    class GossipHandler(JsonHandler):
        fresh_cfg = stale_cfg
        fresh_state = stale_state

        def do_POST(self):
            if self.refuse_if_stale():
                return
            if urlsplit(self.path).path != "/v1/gossip":
                return self.send_error_json(404, "no such route")
            source = self.client_address[0]
            if not app.allow_source(source):         # before reading anything
                status, body = app.handle(source, b"")
                return self.send_json(status, body, close=True)
            try:
                raw = self.read_body(MAX_GOSSIP_BYTES)
            except ValidationError as e:
                if e.status == 413:
                    status, body = app._refuse("size", source, 413, e.message, "overflow")
                    return self.send_json(status, body, close=True)
                return self.send_error_json(e.status, e.message, close=True)
            status, body = app.handle(source, raw)
            self.send_json(status, body)

        def do_GET(self):
            if self.refuse_if_stale():
                return
            self.send_error_json(405, "/v1/gossip accepts POST")

        do_PUT = do_DELETE = do_GET

    return GossipHandler
