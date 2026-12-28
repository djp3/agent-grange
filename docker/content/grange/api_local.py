"""The local API, on loopback and the container's bridge address (5.1, 5.2, 5.4).

  PUT /v1/statement  a lead agent's signed list of its agents; 204 (R5.1 to R5.4)
  PUT /v1/key        a key entry for a lead agent or a read-only agent, signed by its group's super user; 204
                     (R5.29 to R5.31)
  DELETE /v1/key     a removal of such a key, signed the same way; 204 (R5.43)
  GET /v1/agents     the board of one group, long-polled (R5.5 to R5.9)
  GET /health        freshness plus the mesh summary (R5.14)
  GET /version       the baked git metadata (R5.15)

For grange-viz (5.5):

  GET /v1/mesh            what this grange knows itself of one group, from memory (R5.20 to R5.25)
  GET /v1/mesh/gossip     what it holds of one lead agent or one read-only agent, as gossip carries it (R5.36)
  GET /v1/tailnet         what the sidecar reports, relayed (R5.26)
  POST /v1/tailnet/ping   one ping, on demand (R5.27)

Every call is signed (5.7). After the 503 of a stale image (R5.16) and the 413
of a body over 1 MiB, the call's signature is checked before anything else it
says is looked at (R5.46), and a call that fails is answered 401 whatever it
asked. Only then come 404 and 405, what the signer's key may ask (R5.47), and
what the route itself asks. A call is answered for the group it is signed for,
and for no other. The one call answered unsigned is `GET /health` on the
container's loopback address, which the grange's own health check makes (R5.48).

Every connection is encrypted (R5.50), by the listener of httpbase.TlsServer,
and serves one call after another (R5.53).
"""
from __future__ import annotations

import math
import re
from urllib.parse import parse_qs

from . import calls, keys
from .calls import ROUTES, Caller
from .config import (MAX_CALL_BODY_BYTES, MAX_KEY_BODY_BYTES, MAX_PEER_PARAM, MAX_STATEMENT_BODY_BYTES, PROTO,
                     WAIT_MAX_SECONDS, is_grange_id)
from .httpbase import KeptOpenHandler
from .model import HASH_FIELD, ValidationError, decode_json, parse_key_entry, parse_statement
from .state import BODY_TOO_LARGE, MALFORMED, Refusal
from .tailnet import NoSidecar

MAX_PING_BODY_BYTES = 1 << 16          # the ping takes no body; one this small is read and dropped
NO_CORE = {"address": "", "sent": {"push": 0, "repair": 0, "probe": 0}, "outstanding": 0, "neighbours": [],
           "discovered": 0, "live": 0, "last_ok_age_s": None, "discovery_age_s": None, "peers": []}
ID_RULE = "1 to 56 lowercase letters, digits, or hyphens, not starting or ending with a hyphen"
_KIND_WORDS = {keys.LEAD_AGENT: "lead agent", keys.READ_ONLY_AGENT: "read-only agent"}


class LocalApp:
    """What the handler needs; one per process."""

    def __init__(self, store, stats, build: dict, fresh_cfg=None, fresh_state=None,
                 core=None, gossip_app=None, ticker=None, sidecar=None, tls_public_key_hash=None):
        self.store = store
        self.stats = stats
        self.build = build
        self.fresh_cfg = fresh_cfg
        self.fresh_state = fresh_state
        self.core = core                  # gossip.Core: topology and the ledgers
        self.gossip_app = gossip_app      # api_gossip.GossipApp: the refusal list
        self.ticker = ticker              # ticker.Ticker: resumes noticed
        self.sidecar = sidecar if sidecar is not None else NoSidecar()
        self.tls_public_key_hash = tls_public_key_hash   # R5.51: the hash of this grange's TLS key

    def group_of(self, query: str, caller: Caller) -> str:
        """R5.5, R5.19: the group the board or a mesh route is asked about,
        which is the group the call is signed for (R5.47). `group=` may be left out. Given, it
        names that group: a name that breaks the rule for one is refused with
        400, and another group with 403. A refusal names no group but the
        call's own (R5.42)."""
        values = parse_qs(query, keep_blank_values=True).get("group")
        if values:
            if not is_grange_id(values[-1]):
                raise Refusal(400, f"group must be a group's name: {ID_RULE}", reason=MALFORMED)
            calls.same_group(caller, values[-1], "group=")
        return caller.group

    def mesh(self, group: str) -> dict:
        """GET /v1/mesh (R5.20): from memory only. The Store and the core are
        read one after the other, never one inside the other."""
        cfg = self.store.cfg
        store = self.store.mesh_view(group)
        core = self.core.mesh_view(group) if self.core is not None else dict(NO_CORE)
        stats = self.stats.snapshot(store_overflow=self.store.overflow())
        _, fresh = self.fresh_state.snapshot() if self.fresh_state else (None, {})
        if self.fresh_state is not None and self.fresh_cfg is not None:
            image = self.fresh_state.image(self.fresh_cfg)
        else:
            image = {"commit": self.build.get("commit", "unknown"), "tag": "", "tag_commit": None,
                     "verdict": "unknown"}
        entries = store["entries"]
        peers = [dict(p, entry=entries.get(p["id"]) if p["id"] is not None else None) for p in core["peers"]]
        return {
            "grange": self.store.grange_id, "address": core["address"], "proto": PROTO,
            # R5.20: `groups` holds the call's group and no other. A key signed into one group is not told
            # which others this grange carries (R5.42).
            "group": group, "groups": [group], HASH_FIELD: cfg.superuser_hash(group),
            "incarnation": store["incarnation"], "counter": store["counter"],
            "cursor": store["cursor"], "uptime_s": store["uptime_s"],
            "tls_public_key_hash": self.tls_public_key_hash,
            "image": image, "freshness": fresh,
            "local_api": {"long_polls": store["long_polls"], "statements_put": store["statements_put"],
                          "last_put_age_s": store["last_put_age_s"],
                          "signature_refusals": self.stats.signature_refusals},
            "lead_agents": store["lead_agents"], "read_only_agents": store["read_only_agents"],
            "gossip": {"sent": core["sent"], "outstanding": core["outstanding"],
                       "neighbours": core["neighbours"], "discovered": core["discovered"],
                       "live": core["live"], "last_ok_age_s": core["last_ok_age_s"],
                       "discovery_age_s": core["discovery_age_s"],
                       "resumes": self.ticker.resumes if self.ticker is not None else 0,
                       "corrections": store["corrections"]},
            "duplicate_id": store["duplicate_id"], "duplicate_source": store["duplicate_source"],
            "peers": peers, "forgotten": store["forgotten"], "rejected": stats["rejected"],
            "refusals": self.gossip_app.refusals(group) if self.gossip_app is not None else [],
        }

    def gossip(self, query: str, caller: Caller) -> dict:
        """GET /v1/mesh/gossip?lead_agent=<id>, or ?read_only_agent=<id>
        (R5.36): one gossip message, about the call's group. One of the two
        is required, and it is held to the rule for an id: neither, both, an
        empty one, or one that breaks the rule is refused with 400, and the
        refusal does not repeat it."""
        group = self.group_of(query, caller)
        params = parse_qs(query, keep_blank_values=True)
        named = [kind for kind in keys.AGENT_KINDS if kind in params]
        if len(named) != 1 or not is_grange_id(params[named[0]][-1]):
            raise Refusal(400, f"one of lead_agent and read_only_agent is required, and it must be an id: {ID_RULE}",
                          reason=MALFORMED)
        return self.store.gossip_view(group, params[named[0]][-1], named[0]).to_json()

    def put_key(self, value, caller: Caller) -> tuple:
        """PUT /v1/key: (status, the refusal's body of R5.42 or None). The
        checks come in the order R5.29 gives them; a body that is not a
        well-formed entry is a ValidationError before any of them, and so is
        a removal, which has a route of its own (R5.43). The call is the
        super user's, and the entry is for the group the call is signed for
        (R5.47); the entry's own signature is checked all the same."""
        try:
            calls.may(caller, "PUT", "/v1/key")
            entry = parse_key_entry(value, "body")
            if entry.removed:
                raise ValidationError(400, "body.signed.public_key is null, which makes this a removal: a removal "
                                           "is sent with DELETE /v1/key")
            calls.same_group(caller, entry.group, "the entry")
            changed = self.store.put_key(entry)
        except Refusal as refusal:
            return refusal.status, refusal.body()
        if changed:
            self.store.log(f"key: an entry for the {_KIND_WORDS[entry.kind]} {entry.agent_id} in {entry.group}, "
                           f"serial {entry.key_serial}, remembered")
        return 204, None

    def remove_key(self, value, caller: Caller) -> tuple:
        """DELETE /v1/key: (status, the refusal's body of R5.42 or None), with
        the checks in the order R5.43 gives them. An entry with a key is no
        removal, and is a ValidationError as a body that is not well formed is."""
        try:
            calls.may(caller, "DELETE", "/v1/key")
            removal = parse_key_entry(value, "body")
            if not removal.removed:
                raise ValidationError(400, "body.signed.public_key is a key, so this is no removal: an entry with "
                                           "a key is put with PUT /v1/key")
            calls.same_group(caller, removal.group, "the removal")
            changed = self.store.remove_key(removal)
        except Refusal as refusal:
            return refusal.status, refusal.body()
        if changed:
            self.store.log(f"key: the key of the {_KIND_WORDS[removal.kind]} {removal.agent_id} in {removal.group} "
                           f"removed, serial {removal.key_serial}")
        return 204, None

    def put_statement(self, value, caller: Caller) -> tuple:
        """PUT /v1/statement: (status, the refusal's body of R5.42 or None),
        with the checks in the order R5.1 gives them. The statement is for
        the group the call is signed for, and a lead agent's key puts that
        lead agent's own (R5.47); the statement's own signature is checked
        all the same, whoever signed the call."""
        try:
            calls.may(caller, "PUT", "/v1/statement")
            stmt = parse_statement(value, "body")
            calls.same_group(caller, stmt.group, "the statement")
            calls.own_statement(caller, stmt.lead_agent)
            change = self.store.put_statement(stmt)
        except Refusal as refusal:
            return refusal.status, refusal.body()
        if change:
            self.store.log(f"statement: {stmt.lead_agent} in {stmt.group}, serial {stmt.statement_serial}, "
                           f"{len(stmt.agents)} agent(s), a change")
        return 204, None

    def ping(self, query: str) -> tuple:
        """POST /v1/tailnet/ping (R5.27): (status, body)."""
        values = parse_qs(query, keep_blank_values=True).get("peer")
        peer = values[-1].strip() if values else ""
        if not peer or len(peer) > MAX_PEER_PARAM:
            return 400, {"error": "peer must be a grange id or a discovered address, "
                                  f"at most {MAX_PEER_PARAM} characters"}
        address = self.core.find_address(peer) if self.core is not None else None
        if address is None:
            return 404, {"error": f"no discovered address matches {peer!r}"}
        return self.sidecar.ping(address, self.core.bound_id(address))

    def health(self) -> dict:
        _, info = self.fresh_state.snapshot() if self.fresh_state else (None, {})
        store = self.store.health()
        body = {"status": "ok", "grange": self.store.grange_id, "freshness": info,
                "cursor": store["cursor"], "incarnation": store["incarnation"]}
        body.update(self.stats.snapshot(store_overflow=store["overflow_ids"]))
        body["duplicate_id"] = store["duplicate_id"]
        return body


def parse_long_poll(query: str):
    """(after, wait) from the query string, or ValidationError 400 (R5.7)."""
    params = parse_qs(query, keep_blank_values=True)
    after = None
    if "after" in params:
        raw = params["after"][-1].strip()
        if not re.fullmatch(r"\d+", raw):
            raise ValidationError(400, "after must be a non-negative integer")
        try:
            after = int(raw)
        except ValueError:                           # Python turns no more than 4300 digits into a number
            raise ValidationError(400, "after has too many digits to be a cursor") from None
    wait = WAIT_MAX_SECONDS
    if "wait" in params:
        raw = params["wait"][-1].strip()
        try:
            wait = float(raw)
        except ValueError:
            raise ValidationError(400, "wait must be a non-negative number of seconds") from None
        if math.isnan(wait) or wait < 0:
            raise ValidationError(400, "wait must be a non-negative number of seconds")
        wait = min(wait, WAIT_MAX_SECONDS)
    if not after:                                    # absent or 0: answer at once
        wait = 0.0
    return after, wait


def split_target(target: str) -> tuple:
    """(path, query) of a request target, exactly as it was sent: all before
    the first `?`, and all after it. Nothing is decoded and nothing dropped,
    so a route is asked for by its own path and by no other spelling of it:
    `//v1/agents` is no route, as `/v1/nothing` is none."""
    path, _, query = target.partition("?")
    return path, query


def make_handler(app: LocalApp, health_unsigned: bool = False):
    """The handler of one listener of the local API. `health_unsigned` is for
    the listener on the container's loopback address, and for no other: there
    `GET /health` is answered without a signature, for the grange's own
    health check (R5.48)."""

    class LocalHandler(KeptOpenHandler):
        fresh_cfg = app.fresh_cfg
        fresh_state = app.fresh_state

        def __getattr__(self, name: str):
            # Whatever the method, the call comes here: its signature is checked before its method
            # is looked at (R5.46), so no method is answered by the server itself.
            if name.startswith("do_"):
                return self._call
            raise AttributeError(name)

        def _whole_body(self) -> tuple:
            """(the body, None), read whole since the call's signature covers
            it (R5.46); or (b"", why) when it came with no length this grange
            can read, and is taken as no body; or (None, None) when its
            declared length is over 1 MiB, which is answered here and not read."""
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                self.close_connection = True             # its bytes are not read, so nothing can follow them
                return b"", "chunked bodies are not supported; send Content-Length"
            raw = (self.headers.get("Content-Length") or "").strip()
            if re.fullmatch(r"[0-9]+", raw) is None:
                return b"", "Content-Length is required"
            digits = raw.lstrip("0")                     # compared by its digits first: the number may be of any length
            if len(digits) > len(str(MAX_CALL_BODY_BYTES)) or int(digits or "0") > MAX_CALL_BODY_BYTES:
                self.send_json(413, {"error": f"a body of {digits[:20]}{'...' if len(digits) > 20 else ''} bytes "
                                              f"exceeds the {MAX_CALL_BODY_BYTES}-byte limit",
                                     "refusal_reason": BODY_TOO_LARGE}, close=True)
                return None, None
            return self.rfile.read(int(digits or "0")), None

        def _target(self) -> bytes:
            """The request target as the request line has it (R5.45), in its
            own bytes. The server's own reading of the line, `self.path`,
            is not that: it takes slashes off a target that begins with two."""
            words = self.raw_requestline.split()
            return words[1] if len(words) >= 2 else self.path.encode("iso-8859-1")

        def _call(self):
            if self.refuse_if_stale():
                return
            target = self._target()
            path, query = split_target(target.decode("iso-8859-1"))
            if health_unsigned and self.command == "GET" and path == "/health":
                return self.send_json(200, app.health())
            body, no_length = self._whole_body()
            if body is None:
                return
            self.arrived()                               # read whole: a long poll may wait as long as it asks (R5.53)
            try:
                caller = calls.check(app.store, self.headers, self.command, target, body)
                self.signed_seen = True                  # the connection may now wait 300 s for the next (R5.53)
            except Refusal as refusal:
                app.stats.signature_refused()
                sends_one = self.command in ("PUT", "DELETE", "POST") or "Transfer-Encoding" in self.headers
                if refusal.reason == calls.SIGNATURE_INVALID and no_length is not None and sends_one:
                    # A caller that signed the body it sent is told why this grange has another text.
                    refusal.message += f"; no body was read from this call: {no_length}"
                return self.send_json(refusal.status, refusal.body(), headers=calls.CHALLENGE,
                                      close=no_length is not None)
            allowed = ROUTES.get(path)
            if allowed is None:
                return self.send_error_json(404, f"no route {path}")
            if self.command not in allowed:
                return self.send_error_json(405, f"{path} accepts {', '.join(allowed)}")
            try:
                calls.may(caller, self.command, path)
                answer = self._answer(caller, path, query, body, no_length)
            except Refusal as refusal:
                answer = (refusal.status, refusal.body())
            except ValidationError as e:                 # a body or a parameter that is not well formed (R5.42)
                reason = BODY_TOO_LARGE if e.status == 413 else MALFORMED
                answer = (e.status, {"error": e.message, "refusal_reason": reason})
            if answer is not None:
                self.send_json(*answer)

        def _answer(self, caller: Caller, path: str, query: str, body: bytes, no_length):
            """(status, body) for a call whose signature has checked and whose
            key may make it, or None when the answer has been sent."""
            if path == "/health":
                return 200, app.health()
            if path == "/version":
                return 200, app.build
            if path == "/v1/mesh":
                return 200, app.mesh(app.group_of(query, caller))
            if path == "/v1/mesh/gossip":
                return 200, app.gossip(query, caller)
            if path == "/v1/tailnet":
                answer = app.sidecar.tailnet()        # may wait up to 2 s on a read of the daemon
                return None if self.refuse_if_stale() else (200, answer)
            if path == "/v1/agents":
                group = app.group_of(query, caller)   # a `group=` here names the call's group or is refused (R5.47)
                try:
                    after, wait = parse_long_poll(query)
                except ValidationError as e:
                    return e.status, {"error": e.message}
                picture = app.store.wait_for(after, wait, group)
                return None if self.refuse_if_stale() else (200, picture)     # the image may go stale in the wait
            if path == "/v1/tailnet/ping":
                if len(body) > MAX_PING_BODY_BYTES:
                    return 413, {"error": f"body of {len(body)} bytes exceeds the {MAX_PING_BODY_BYTES}-byte limit"}
                answer = app.ping(query)              # may wait up to 2 s for a pong
                return None if self.refuse_if_stale() else answer
            limit, take = {("PUT", "/v1/statement"): (MAX_STATEMENT_BODY_BYTES, app.put_statement),
                           ("PUT", "/v1/key"): (MAX_KEY_BODY_BYTES, app.put_key),
                           ("DELETE", "/v1/key"): (MAX_KEY_BODY_BYTES, app.remove_key)}[(self.command, path)]
            if no_length is not None:
                raise ValidationError(400, no_length)
            if len(body) > limit:                        # a route that takes less than 1 MiB (R5.29, R5.43)
                raise ValidationError(413, f"body of {len(body)} bytes exceeds the {limit}-byte limit")
            return take(decode_json(body), caller)

    return LocalHandler
