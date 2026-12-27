"""The local API, on loopback and the container's bridge address (5.1, 5.2, 5.4).

  PUT /v1/statement  a lead agent's signed list of its agents; 204 (R5.1 to R5.4)
  PUT /v1/key        a key entry for a lead agent, signed by its group's super user; 204 (R5.29 to R5.31)
  DELETE /v1/key     a removal of a lead agent's key, signed the same way; 204 (R5.43)
  GET /v1/agents     the whole merged picture, long-polled (R5.5 to R5.9)
  GET /health        freshness plus the mesh summary (R5.14)
  GET /version       the baked git metadata (R5.15)

For grange-viz (5.5):

  GET /v1/mesh            what this grange knows itself of one group, from memory (R5.20 to R5.25)
  GET /v1/mesh/gossip     what it holds of one lead agent, as gossip carries it (R5.36)
  GET /v1/tailnet         what the sidecar reports, relayed (R5.26)
  POST /v1/tailnet/ping   one ping, on demand (R5.27)

The two mesh routes are each about one group, named by `group=` (R5.19).
Every route answers 503 while the image is stale (R5.16, R5.19).
"""
from __future__ import annotations

import math
import re
from urllib.parse import parse_qs, urlsplit

from .config import (MAX_KEY_BODY_BYTES, MAX_PEER_PARAM, MAX_STATEMENT_BODY_BYTES, PROTO, WAIT_MAX_SECONDS,
                     is_grange_id)
from .httpbase import JsonHandler
from .model import HASH_FIELD, ValidationError, decode_json, parse_key_entry, parse_statement
from .state import BODY_TOO_LARGE, GROUP_NOT_CARRIED, GROUP_REQUIRED, MALFORMED, Refusal
from .tailnet import NoSidecar

ROUTES = {"/v1/statement": ("PUT",), "/v1/key": ("PUT", "DELETE"), "/v1/agents": ("GET",), "/health": ("GET",),
          "/version": ("GET",), "/v1/mesh": ("GET",), "/v1/mesh/gossip": ("GET",), "/v1/tailnet": ("GET",),
          "/v1/tailnet/ping": ("POST",)}
MAX_PING_BODY_BYTES = 1 << 16          # the ping takes no body; one this small is read and dropped
NO_CORE = {"address": "", "sent": {"push": 0, "repair": 0, "probe": 0}, "outstanding": 0, "neighbours": [],
           "discovered": 0, "live": 0, "last_ok_age_s": None, "discovery_age_s": None, "peers": []}
ID_RULE = "1 to 56 lowercase letters, digits, or hyphens, not starting or ending with a hyphen"


class LocalApp:
    """What the handler needs; one per process."""

    def __init__(self, store, stats, build: dict, fresh_cfg=None, fresh_state=None,
                 core=None, gossip_app=None, ticker=None, sidecar=None):
        self.store = store
        self.stats = stats
        self.build = build
        self.fresh_cfg = fresh_cfg
        self.fresh_state = fresh_state
        self.core = core                  # gossip.Core: topology and the ledgers
        self.gossip_app = gossip_app      # api_gossip.GossipApp: the refusal list
        self.ticker = ticker              # ticker.Ticker: resumes noticed
        self.sidecar = sidecar if sidecar is not None else NoSidecar()

    def group_of(self, query: str) -> tuple:
        """R5.19: (the group a mesh route is asked about, None), or (None,
        (status, body)) when the request does not name one this grange
        carries. One group carried is the one meant when none is named."""
        names = list(self.store.cfg.group_names)
        values = parse_qs(query, keep_blank_values=True).get("group")
        if not values:
            if len(names) == 1:
                return names[0], None
            return None, (400, {"error": "this grange carries several groups; name one with group=<name>",
                                "refusal_reason": GROUP_REQUIRED, "groups": names})
        name = values[-1]
        if not is_grange_id(name):
            return None, (400, {"error": f"group must be a group's name: {ID_RULE}",
                                "refusal_reason": MALFORMED, "groups": names})
        if name not in names:
            return None, (404, {"error": f"this grange does not carry the group {name!r}",
                                "refusal_reason": GROUP_NOT_CARRIED, "groups": names})
        return name, None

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
            "group": group, "groups": list(cfg.group_names), HASH_FIELD: cfg.superuser_hash(group),
            "incarnation": store["incarnation"], "counter": store["counter"],
            "cursor": store["cursor"], "uptime_s": store["uptime_s"],
            "image": image, "freshness": fresh,
            "local_api": {"long_polls": store["long_polls"], "statements_put": store["statements_put"],
                          "last_put_age_s": store["last_put_age_s"]},
            "lead_agents": store["lead_agents"],
            "gossip": {"sent": core["sent"], "outstanding": core["outstanding"],
                       "neighbours": core["neighbours"], "discovered": core["discovered"],
                       "live": core["live"], "last_ok_age_s": core["last_ok_age_s"],
                       "discovery_age_s": core["discovery_age_s"],
                       "resumes": self.ticker.resumes if self.ticker is not None else 0,
                       "corrections": store["corrections"]},
            "duplicate_id": store["duplicate_id"], "duplicate_source": store["duplicate_source"],
            "peers": peers, "forgotten": store["forgotten"], "rejected": stats["rejected"],
            "refusals": self.gossip_app.refusals() if self.gossip_app is not None else [],
        }

    def gossip(self, query: str) -> tuple:
        """GET /v1/mesh/gossip?lead_agent=<id> (R5.36): (status, body). The id
        is held to the rule for one, and a refusal does not repeat it."""
        group, refusal = self.group_of(query)
        if refusal is not None:
            return refusal
        values = parse_qs(query, keep_blank_values=True).get("lead_agent")
        if not values or not is_grange_id(values[-1]):
            return 400, {"error": f"lead_agent must be a lead agent id: {ID_RULE}", "refusal_reason": MALFORMED}
        return 200, self.store.gossip_view(group, values[-1]).to_json()

    def put_key(self, value) -> tuple:
        """PUT /v1/key: (status, the refusal's body of R5.42 or None). The
        checks come in the order R5.29 gives them; a body that is not a
        well-formed entry is a ValidationError before any of them, and so is
        a removal, which has a route of its own (R5.43)."""
        entry = parse_key_entry(value, "body")
        if entry.removed:
            raise ValidationError(400, "body.signed.public_key is null, which makes this a removal: a removal is "
                                       "sent with DELETE /v1/key")
        try:
            changed = self.store.put_key(entry)
        except Refusal as refusal:
            return refusal.status, refusal.body()
        if changed:
            self.store.log(f"key: an entry for {entry.lead_agent} in {entry.group}, serial {entry.key_serial}, "
                           f"remembered")
        return 204, None

    def remove_key(self, value) -> tuple:
        """DELETE /v1/key: (status, the refusal's body of R5.42 or None), with
        the checks in the order R5.43 gives them. An entry with a key is no
        removal, and is a ValidationError as a body that is not well formed is."""
        removal = parse_key_entry(value, "body")
        if not removal.removed:
            raise ValidationError(400, "body.signed.public_key is a key, so this is no removal: an entry with a "
                                       "key is put with PUT /v1/key")
        try:
            changed = self.store.remove_key(removal)
        except Refusal as refusal:
            return refusal.status, refusal.body()
        if changed:
            self.store.log(f"key: the key of {removal.lead_agent} in {removal.group} removed, serial "
                           f"{removal.key_serial}")
        return 204, None

    def put_statement(self, value) -> tuple:
        """PUT /v1/statement: (status, the refusal's body of R5.42 or None),
        with the checks in the order R5.1 gives them."""
        stmt = parse_statement(value, "body")
        try:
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
        after = int(raw)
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


def make_handler(app: LocalApp):
    class LocalHandler(JsonHandler):
        fresh_cfg = app.fresh_cfg
        fresh_state = app.fresh_state

        def _route(self, method: str):
            path = urlsplit(self.path).path
            allowed = ROUTES.get(path)
            if allowed is None:
                self.send_error_json(404, f"no route {path}")
                return None
            if method not in allowed:
                self.send_error_json(405, f"{path} accepts {', '.join(allowed)}")
                return None
            return path

        def do_GET(self):
            if self.refuse_if_stale():
                return
            path = self._route("GET")
            query = urlsplit(self.path).query
            if path == "/health":
                self.send_json(200, app.health())
            elif path == "/version":
                self.send_json(200, app.build)
            elif path == "/v1/mesh":
                group, refusal = app.group_of(query)
                self.send_json(*(refusal if refusal is not None else (200, app.mesh(group))))
            elif path == "/v1/mesh/gossip":
                self.send_json(*app.gossip(query))
            elif path == "/v1/tailnet":
                answer = app.sidecar.tailnet()        # may wait up to 2 s on a read of the daemon
                if self.refuse_if_stale():
                    return
                self.send_json(200, answer)
            elif path == "/v1/agents":
                try:
                    after, wait = parse_long_poll(query)
                except ValidationError as e:
                    return self.send_error_json(e.status, e.message)
                picture = app.store.wait_for(after, wait)
                if self.refuse_if_stale():            # the image went stale while we waited
                    return
                self.send_json(200, picture)

        def do_PUT(self):
            if self.refuse_if_stale():
                return
            path = self._route("PUT")
            if path == "/v1/key":
                return self._put(MAX_KEY_BODY_BYTES, app.put_key)
            if path == "/v1/statement":
                return self._put(MAX_STATEMENT_BODY_BYTES, app.put_statement)

        def _put(self, limit: int, take):
            try:
                raw = self.read_body(limit)
                status, refusal = take(decode_json(raw))
            except ValidationError as e:                 # before any check of what it says (R5.42)
                reason = BODY_TOO_LARGE if e.status == 413 else MALFORMED
                return self.send_json(e.status, {"error": e.message, "refusal_reason": reason},
                                      close=e.status == 413)
            self.send_json(status, refusal)

        def do_DELETE(self):
            if self.refuse_if_stale():
                return
            if self._route("DELETE") == "/v1/key":
                return self._put(MAX_KEY_BODY_BYTES, app.remove_key)

        def do_POST(self):
            if self.refuse_if_stale():
                return
            if self._route("POST") != "/v1/tailnet/ping":
                return
            try:
                self.read_body(MAX_PING_BODY_BYTES) if self.headers.get("Content-Length") else b""
            except ValidationError as e:
                return self.send_error_json(e.status, e.message, close=True)
            status, body = app.ping(urlsplit(self.path).query)   # may wait up to 2 s for a pong
            if self.refuse_if_stale():
                return
            self.send_json(status, body)

        def _no_such_method(self):
            if self.refuse_if_stale():
                return
            self._route(self.command)

        do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = _no_such_method

    return LocalHandler
