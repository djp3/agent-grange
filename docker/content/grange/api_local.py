"""The local API, on loopback and the container's bridge address (5.1, 5.2, 5.4).

  PUT /v1/farm      farm's complete list of sessions; 204 (R5.1 to R5.3)
  PUT /v1/key       a key entry for any grange, signed by the super user; 204 (R5.29 to R5.31)
  GET /v1/agents    the whole merged picture, long-polled (R5.5 to R5.9)
  GET /health       freshness plus the mesh summary (R5.14)
  GET /version      the baked git metadata (R5.15)

For grange-viz (5.5):

  GET /v1/mesh            what this grange knows itself, from memory (R5.20 to R5.25)
  GET /v1/mesh/gossip     what it holds for one grange, as gossip carries it (R5.36)
  GET /v1/tailnet         what the sidecar reports, relayed (R5.26)
  POST /v1/tailnet/ping   one ping, on demand (R5.27)

Every route answers 503 while the image is stale (R5.16, R5.19).
"""
from __future__ import annotations

import math
import re
from urllib.parse import parse_qs, urlsplit

from .config import (MAX_FARM_BODY_BYTES, MAX_KEY_BODY_BYTES, MAX_PEER_PARAM, PROTO, WAIT_MAX_SECONDS,
                     is_grange_id)
from .httpbase import JsonHandler
from .model import HASH_FIELD, ValidationError, decode_json, parse_farm_push, parse_key_entry
from .state import OlderKey
from .tailnet import NoSidecar

ROUTES = {"/v1/farm": ("PUT",), "/v1/key": ("PUT",), "/v1/agents": ("GET",), "/health": ("GET",), "/version": ("GET",),
          "/v1/mesh": ("GET",), "/v1/mesh/gossip": ("GET",), "/v1/tailnet": ("GET",),
          "/v1/tailnet/ping": ("POST",)}
MAX_PING_BODY_BYTES = 1 << 16          # the ping takes no body; one this small is read and dropped
NO_CORE = {"address": "", "sent": {"push": 0, "repair": 0, "probe": 0}, "outstanding": 0, "neighbours": [],
           "discovered": 0, "live": 0, "discovery_age_s": None, "peers": []}


class LocalApp:
    """What the handler needs; one per process."""

    def __init__(self, store, stats, build: dict, fresh_cfg=None, fresh_state=None,
                 core=None, gossip_app=None, ticker=None, sidecar=None):
        self.store = store
        self.stats = stats
        self.build = build
        self.fresh_cfg = fresh_cfg
        self.fresh_state = fresh_state
        self.core = core                  # gossip.Core: topology and the ledger
        self.gossip_app = gossip_app      # api_gossip.GossipApp: the refusal list
        self.ticker = ticker              # ticker.Ticker: resumes noticed
        self.sidecar = sidecar if sidecar is not None else NoSidecar()

    def mesh(self) -> dict:
        """GET /v1/mesh (R5.20): from memory only. The Store and the core are
        read one after the other, never one inside the other."""
        store = self.store.mesh_view()
        core = self.core.mesh_view() if self.core is not None else dict(NO_CORE)
        stats = self.stats.snapshot(store_overflow=store["overflow_ids"])
        _, fresh = self.fresh_state.snapshot() if self.fresh_state else (None, {})
        if self.fresh_state is not None and self.fresh_cfg is not None:
            image = self.fresh_state.image(self.fresh_cfg)
        else:
            image = {"commit": self.build.get("commit", "unknown"), "tag": "", "tag_commit": None,
                     "verdict": "unknown"}
        records = store["records"]
        peers = [dict(p, record=records.get(p["id"]) if p["id"] is not None else None) for p in core["peers"]]
        return {
            "grange": self.store.grange_id, "address": core["address"], "group": self.store.cfg.group,
            "proto": PROTO,
            "incarnation": store["incarnation"], "rev": store["rev"], "counter": store["counter"],
            "key": store["key"], "key_entries": store["key_entries"], HASH_FIELD: self.store.cfg.superuser_hash,
            "cursor": store["cursor"], "uptime_s": store["uptime_s"],
            "image": image, "freshness": fresh, "farm": store["farm"],
            "local_api": {"long_polls": store["long_polls"]},
            "gossip": {"sent": core["sent"], "outstanding": core["outstanding"],
                       "neighbours": core["neighbours"], "discovered": core["discovered"],
                       "live": core["live"], "last_ok_age_s": stats["last_gossip_age_s"],
                       "discovery_age_s": core["discovery_age_s"],
                       "resumes": self.ticker.resumes if self.ticker is not None else 0,
                       "corrections": store["corrections"]},
            "duplicate_id": store["duplicate_id"], "duplicate_source": store["duplicate_source"],
            "peers": peers, "forgotten": store["forgotten"], "rejected": stats["rejected"],
            "refusals": self.gossip_app.refusals() if self.gossip_app is not None else [],
        }

    def gossip(self, query: str) -> tuple:
        """GET /v1/mesh/gossip?grange=<id> (R5.36): (status, body). The id is
        held to the rule for GRANGE_ID, and a refusal does not repeat it."""
        values = parse_qs(query, keep_blank_values=True).get("grange")
        if not values or not is_grange_id(values[-1]):
            return 400, {"error": "grange must be a grange id: 1 to 56 lowercase letters, digits, or hyphens, "
                                  "not starting or ending with a hyphen"}
        return 200, self.store.gossip_view(values[-1]).to_json()

    def put_key(self, value) -> tuple:
        """PUT /v1/key: (status, why it was refused or None). The checks come
        in the order R5.29 gives them; a body that is not a well-formed entry
        is a ValidationError before any of them."""
        entry = parse_key_entry(value, "body")
        cfg = self.store.cfg
        if not cfg.superuser_key:
            return 409, "this grange has no GRANGE_SUPERUSER_PUBLIC_KEY, so it takes no key entry"
        if entry.group != cfg.group:
            return 409, f"the entry is for another group; this grange is in {cfg.group!r}"
        if not entry.verified_by(cfg.superuser_key):
            return 403, "the entry is not signed by this grange's super user"
        try:
            changed = self.store.set_key(entry)
        except OlderKey as e:                             # R4.14, the last check of R5.29
            return 409, (f"the entry has serial {e.serial}, and this grange remembers serial {e.taken} "
                         f"for {e.grange}")
        if changed and entry.grange == cfg.grange_id:
            self.store.log(f"key: a new key entry, serial {entry.key_serial}, content change, rev {self.store.rev}")
        elif changed:
            self.store.log(f"key: an entry for {entry.grange}, serial {entry.key_serial}, remembered")
        return 204, None

    def ping(self, query: str) -> tuple:
        """POST /v1/tailnet/ping (R5.27): (status, body)."""
        values = parse_qs(query, keep_blank_values=True).get("peer")
        peer = values[-1].strip() if values else ""
        if not peer or len(peer) > MAX_PEER_PARAM:
            return 400, {"error": f"peer must be a grange id or a discovered address, at most {MAX_PEER_PARAM} characters"}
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
            if path == "/health":
                self.send_json(200, app.health())
            elif path == "/version":
                self.send_json(200, app.build)
            elif path == "/v1/mesh":
                self.send_json(200, app.mesh())
            elif path == "/v1/mesh/gossip":
                self.send_json(*app.gossip(urlsplit(self.path).query))
            elif path == "/v1/tailnet":
                answer = app.sidecar.tailnet()        # may wait up to 2 s on a read of the daemon
                if self.refuse_if_stale():
                    return
                self.send_json(200, answer)
            elif path == "/v1/agents":
                try:
                    after, wait = parse_long_poll(urlsplit(self.path).query)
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
                return self._put_key()
            if path != "/v1/farm":
                return
            try:
                raw = self.read_body(MAX_FARM_BODY_BYTES)
                agents = parse_farm_push(decode_json(raw))
            except ValidationError as e:
                return self.send_error_json(e.status, e.message, close=e.status == 413)
            if app.store.set_agents(agents):
                self.log(f"farm: {len(agents)} agent(s), content change, rev {app.store.rev}")
            self.send_json(204, None)

        def _put_key(self):
            try:
                raw = self.read_body(MAX_KEY_BODY_BYTES)
                status, why = app.put_key(decode_json(raw))
            except ValidationError as e:
                return self.send_error_json(e.status, e.message, close=e.status == 413)
            if why is not None:
                return self.send_error_json(status, why)
            self.send_json(204, None)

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

        do_DELETE = do_PATCH = _no_such_method

    return LocalHandler
