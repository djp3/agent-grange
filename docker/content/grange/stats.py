"""Counters for /health (R5.14) and /v1/mesh (R5.20) that are not the Store's own."""
from __future__ import annotations

import threading
from typing import Optional


class Stats:
    def __init__(self, clock):
        self.clock = clock
        self._lock = threading.Lock()
        self.rejected = {"proto": 0, "group": 0, "superuser": 0, "identity": 0, "key": 0, "statement": 0,
                         "overflow": 0}
        self.peers_discovered = 0
        self.peers_live = 0
        self._last_gossip_at: Optional[float] = None
        self._signature_refusals = 0

    def count(self, kind: str) -> None:
        with self._lock:
            self.rejected[kind] += 1

    def signature_refused(self) -> None:
        """A call to the local API refused with 401 (R5.46)."""
        with self._lock:
            self._signature_refusals += 1

    @property
    def signature_refusals(self) -> int:
        """Calls refused with 401 since start, for any group: `local_api.signature_refusals` in /v1/mesh."""
        with self._lock:
            return self._signature_refusals

    def gossip_ok(self) -> None:
        """A successful exchange in either direction."""
        with self._lock:
            self._last_gossip_at = self.clock.monotonic()

    def set_peers(self, discovered: int, live: int) -> None:
        with self._lock:
            self.peers_discovered, self.peers_live = discovered, live

    def snapshot(self, store_overflow: int = 0) -> dict:
        with self._lock:
            age = None if self._last_gossip_at is None else round(self.clock.monotonic() - self._last_gossip_at, 1)
            rejected = dict(self.rejected)
            rejected["overflow"] += store_overflow
            return {"peers_discovered": self.peers_discovered, "peers_live": self.peers_live,
                    "last_gossip_age_s": age, "rejected": rejected}
