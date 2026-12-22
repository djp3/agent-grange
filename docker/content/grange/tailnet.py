"""The sidecar relay: every call this grange makes to the sidecar's daemon.

Only the grange reaches the sidecar (R9.14), and it does so here. Discovery
and the identity check call the daemon through the relay, which is how it
knows whether the daemon answered its most recent call. For grange-viz it
serves two things:

  GET /v1/tailnet        what the daemon reports, relayed (R5.26)
  POST /v1/tailnet/ping  one ping on demand (R5.27)

The daemon is read when someone asks, never on a timer: a read made for the
route counts for TAILNET_FRESH_SECONDS, answered or not; one read runs at a
time and requests that arrive during it share its result; the status and the
counters together get TAILNET_READ_SECONDS. The grange never pings on its
own.

`NoSidecar` stands in for the relay in plain mode (R6.9), where there is no
daemon.
"""
from __future__ import annotations

import calendar
import ipaddress
import re
import threading
import time
from typing import Callable, Optional

from .config import PING_SECONDS, TAILNET_FRESH_SECONDS, TAILNET_READ_SECONDS
from .discovery import LocalAPIError, LocalAPITimeout

LOGGED_OUT = ("NeedsLogin", "NeedsMachineAuth", "Stopped")
CONTROL_WORDS = ("control", "coordination")       # a health warning about the control server
_TIME = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$")
_METRIC = re.compile(r'^(\w+)(?:\{([^}]*)\})?\s+([0-9.eE+-]+)\s*$')
_PATHS = {"direct_ipv4": "direct", "direct_ipv6": "direct", "derp": "derp",
          "peer_relay_ipv4": "peer_relay", "peer_relay_ipv6": "peer_relay"}


def parse_time(value) -> Optional[float]:
    """Seconds since the epoch for one of the daemon's RFC 3339 times, or
    None for anything else, the zero time it uses for "never" included."""
    m = _TIME.match(value) if isinstance(value, str) else None
    if m is None or int(m.group(1)) < 1970:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups()[:6])
    seconds = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) + float(m.group(7) or 0)
    zone = m.group(8)
    if zone != "Z":
        offset = int(zone[1:3]) * 3600 + int(zone[4:6]) * 60
        seconds -= offset if zone[0] == "+" else -offset
    return seconds


def parse_metrics(text: str) -> dict:
    """{"bytes": {"direct", "derp", "peer_relay"}, "home_derp_id"} from the
    daemon's user metrics: bytes both ways, by the path they took."""
    totals = {"direct": 0, "derp": 0, "peer_relay": 0}
    home = None
    for line in text.splitlines():
        m = _METRIC.match(line.strip())
        if m is None:
            continue
        name, labels, value = m.groups()
        try:
            number = float(value)
        except ValueError:
            continue
        if name in ("tailscaled_inbound_bytes_total", "tailscaled_outbound_bytes_total"):
            path = re.search(r'path="([^"]*)"', labels or "")
            kind = _PATHS.get(path.group(1)) if path else None
            if kind is not None:
                totals[kind] += int(number)
        elif name == "tailscaled_home_derp_region_id":
            home = int(number) or None
    return {"bytes": totals, "home_derp_id": home}


def _ipv4(ips) -> Optional[str]:
    for ip in ips or ():
        try:
            if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
                return ip
        except ValueError:
            continue
    return None


def _text(value) -> str:
    return value if isinstance(value, str) else ""


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def parse_status(status: dict, tag: str, gossip_port: int) -> dict:
    """What /v1/tailnet takes from the daemon's status: the sidecar itself,
    and each device that carries the tag and has a tailnet IPv4 (the set R6.8
    discovers), in byte order of its address. Of the sidecar's own device,
    `online` is the daemon's word, or None when the status has none, and
    `tagged` is whether its tags include ours; an untagged device has no
    `Tags` at all."""
    itself = isinstance(status.get("Self"), dict)
    own = status["Self"] if itself else {}
    own_tags = own.get("Tags")
    health = status.get("Health")
    devices = []
    peers = status.get("Peer") if isinstance(status.get("Peer"), dict) else {}
    for dev in peers.values():
        if not isinstance(dev, dict):
            continue
        tags = dev.get("Tags")
        ip = _ipv4(dev.get("TailscaleIPs"))
        if ip is None or not isinstance(tags, list) or tag not in tags:
            continue
        devices.append({
            "ip": ip, "address": f"{ip}:{gossip_port}", "hostname": _text(dev.get("HostName")),
            "online": bool(dev.get("Online")), "active": bool(dev.get("Active")),
            "cur_addr": _text(dev.get("CurAddr")), "relay": _text(dev.get("Relay")),
            "peer_relay": _text(dev.get("PeerRelay")),
            "rx": _count(dev.get("RxBytes")), "tx": _count(dev.get("TxBytes")),
            "handshake": parse_time(dev.get("LastHandshake")),
        })
    devices.sort(key=lambda d: d["address"])
    return {"backend": _text(status.get("BackendState")), "version": _text(status.get("Version")),
            "health": [str(h) for h in health] if isinstance(health, list) else [],
            "online": own.get("Online") if isinstance(own.get("Online"), bool) else None,
            "tagged": (isinstance(own_tags, list) and tag in own_tags) if itself else None,
            "ip": _ipv4(own.get("TailscaleIPs")) or "", "home_derp": _text(own.get("Relay")),
            "devices": devices}


def state_of(called: bool, reachable: bool, backend: str, health: list, online: Optional[bool] = None) -> str:
    """The sidecar in one word (R5.26). `online` false is the daemon saying
    the control server does not count it as online. That comes within
    seconds of the control server going, where a health warning may not come
    at all, so either one is `no-control`."""
    if not called:
        return "unknown"
    if not reachable:
        return "no-socket"
    if backend in LOGGED_OUT:
        return "logged-out"
    if online is False or any(word in str(warning).lower() for warning in health for word in CONTROL_WORDS):
        return "no-control"
    return "ok" if backend == "Running" else "unknown"


EMPTY = {"backend": "", "version": "", "health": [], "online": None, "tagged": None, "ip": "", "home_derp": "",
         "devices": []}
NO_BYTES = {"direct": 0, "derp": 0, "peer_relay": 0}


class Relay:
    def __init__(self, api, tag: str, gossip_port: int, clock, wall: Callable[[], float] = time.time):
        self.api = api
        self.tag = tag
        self.port = gossip_port
        self.clock = clock
        self.wall = wall
        self._lock = threading.Lock()
        self._read_done = threading.Condition(self._lock)
        self._reading = False
        self._tried_at: Optional[float] = None        # when the last read for the route finished

        self._called = False
        self._reachable = False
        self._unreachable_since: Optional[float] = None
        self._state = "unknown"
        self._state_since: Optional[float] = None

        self._status: Optional[dict] = None           # parse_status() of the last status read
        self._status_at: Optional[float] = None       # monotonic
        self._status_wall: Optional[float] = None     # this grange's wall clock at that read
        self._bytes = dict(NO_BYTES)
        self._home_derp_id: Optional[int] = None
        self._pings: dict = {}                        # ip -> (answer, monotonic time)
        self._pinging = threading.Lock()

    # ------------------------------------------------- calls, and what they tell

    def _answered(self) -> None:
        with self._lock:
            self._called, self._reachable, self._unreachable_since = True, True, None
            self._restate()

    def _unanswered(self, made_at: float) -> None:
        with self._lock:
            self._called, self._reachable = True, False
            if self._unreachable_since is None:
                self._unreachable_since = made_at     # the first of this run of unanswered calls
            self._restate()

    def _restate(self) -> None:
        held = self._status or EMPTY
        state = state_of(self._called, self._reachable, held["backend"], held["health"], held["online"])
        if state != self._state:
            self._state, self._state_since = state, self.clock.monotonic()

    def status(self, timeout: Optional[float] = None) -> dict:
        """The daemon's status, for discovery (R6.8) as well as for the route:
        whoever reads it, it is kept as the most recent."""
        made_at = self.clock.monotonic()
        try:
            status = self.api.status() if timeout is None else self.api.status(timeout)
        except LocalAPIError:
            self._unanswered(made_at)
            raise
        parsed = parse_status(status, self.tag, self.port)
        with self._lock:
            self._status, self._status_at, self._status_wall = parsed, self.clock.monotonic(), self.wall()
            listed = {d["ip"] for d in parsed["devices"]}
            for ip in [ip for ip in self._pings if ip not in listed]:
                del self._pings[ip]
        self._answered()
        return status

    def whois(self, ip: str):
        """For the identity check (R5.13)."""
        made_at = self.clock.monotonic()
        try:
            who = self.api.whois(ip)
        except LocalAPIError:
            self._unanswered(made_at)
            raise
        self._answered()
        return who

    def _counters(self, timeout: float) -> None:
        made_at = self.clock.monotonic()
        try:
            metrics = parse_metrics(self.api.usermetrics(timeout))
        except LocalAPIError:
            self._unanswered(made_at)
            return
        with self._lock:
            self._bytes, self._home_derp_id = metrics["bytes"], metrics["home_derp_id"]
        self._answered()

    # ----------------------------------------------------------- GET /v1/tailnet

    def _read(self) -> None:
        """The status and then the counters, TAILNET_READ_SECONDS between
        them; the counters are left out when the status is not answered."""
        deadline = time.monotonic() + TAILNET_READ_SECONDS
        try:
            self.status(TAILNET_READ_SECONDS)
        except LocalAPIError:
            return
        left = deadline - time.monotonic()
        if left > 0:
            self._counters(left)

    def tailnet(self) -> dict:
        with self._lock:
            while self._reading:                      # share the read in flight
                self._read_done.wait()
            due = self._tried_at is None or self.clock.monotonic() - self._tried_at >= TAILNET_FRESH_SECONDS
            if due:
                self._reading = True
        if due:
            try:
                self._read()
            finally:
                with self._lock:
                    self._reading = False
                    self._tried_at = self.clock.monotonic()
                    self._read_done.notify_all()
        return self._view()

    def _view(self) -> dict:
        with self._lock:
            now = self.clock.monotonic()
            held = self._status or EMPTY
            copy_age = None if self._status_at is None else max(0.0, now - self._status_at)
            devices = []
            for dev in held["devices"]:
                handshake = dev["handshake"]
                hs_age = None
                if handshake is not None and self._status_wall is not None:
                    hs_age = round(max(0.0, self._status_wall - handshake) + copy_age, 1)
                ping = self._pings.get(dev["ip"])
                entry = {k: dev[k] for k in ("ip", "address", "hostname", "online", "active", "cur_addr",
                                             "relay", "peer_relay", "rx", "tx")}
                entry["last_handshake_age_s"] = hs_age
                entry["ping"] = None if ping is None else dict(ping[0], age_s=round(max(0.0, now - ping[1]), 1))
                devices.append(entry)
            known = self._state != "unknown" and self._state_since is not None
            down = self._called and not self._reachable and self._unreachable_since is not None
            return {
                "state": self._state,
                "state_age_s": round(max(0.0, now - self._state_since), 1) if known else None,
                "reachable": self._reachable,
                "unreachable_for_s": round(max(0.0, now - self._unreachable_since), 1) if down else None,
                "status_age_s": None if copy_age is None else round(copy_age, 1),
                "backend": held["backend"], "version": held["version"], "health": list(held["health"]),
                "online": held["online"], "tagged": held["tagged"],
                "ip": held["ip"], "home_derp": held["home_derp"], "home_derp_id": self._home_derp_id,
                "bytes": dict(self._bytes), "devices": devices,
            }

    # ------------------------------------------------------ POST /v1/tailnet/ping

    def ping(self, address: str, peer_id: Optional[str]) -> tuple:
        """(HTTP status, body) for one ping of the device at a discovered
        address. One at a time; the wait for a pong is ours to bound."""
        if not self._pinging.acquire(blocking=False):
            return 429, {"error": "one ping at a time"}
        try:
            ip = address.rpartition(":")[0] or address
            made_at = self.clock.monotonic()
            answer = {"ok": False, "latency_ms": None, "path": None, "endpoint": "",
                      "derp_region_id": None, "derp_region_code": "", "error": ""}
            try:
                pong = self.api.ping(ip, PING_SECONDS)
            except LocalAPITimeout:                   # no pong: a measurement, not an unanswered call
                answer["error"] = f"no reply within {PING_SECONDS:g} s"
            except LocalAPIError as e:
                self._unanswered(made_at)
                return 502, {"error": str(e)}
            else:
                self._answered()
                error = _text(pong.get("Err"))
                latency = pong.get("LatencySeconds")
                if error or not isinstance(latency, (int, float)) or isinstance(latency, bool):
                    answer["error"] = error or "the daemon reported no round trip"
                else:
                    region = pong.get("DERPRegionID")
                    endpoint, relay = _text(pong.get("Endpoint")), _text(pong.get("PeerRelay"))
                    answer.update(ok=True, latency_ms=round(latency * 1000, 1),
                                  path="peer_relay" if relay else "direct" if endpoint else "derp",
                                  endpoint=endpoint,
                                  derp_region_id=region if isinstance(region, int) and region else None,
                                  derp_region_code=_text(pong.get("DERPRegionCode")))
            with self._lock:
                self._pings[ip] = (dict(answer), self.clock.monotonic())
            return 200, dict({"peer": peer_id, "address": address}, **answer)
        finally:
            self._pinging.release()


class NoSidecar:
    """Plain mode (R6.9): no daemon to call."""

    def tailnet(self) -> dict:
        return {"state": "unknown", "state_age_s": None, "reachable": False, "unreachable_for_s": None,
                "status_age_s": None, "backend": "", "version": "", "health": [], "online": None, "tagged": None,
                "ip": "", "home_derp": "", "home_derp_id": None, "bytes": dict(NO_BYTES), "devices": []}

    def ping(self, address: str, peer_id: Optional[str]) -> tuple:
        return 502, {"error": "plain mode: there is no sidecar to ping from"}
