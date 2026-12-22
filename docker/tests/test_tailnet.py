"""The sidecar relay (R5.26, R5.27, R10.6): what /v1/tailnet says and when the
daemon is read for it, and one ping at a time. The daemon's answers are in
the shape tailscale v1.104.7 gave on 2026-12-03, with every name replaced.
What it says of its own device, `Online` and `Tags`, and what it says when the
control server has stopped, is as it gave them on 2026-12-22 against headscale
0.29.7."""
from __future__ import annotations

import json
import os
import socketserver
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from grange.clock import FakeClock
from grange.config import PING_SECONDS
from grange.discovery import LocalAPI, LocalAPIError, LocalAPITimeout, TailscaleDiscovery
from grange.tailnet import NoSidecar, Relay, parse_metrics, parse_status, parse_time, state_of

WALL = datetime(2026, 12, 3, 22, 19, 41, tzinfo=timezone.utc).timestamp()   # the grange's own clock

STATUS = {
    "Version": "1.104.7-t0123456789", "BackendState": "Running", "Health": [],
    "Self": {"HostName": "grange-djp3", "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"],
             "Relay": "headscale", "Tags": ["tag:grange"], "Online": True},
    "Peer": {
        "k1": {"HostName": "grange-alice", "TailscaleIPs": ["100.64.0.6", "fd7a:115c:a1e0::6"],
               "Tags": ["tag:grange"], "Online": True, "Active": True, "CurAddr": "192.168.1.26:41641",
               "Relay": "headscale", "PeerRelay": "", "RxBytes": 81233, "TxBytes": 86010,
               "LastHandshake": "2026-12-03T22:18:40.5Z"},
        "k2": {"HostName": "grange-frank", "TailscaleIPs": ["100.64.0.9"], "Tags": ["tag:grange"],
               "Online": False, "Active": False, "CurAddr": "", "Relay": "headscale", "PeerRelay": "",
               "RxBytes": 0, "TxBytes": 7956, "LastHandshake": "0001-01-01T00:00:00Z"},
        "k3": {"HostName": "grange-ivan", "TailscaleIPs": ["100.64.0.10"], "Tags": ["tag:grange"],
               "Online": True, "Active": True, "CurAddr": "", "Relay": "headscale", "PeerRelay": "",
               "RxBytes": 12, "TxBytes": 34, "LastHandshake": "2026-12-03T22:19:31Z"},
        "k4": {"HostName": "laptop-two", "TailscaleIPs": ["100.64.0.40"], "Online": True},
        "k5": {"HostName": "grange-v6only", "TailscaleIPs": ["fd7a:115c:a1e0::7"], "Tags": ["tag:grange"]},
    },
}

METRICS = """# TYPE tailscaled_home_derp_region_id gauge
tailscaled_home_derp_region_id 999
# TYPE tailscaled_inbound_bytes_total counter
tailscaled_inbound_bytes_total{path="derp"} 10000
tailscaled_inbound_bytes_total{path="direct_ipv4"} 900000
tailscaled_inbound_bytes_total{path="direct_ipv6"} 41056
tailscaled_inbound_bytes_total{path="peer_relay_ipv4"} 7
tailscaled_inbound_bytes_total{path="peer_relay_ipv6"} 0
tailscaled_inbound_packets_total{path="derp"} 55
tailscaled_outbound_bytes_total{path="derp"} 10211
tailscaled_outbound_bytes_total{path="direct_ipv4"} 941057
tailscaled_outbound_bytes_total{path="direct_ipv6"} 0
tailscaled_outbound_bytes_total{path="peer_relay_ipv4"} 3
tailscaled_outbound_dropped_packets_total{reason="error"} 2
"""

PONG_DIRECT = {"IP": "100.64.0.6", "NodeIP": "100.64.0.6", "NodeName": "grange-alice", "Err": "",
               "LatencySeconds": 0.0029, "Endpoint": "192.168.1.26:41641", "PeerRelay": "",
               "DERPRegionID": 0, "DERPRegionCode": ""}
PONG_DERP = {"IP": "100.64.0.10", "NodeIP": "100.64.0.10", "NodeName": "grange-ivan", "Err": "",
             "LatencySeconds": 0.1412, "Endpoint": "", "PeerRelay": "",
             "DERPRegionID": 999, "DERPRegionCode": "headscale"}


class FakeAPI:
    """Stands in for discovery.LocalAPI; the test sets what the daemon does."""

    def __init__(self):
        self.calls = []
        self.status_answer = STATUS
        self.down = False                # nothing answers
        self.pongs = {"100.64.0.6": PONG_DIRECT, "100.64.0.10": PONG_DERP}
        self.hold = None                 # an Event a call waits on, to keep it in flight

    def _call(self, what):
        self.calls.append(what)
        if self.hold is not None:
            self.hold.wait(5)
        if self.down:
            raise LocalAPIError("tailscaled LocalAPI: [Errno 111] Connection refused")

    def status(self, timeout=None):
        self._call("status")
        return self.status_answer

    def whois(self, ip):
        self._call("whois")
        return {"Node": {"Tags": ["tag:grange"]}}

    def usermetrics(self, timeout=None):
        self._call("usermetrics")
        return METRICS

    def ping(self, ip, timeout):
        self._call(f"ping {ip}")
        if ip not in self.pongs:
            raise LocalAPITimeout("no answer in time")
        return self.pongs[ip]


def make_relay():
    api, clock = FakeAPI(), FakeClock()
    wall = {"now": WALL}
    relay = Relay(api, "tag:grange", 7789, clock, wall=lambda: wall["now"])
    return relay, api, clock


def device(view, ip):
    return {d["ip"]: d for d in view["devices"]}[ip]


class ParsingTest(unittest.TestCase):
    def test_times(self):
        self.assertEqual(parse_time("2026-12-03T22:19:41Z"), WALL)
        self.assertEqual(parse_time("2026-12-03T22:19:41.123456789Z"), WALL + 0.123456789)
        self.assertEqual(parse_time("2026-12-03T14:19:41-08:00"), WALL)
        self.assertEqual(parse_time("2026-12-04T00:19:41+02:00"), WALL)
        for never in ("0001-01-01T00:00:00Z", "", None, 5, "yesterday"):
            self.assertIsNone(parse_time(never))

    def test_bytes_by_path_and_the_home_relay(self):
        self.assertEqual(parse_metrics(METRICS), {
            "bytes": {"direct": 900000 + 41056 + 941057, "derp": 10000 + 10211, "peer_relay": 10},
            "home_derp_id": 999})
        self.assertEqual(parse_metrics("garbage\n\n# only comments\n"),
                         {"bytes": {"direct": 0, "derp": 0, "peer_relay": 0}, "home_derp_id": None})

    def test_tagged_devices_with_a_tailnet_ipv4_in_byte_order(self):
        parsed = parse_status(STATUS, "tag:grange", 7789)
        self.assertEqual([d["address"] for d in parsed["devices"]],
                         ["100.64.0.10:7789", "100.64.0.6:7789", "100.64.0.9:7789"])
        self.assertEqual((parsed["backend"], parsed["version"], parsed["ip"], parsed["home_derp"]),
                         ("Running", "1.104.7-t0123456789", "100.64.0.5", "headscale"))
        alice = parsed["devices"][1]
        self.assertEqual((alice["hostname"], alice["online"], alice["active"], alice["cur_addr"], alice["rx"]),
                         ("grange-alice", True, True, "192.168.1.26:41641", 81233))
        self.assertIsNone(parsed["devices"][2]["handshake"])

    def test_a_status_of_the_wrong_shape_is_empty_not_an_error(self):
        for odd in ({}, {"Peer": [], "Self": "x", "Health": "bad"}, {"Peer": {"k": 5}}):
            self.assertEqual(parse_status(odd, "tag:grange", 7789)["devices"], [])

    def test_the_sidecar_in_one_word(self):
        self.assertEqual(state_of(False, False, "", []), "unknown")
        self.assertEqual(state_of(True, False, "Running", []), "no-socket")
        for backend in ("NeedsLogin", "NeedsMachineAuth", "Stopped"):
            self.assertEqual(state_of(True, True, backend, []), "logged-out")
        self.assertEqual(state_of(True, True, "Running", ["Unable to connect to the coordination server"]),
                         "no-control")
        self.assertEqual(state_of(True, True, "Running", ["something about DNS"]), "ok")
        self.assertEqual(state_of(True, True, "Starting", []), "unknown")

    def test_not_online_is_no_control_without_waiting_for_a_warning(self):
        """R5.26: the daemon's own word, or a health warning; either one."""
        self.assertEqual(state_of(True, True, "Running", [], online=False), "no-control")
        self.assertEqual(state_of(True, True, "Running", [], online=True), "ok")
        self.assertEqual(state_of(True, True, "Running", [], online=None), "ok")        # a status that does not say
        self.assertEqual(state_of(True, True, "Running", ["Unable to reach the control server"], online=True),
                         "no-control")
        self.assertEqual(state_of(True, True, "Starting", [], online=False), "no-control")
        for backend in ("NeedsLogin", "NeedsMachineAuth", "Stopped"):                   # these still come first
            self.assertEqual(state_of(True, True, backend, [], online=False), "logged-out")
        self.assertEqual(state_of(True, False, "Running", [], online=False), "no-socket")
        self.assertEqual(state_of(False, False, "", [], online=False), "unknown")

    def test_what_the_daemon_says_of_its_own_device(self):
        """R5.26: `online` as it gives it, and `tagged` from its tags. An untagged device has no `Tags`."""
        def own(**fields):
            parsed = parse_status(dict(STATUS, Self=dict(STATUS["Self"], **fields)), "tag:grange", 7789)
            return parsed["online"], parsed["tagged"]
        self.assertEqual(own(), (True, True))
        self.assertEqual(own(Online=False), (False, True))
        self.assertEqual(own(Tags=["tag:other"]), (True, False))
        self.assertEqual(own(Tags=["tag:other", "tag:grange"]), (True, True))
        self.assertEqual(own(Tags=None, Online="yes"), (None, False))
        untagged = {k: v for k, v in STATUS["Self"].items() if k not in ("Tags", "Online")}
        parsed = parse_status(dict(STATUS, Self=untagged), "tag:grange", 7789)
        self.assertEqual((parsed["online"], parsed["tagged"]), (None, False))
        for odd in ({}, {"Self": "x"}, {"Self": None}):                                 # no device to speak of
            parsed = parse_status(odd, "tag:grange", 7789)
            self.assertEqual((parsed["online"], parsed["tagged"]), (None, None))


class TailnetRouteTest(unittest.TestCase):
    def test_before_anything_is_read_nothing_is_claimed(self):
        relay, api, _ = make_relay()
        api.down = True
        view = relay.tailnet()
        self.assertEqual((view["state"], view["reachable"], view["status_age_s"]), ("no-socket", False, None))
        self.assertEqual((view["backend"], view["version"], view["health"], view["ip"], view["home_derp"]),
                         ("", "", [], "", ""))
        self.assertEqual((view["home_derp_id"], view["bytes"], view["devices"]),
                         (None, {"direct": 0, "derp": 0, "peer_relay": 0}, []))
        self.assertEqual((view["online"], view["tagged"]), (None, None))

    def test_the_answer(self):
        relay, _, clock = make_relay()
        view = relay.tailnet()
        self.assertEqual((view["state"], view["reachable"], view["unreachable_for_s"], view["status_age_s"]),
                         ("ok", True, None, 0.0))
        self.assertEqual((view["online"], view["tagged"]), (True, True))
        self.assertEqual((view["backend"], view["version"], view["ip"], view["home_derp"], view["home_derp_id"]),
                         ("Running", "1.104.7-t0123456789", "100.64.0.5", "headscale", 999))
        self.assertEqual(view["bytes"], {"direct": 1882113, "derp": 20211, "peer_relay": 10})
        self.assertEqual([d["address"] for d in view["devices"]],
                         ["100.64.0.10:7789", "100.64.0.6:7789", "100.64.0.9:7789"])
        alice = device(view, "100.64.0.6")
        self.assertEqual(alice, {
            "ip": "100.64.0.6", "address": "100.64.0.6:7789", "hostname": "grange-alice",
            "online": True, "active": True, "cur_addr": "192.168.1.26:41641", "relay": "headscale",
            "peer_relay": "", "rx": 81233, "tx": 86010, "last_handshake_age_s": 60.5, "ping": None})
        self.assertIsNone(device(view, "100.64.0.9")["last_handshake_age_s"])        # never
        clock.advance(1.4)
        self.assertEqual(device(relay.tailnet(), "100.64.0.6")["last_handshake_age_s"], 61.9)   # ages include the copy's

    def test_example_5_the_daemon_is_read_only_when_asked_and_at_most_every_two_seconds(self):
        relay, api, clock = make_relay()
        TailscaleDiscovery(relay, "tag:grange", 7789).peers()          # the last discovery refresh
        clock.advance(14)
        api.calls.clear()
        self.assertEqual(relay.tailnet()["status_age_s"], 0.0)         # 09:00:00: not yet read for the route
        self.assertEqual(api.calls, ["status", "usermetrics"])
        clock.advance(1.0)
        self.assertEqual(relay.tailnet()["status_age_s"], 1.0)         # 09:00:01: answered from what is held
        self.assertEqual(api.calls, ["status", "usermetrics"])
        clock.advance(1.5)
        self.assertEqual(relay.tailnet()["status_age_s"], 0.0)         # 09:00:02.5: read again
        self.assertEqual(api.calls, ["status", "usermetrics"] * 2)
        clock.advance(3600)                                            # nobody asks: nothing is read
        self.assertEqual(api.calls, ["status", "usermetrics"] * 2)

    def test_the_status_discovery_reads_counts_as_the_most_recent(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        clock.advance(1.0)
        TailscaleDiscovery(relay, "tag:grange", 7789).peers()
        clock.advance(0.5)
        self.assertEqual(relay.tailnet()["status_age_s"], 0.5)
        self.assertEqual(api.calls, ["status", "usermetrics", "status"])

    def test_example_7_the_daemon_stops_answering(self):
        relay, api, clock = make_relay()
        relay.tailnet()                                                # 09:59:59, the last read that worked
        clock.advance(2.0)
        api.down = True
        api.calls.clear()
        view = relay.tailnet()                                         # 10:00:01, the first unanswered call
        self.assertEqual(api.calls, ["status"])                        # the counters are left out
        self.assertEqual((view["reachable"], view["state"], view["unreachable_for_s"]), (False, "no-socket", 0.0))
        clock.advance(1.0)
        relay.tailnet()
        self.assertEqual(api.calls, ["status"])                        # an unanswered try counts for 2 s too
        clock.advance(13.0)
        view = relay.tailnet()                                         # 10:00:15
        self.assertEqual((view["reachable"], view["state"], view["unreachable_for_s"], view["status_age_s"]),
                         (False, "no-socket", 14.0, 16.0))
        self.assertEqual(len(view["devices"]), 3)                      # those of the last read that worked
        self.assertEqual(view["bytes"]["direct"], 1882113)
        self.assertEqual(relay.ping("100.64.0.6:7789", "alice")[0], 502)
        api.down = False
        clock.advance(2.0)
        view = relay.tailnet()
        self.assertEqual((view["reachable"], view["state"], view["unreachable_for_s"], view["state_age_s"]),
                         (True, "ok", None, 0.0))

    def test_how_long_the_state_has_held(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        clock.advance(100)
        self.assertEqual(relay.tailnet()["state_age_s"], 100.0)
        api.status_answer = dict(STATUS, Health=["Unable to reach the control server"])
        clock.advance(5)
        view = relay.tailnet()
        self.assertEqual((view["state"], view["state_age_s"], view["health"]),
                         ("no-control", 0.0, ["Unable to reach the control server"]))
        api.status_answer = dict(STATUS, BackendState="NeedsLogin")
        clock.advance(5)
        self.assertEqual(relay.tailnet()["state"], "logged-out")
        api.status_answer = dict(STATUS, Self=dict(STATUS["Self"], Online=False))       # and it is not logged out
        clock.advance(5)
        self.assertEqual(relay.tailnet()["state"], "no-control")
        api.status_answer = dict(STATUS, BackendState="Starting")
        clock.advance(5)
        view = relay.tailnet()
        self.assertEqual((view["state"], view["state_age_s"], view["reachable"]), ("unknown", None, True))

    def test_the_example_of_the_control_server_stopping(self):
        """R5.26: the daemon stays up and says it is not online. Nothing else in its status changes."""
        relay, api, clock = make_relay()
        relay.tailnet()
        clock.advance(600)
        api.status_answer = dict(STATUS, Self=dict(STATUS["Self"], Online=False))
        view = relay.tailnet()
        self.assertEqual((view["state"], view["state_age_s"], view["online"], view["tagged"]),
                         ("no-control", 0.0, False, True))
        self.assertEqual((view["reachable"], view["backend"], view["health"]), (True, "Running", []))
        self.assertEqual(len(view["devices"]), 3)
        clock.advance(45)
        self.assertEqual(relay.tailnet()["state_age_s"], 45.0)
        api.status_answer = STATUS                                                      # and it comes back
        clock.advance(5)
        view = relay.tailnet()
        self.assertEqual((view["state"], view["state_age_s"], view["online"]), ("ok", 0.0, True))

    def test_a_sidecar_that_joined_without_the_tag(self):
        """R5.26: on the tailnet and running, and `tagged` says what is wrong."""
        relay, api, _ = make_relay()
        api.status_answer = dict(STATUS, Self={k: v for k, v in STATUS["Self"].items() if k != "Tags"})
        view = relay.tailnet()
        self.assertEqual((view["state"], view["online"], view["tagged"]), ("ok", True, False))

    def test_the_daemon_silent_keeps_what_it_last_said_of_itself(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        api.down = True
        clock.advance(3)
        view = relay.tailnet()
        self.assertEqual((view["state"], view["online"], view["tagged"]), ("no-socket", True, True))

    def test_any_call_tells_whether_the_daemon_answers(self):
        relay, api, clock = make_relay()
        relay.whois("100.64.0.6")                                      # the identity check
        self.assertTrue(relay._reachable)
        api.down = True
        clock.advance(3)
        with self.assertRaises(LocalAPIError):
            relay.whois("100.64.0.6")
        clock.advance(4)
        with self.assertRaises(LocalAPIError):
            relay.status()                                             # discovery's read
        clock.advance(1)
        api.calls.clear()
        view = relay._view()
        self.assertEqual((view["reachable"], view["state"], view["unreachable_for_s"]), (False, "no-socket", 5.0))

    def test_one_read_at_a_time_and_requests_during_it_share_its_result(self):
        relay, api, _ = make_relay()
        api.hold = threading.Event()
        views = []
        threads = [threading.Thread(target=lambda: views.append(relay.tailnet())) for _ in range(4)]
        for t in threads:
            t.start()
        deadline = time.monotonic() + 2
        while not api.calls and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.05)                                               # the other three are waiting on the read
        api.hold.set()
        for t in threads:
            t.join(5)
        self.assertEqual(api.calls, ["status", "usermetrics"])
        self.assertEqual([v["state"] for v in views], ["ok"] * 4)


class PingTest(unittest.TestCase):
    def test_a_pong_straight_from_the_device(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        status, body = relay.ping("100.64.0.6:7789", "alice")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"peer": "alice", "address": "100.64.0.6:7789", "ok": True, "latency_ms": 2.9,
                                "path": "direct", "endpoint": "192.168.1.26:41641",
                                "derp_region_id": None, "derp_region_code": "", "error": ""})
        clock.advance(3.0)
        ping = device(relay.tailnet(), "100.64.0.6")["ping"]                    # example 6: age_s 3.0
        self.assertEqual(ping, {"ok": True, "latency_ms": 2.9, "path": "direct",
                                "endpoint": "192.168.1.26:41641", "derp_region_id": None,
                                "derp_region_code": "", "error": "", "age_s": 3.0})

    def test_a_pong_through_a_relay_server_and_through_a_peer(self):
        relay, api, _ = make_relay()
        body = relay.ping("100.64.0.10:7789", None)[1]
        self.assertEqual((body["peer"], body["ok"], body["latency_ms"], body["path"], body["endpoint"]),
                         (None, True, 141.2, "derp", ""))
        self.assertEqual((body["derp_region_id"], body["derp_region_code"]), (999, "headscale"))
        api.pongs["100.64.0.10"] = dict(PONG_DERP, Endpoint="198.51.100.7:41641", PeerRelay="198.51.100.9:40000:vni:7",
                                        DERPRegionID=0, DERPRegionCode="")
        self.assertEqual(relay.ping("100.64.0.10:7789", "ivan")[1]["path"], "peer_relay")

    def test_no_pong_is_a_measurement_and_says_nothing_about_the_daemon(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        del api.pongs["100.64.0.10"]
        status, body = relay.ping("100.64.0.10:7789", "ivan")
        self.assertEqual(status, 200)
        self.assertEqual((body["ok"], body["latency_ms"], body["path"], body["error"]),
                         (False, None, None, f"no reply within {PING_SECONDS:g} s"))
        clock.advance(2)
        view = relay.tailnet()
        self.assertEqual((view["reachable"], view["state"]), (True, "ok"))
        self.assertEqual(device(view, "100.64.0.10")["ping"]["ok"], False)

    def test_an_error_from_the_daemon_is_an_unanswered_measurement(self):
        relay, api, _ = make_relay()
        api.pongs["100.64.0.6"] = {"Err": "no matching peer", "LatencySeconds": 0}
        body = relay.ping("100.64.0.6:7789", "alice")[1]
        self.assertEqual((body["ok"], body["error"]), (False, "no matching peer"))

    def test_one_ping_at_a_time(self):
        relay, api, _ = make_relay()
        api.hold = threading.Event()
        first = []
        t = threading.Thread(target=lambda: first.append(relay.ping("100.64.0.6:7789", "alice")))
        t.start()
        deadline = time.monotonic() + 2
        while not api.calls and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(relay.ping("100.64.0.10:7789", "ivan"), (429, {"error": "one ping at a time"}))
        api.hold.set()
        t.join(5)
        self.assertEqual(first[0][0], 200)
        api.hold = None
        self.assertEqual(relay.ping("100.64.0.10:7789", "ivan")[0], 200)        # and free again afterwards

    def test_the_daemon_gone_is_502(self):
        relay, api, _ = make_relay()
        api.down = True
        status, body = relay.ping("100.64.0.6:7789", "alice")
        self.assertEqual(status, 502)
        self.assertIn("Connection refused", body["error"])
        self.assertFalse(relay._reachable)

    def test_a_ping_is_forgotten_with_its_device(self):
        relay, api, clock = make_relay()
        relay.tailnet()
        relay.ping("100.64.0.6:7789", "alice")
        api.status_answer = dict(STATUS, Peer={k: v for k, v in STATUS["Peer"].items() if k != "k1"})
        clock.advance(2)
        relay.tailnet()
        self.assertEqual(relay._pings, {})

    def test_the_grange_never_pings_on_its_own(self):
        relay, api, clock = make_relay()
        for _ in range(50):
            relay.tailnet()
            TailscaleDiscovery(relay, "tag:grange", 7789).peers()
            relay.whois("100.64.0.6")
            clock.advance(2)
        self.assertFalse([c for c in api.calls if c.startswith("ping")])


class PlainModeTest(unittest.TestCase):
    def test_no_sidecar(self):
        none = NoSidecar()
        view = none.tailnet()
        self.assertEqual((view["state"], view["state_age_s"], view["reachable"], view["status_age_s"]),
                         ("unknown", None, False, None))
        self.assertEqual((view["devices"], view["health"], view["home_derp_id"]), ([], [], None))
        self.assertEqual((view["online"], view["tagged"]), (None, None))
        self.assertEqual(none.ping("b:7789", None)[0], 502)

    def test_the_two_answers_have_the_same_fields(self):
        relay, _, _ = make_relay()
        self.assertEqual(set(NoSidecar().tailnet()), set(relay.tailnet()))


class Daemon(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class RealSocketTest(unittest.TestCase):
    """The client's own calls, against a daemon on a Unix socket."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "tailscaled.sock")
        seen = self.seen = []

        class Handler(BaseHTTPRequestHandler):
            def _send(self, code, body):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                seen.append(("GET", self.path))
                if urlsplit(self.path).path == "/localapi/v0/usermetrics":
                    return self._send(200, METRICS.encode())
                self._send(404, b"")

            def do_POST(self):
                seen.append(("POST", self.path))
                ip = parse_qs(urlsplit(self.path).query).get("ip", [""])[0]
                if ip == "100.64.0.9":
                    time.sleep(1.0)                        # no pong: the daemon keeps waiting
                    return
                if ip == "100.64.0.99":
                    return self._send(500, b"oops")
                self._send(200, json.dumps(PONG_DIRECT).encode())

            def log_message(self, *a):
                pass

            def address_string(self):
                return "unix"

        self.server = Daemon(self.path, Handler)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.api = LocalAPI(self.path)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.unlink(self.path)

    def test_counters_and_ping(self):
        self.assertEqual(parse_metrics(self.api.usermetrics(1.0))["home_derp_id"], 999)
        self.assertEqual(self.api.ping("100.64.0.6", 1.0)["LatencySeconds"], 0.0029)
        self.assertEqual(self.seen[-1], ("POST", "/localapi/v0/ping?ip=100.64.0.6&type=disco"))

    def test_a_ping_with_no_pong_stops_at_the_time_allowed(self):
        started = time.monotonic()
        with self.assertRaises(LocalAPITimeout):
            self.api.ping("100.64.0.9", 0.2)
        self.assertLess(time.monotonic() - started, 0.8)

    def test_an_error_status_and_a_missing_socket_are_not_timeouts(self):
        with self.assertRaises(LocalAPIError) as caught:
            self.api.ping("100.64.0.99", 1.0)
        self.assertNotIsInstance(caught.exception, LocalAPITimeout)
        with self.assertRaises(LocalAPIError) as caught:
            LocalAPI(os.path.join(self.dir, "absent.sock")).usermetrics(1.0)
        self.assertNotIsInstance(caught.exception, LocalAPITimeout)


if __name__ == "__main__":
    unittest.main()
