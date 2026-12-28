"""The time a caller has to send a request whole (R5.49, R9.24), on an
in-process local API on loopback, with real sockets and a real clock.

A grange has always given up on a caller that sends nothing for 40 seconds.
That bounds each read and not the request, so a caller that sent a byte now
and then held its connection for as long as it liked. From release 1.4.0 a
request to the local API is sent whole within 60 seconds, or the grange hangs
up. The times here are made short, and the two are kept apart: the limit on
the whole is longer than the limit on a silence, and the caller that trickles
never falls silent for long.

  a request sent a byte at a time       hung up on when the time for the whole has passed
  the same on a listener with no limit  still connected, which is what the limit changes
  a caller that sends nothing           hung up on after the silence, as before
  a body that trickles                  hung up on, with nothing taken and nothing counted
  a request sent whole                  answered, at once and at the last moment
  a long poll held past the limit       answered: the time is for sending, not for the answer
"""
import itertools
import socket
import threading
import time
import unittest

from grange import config, keys
from grange.api_gossip import make_handler as make_gossip_handler
from grange.api_local import LocalApp, make_handler
from grange.calls import Caller
from grange.clock import SystemClock
from grange.httpbase import JsonHandler, Server
from grange.stats import Stats

from helpers import make_store, signed_call
from keysupport import Lead, Signer, agent, needs_openssl

BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
# Far enough apart that a busy machine, which runs a test or a listener late, does not take one for the other.
WHOLE = 2.5                 # seconds for a request as a whole, where the grange has 60
SILENCE = 1.0               # seconds of nothing before a read gives up, where the grange has 40
STEP = 0.1                  # how often the trickling caller sends a byte: never silent for SILENCE


@needs_openssl
class RequestLimitTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.boss = Signer()

    def setUp(self):
        self.store = make_store("alice", SystemClock(), superuser_key=self.boss.public)
        self.stats = Stats(self.store.clock)
        self.app = LocalApp(self.store, self.stats, BUILD)
        self.port = self.listen(WHOLE)
        self.caller = Caller("default", keys.SUPERUSER)

    def listen(self, whole) -> int:
        """A listener of the local API whose handler has `whole` seconds for a
        request and SILENCE for a read; `whole` None is a listener with no
        limit on the whole, as every listener was up to release 1.3.0."""
        class Handler(make_handler(self.app)):
            request_seconds = whole
            timeout = SILENCE
        server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def connect(self, port=None) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", port or self.port), timeout=5)
        self.addCleanup(sock.close)
        return sock

    def trickle(self, sock: socket.socket, first: bytes, give_up: float, drip: bytes = b"x") -> float:
        """Send `first` at once and then `drip`, over and over, a byte every
        STEP seconds, until the grange hangs up or `give_up` seconds have
        passed. Returns the seconds it took for the grange to hang up, or
        None if it had not by then."""
        started = time.monotonic()
        sock.sendall(first)
        sock.settimeout(0.01)
        for byte in itertools.cycle(drip):
            if time.monotonic() - started > give_up:
                return None
            try:
                sock.sendall(bytes([byte]))
            except OSError:                              # the grange has closed its end
                return time.monotonic() - started
            try:
                if sock.recv(1) == b"":                  # and said nothing first
                    return time.monotonic() - started
                self.fail("the grange answered a request that was never sent whole")
            except socket.timeout:
                pass
            except OSError:
                return time.monotonic() - started
            time.sleep(STEP)

    def state(self) -> tuple:
        return (self.store.picture(), self.store.mesh_view("default")["lead_agents"], self.stats.signature_refusals,
                self.store.statements_put)

    # ------------------------------------------------------------------ the limit
    def test_the_grange_gives_a_request_60_seconds_and_gossip_is_as_it_was(self):
        """R5.49: the number, and where it holds. The local API's listeners
        have it; the gossip listener, which only devices with the grange tag
        reach, has the limit on a silence alone, as before."""
        self.assertEqual(config.REQUEST_SECONDS, 60.0)
        self.assertEqual(make_handler(self.app).request_seconds, 60.0)
        self.assertEqual(make_handler(self.app, health_unsigned=True).request_seconds, 60.0)
        self.assertEqual(make_handler(self.app).timeout, 40)
        self.assertIsNone(JsonHandler.request_seconds)
        self.assertIsNone(make_gossip_handler(None).request_seconds)

    def test_a_request_sent_a_byte_at_a_time_is_hung_up_on_when_its_time_has_passed(self):
        """R5.49, R9.24: the caller is never silent for as long as a read
        waits, and is hung up on all the same once the time for the whole has
        passed, with no answer."""
        took = self.trickle(self.connect(), b"GET /v1/agents HTTP/1.1\r\nX-Filler: ", give_up=WHOLE + 3)
        self.assertIsNotNone(took, "still connected long after the time for a whole request")
        self.assertGreaterEqual(took, WHOLE - STEP)
        self.assertLess(took, WHOLE + 1.0)

    def test_a_request_line_sent_a_byte_at_a_time_is_hung_up_on_too(self):
        """R5.49: the time is for the request line, the headers, and the body together."""
        took = self.trickle(self.connect(), b"", give_up=WHOLE + 3, drip=b"GET /v1/agents?after=" + b"1" * 4000)
        self.assertIsNotNone(took, "still connected long after the time for a whole request")
        self.assertLess(took, WHOLE + 1.0)

    def test_the_same_caller_holds_a_listener_that_has_no_such_limit(self):
        """What the limit changes: up to release 1.3.0 a caller that sent a
        byte now and then held its connection for as long as it liked (R9.24)."""
        sock = self.connect(self.listen(None))
        took = self.trickle(sock, b"GET /v1/agents HTTP/1.1\r\nX-Filler: ", give_up=WHOLE + 1.5)
        self.assertIsNone(took, "hung up on by a listener with no limit on the whole")
        sock.sendall(b"\r\n\r\n")                        # and it is still there to be answered: unsigned, so 401
        sock.settimeout(5)
        self.assertTrue(sock.recv(64).startswith(b"HTTP/1.0 401"))

    def test_a_caller_that_sends_nothing_is_hung_up_on_after_the_silence_as_before(self):
        sock = self.connect()
        started = time.monotonic()
        sock.settimeout(WHOLE + 3)
        self.assertEqual(sock.recv(1), b"")
        took = time.monotonic() - started
        self.assertGreaterEqual(took, SILENCE - 0.1)
        self.assertLess(took, WHOLE)                     # the silence ended it, before the time for the whole

    def test_a_body_that_trickles_is_hung_up_on_and_nothing_is_taken_or_counted(self):
        """R5.49: the body is part of the request. A put whose headers came
        at once and whose body does not come whole in time is hung up on. It
        is no refusal: nothing is counted, and nothing changes."""
        lead = Lead(self.boss, "alice-web")
        self.store.put_key(lead.entry)
        before = self.state()
        body = b'{"signed": ' + b" " * 400               # the length the call declares; it never all comes
        headers = self.boss.call_headers(self.caller, self.store.now_ms(), "PUT", "/v1/statement", body)
        head = "PUT /v1/statement HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        head += f"Content-Length: {len(body)}\r\n\r\n"
        took = self.trickle(self.connect(), head.encode("ascii") + b'{"signed": ', give_up=WHOLE + 3, drip=b" ")
        self.assertIsNotNone(took, "still connected long after the time for a whole request")
        self.assertLess(took, WHOLE + 1.0)
        self.assertEqual(self.state(), before)

    # ------------------------------------------------------------------ what it leaves alone
    def test_a_request_sent_whole_is_answered(self):
        """At once, and when its last byte comes a moment before the time is up."""
        status, picture, _ = signed_call(self.port, "GET", "/v1/agents", self.boss, self.caller, self.store.now_ms())
        self.assertEqual((status, picture["grange"]), (200, "alice"))
        headers = self.boss.call_headers(self.caller, self.store.now_ms(), "GET", "/v1/mesh")
        whole = ("GET /v1/mesh HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode()
        sock = self.connect()
        pause = SILENCE / 2                              # shorter than a read waits
        for piece in (whole[:30], whole[30:-1]):
            sock.sendall(piece)
            time.sleep(pause)
        self.assertLess(2 * pause, WHOLE)                # and the whole of it inside the time for a request
        sock.sendall(whole[-1:])
        sock.settimeout(5)
        self.assertTrue(sock.recv(64).startswith(b"HTTP/1.0 200"))

    def test_a_long_poll_held_past_the_limit_is_answered(self):
        """R5.49, R5.7: the time is for sending the request. Once it has
        been read, a long poll is held for as long as `wait` says, and the
        answer is written however long after the connection was made."""
        cursor = self.store.picture()["cursor"]
        started = time.monotonic()
        status, picture, _ = signed_call(self.port, "GET", f"/v1/agents?after={cursor}&wait={WHOLE * 2}",
                                         self.boss, self.caller, self.store.now_ms(), timeout=WHOLE * 2 + 5)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(time.monotonic() - started, WHOLE * 2 - 0.1)       # held past the limit
        self.assertEqual(picture["cursor"], cursor)

    def test_a_change_during_a_long_poll_is_answered_after_the_limit_too(self):
        cursor = self.store.picture()["cursor"]
        lead = Lead(self.boss, "alice-web")
        self.store.put_key(lead.entry)

        def change() -> None:
            time.sleep(WHOLE + 0.3)
            self.store.put_statement(lead.statement(self.store.now_ms() + 300_000, [agent("acme-web-pr-98")]))
        threading.Thread(target=change, daemon=True).start()
        status, picture, _ = signed_call(self.port, "GET", f"/v1/agents?after={cursor}&wait=30",
                                         self.boss, self.caller, self.store.now_ms(), timeout=WHOLE + 10)
        self.assertEqual(status, 200)
        self.assertNotEqual(picture["cursor"], cursor)
        self.assertEqual([row["lead_agent"] for row in picture["groups"][0]["lead_agents"]], ["alice-web"])


if __name__ == "__main__":
    unittest.main()
