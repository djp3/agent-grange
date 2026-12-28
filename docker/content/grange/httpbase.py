"""What the local API and the gossip endpoint share: JSON replies, bounded
body reads, and the stale-image refusal (R5.16). And the local API's own: the
encrypted port, its handshake on each connection's own thread, a connection
kept open from one call to the next (R5.50, R5.53), and the time within which
a request has to be sent whole (R5.49)."""
from __future__ import annotations

import heapq
import itertools
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import REQUEST_SECONDS
from .freshness_watch import stale_body
from .model import ValidationError, encode_json


SILENCE_SECONDS = 40              # R5.49: how long one read waits for a caller that sends nothing
IDLE_AFTER_SIGNED_SECONDS = 300   # R5.53: how long a connection that has taken a signed call waits for the next
TLS_HANDSHAKE_RECORD = 0x16       # the first byte of a TLS connection


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class Watchdog:
    """Shuts a connection that has not done what it must by a deadline. One
    thread for every connection, so that a caller holding many open does not
    make the grange start a thread for each deadline as well (R8.12). Each
    connection is shut through a duplicate of its socket, which ends a read
    blocked on it in another thread, whatever wraps the socket."""

    def __init__(self):
        self._cv = threading.Condition()
        self._heap: list = []
        self._seq = itertools.count()
        self._thread = None

    def arm(self, guard: socket.socket, seconds: float) -> list:
        alarm = [time.monotonic() + seconds, next(self._seq), guard, True]
        with self._cv:
            heapq.heappush(self._heap, alarm)
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="watchdog", daemon=True)
                self._thread.start()
            self._cv.notify()
        return alarm

    @staticmethod
    def disarm(alarm) -> None:
        if alarm is not None:
            alarm[3] = False

    def _run(self) -> None:
        while True:
            with self._cv:
                while self._heap and not self._heap[0][3]:
                    heapq.heappop(self._heap)
                if not self._heap:
                    self._cv.wait()
                    continue
                wait = self._heap[0][0] - time.monotonic()
                if wait > 0:
                    self._cv.wait(wait)
                    continue
                alarm = heapq.heappop(self._heap)
            try:
                alarm[2].shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class TlsServer(Server):
    """The local API's listener (R5.50). Accepting stays quick: the look at a
    connection's first byte and the handshake are done on the connection's
    own thread. The handshake and the first call have REQUEST_SECONDS between
    them (R5.49): one alarm is set when the connection is taken, and is the
    handler's to disarm once that call has been read. A connection that does
    not begin with a TLS handshake is closed with no answer, and nothing is
    ever answered in plain text."""

    def __init__(self, address, handler, context, watchdog: Watchdog = None):
        self.context = context
        self.watchdog = watchdog or Watchdog()
        super().__init__(address, handler)

    def finish_request(self, request, client_address):
        guard = request.dup()
        alarm = self.watchdog.arm(guard, REQUEST_SECONDS)
        try:
            try:
                request.settimeout(SILENCE_SECONDS)
                first = request.recv(1, socket.MSG_PEEK)
                if not first or first[0] != TLS_HANDSHAKE_RECORD:
                    return
                connection = self.context.wrap_socket(request, server_side=True)
            except OSError:                              # ssl.SSLError among them: refused in the handshake
                return
            connection.grange_guard, connection.grange_alarm = guard, alarm
            try:
                self.RequestHandlerClass(connection, client_address, self)
            finally:
                self.shutdown_request(connection)
        finally:
            self.watchdog.disarm(alarm)
            guard.close()

    def handle_error(self, request, client_address):
        """A connection that ends badly, as one the watchdog shuts does, is not logged."""
        if isinstance(sys.exc_info()[1], OSError):
            return
        super().handle_error(request, client_address)


class JsonHandler(BaseHTTPRequestHandler):
    server_version = "agent-grange"
    sys_version = ""
    timeout = SILENCE_SECONDS         # socket reads; the long-poll wait is not a read
    fresh_cfg = None                  # freshness.Config, set by the factory
    fresh_state = None                # FreshnessState, set by the factory
    quiet_paths = ("/health",)

    def send_json(self, code: int, body, close: bool = False, headers: dict = None) -> None:
        payload = encode_json(body) if body is not None else b""
        self.send_response(code)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if payload and self.command != "HEAD":           # the answer to a HEAD has no body
            self.wfile.write(payload)

    def send_error_json(self, code: int, message: str, close: bool = False) -> None:
        self.send_json(code, {"error": message}, close=close)

    def refuse_if_stale(self) -> bool:
        """While the image is stale every route answers 503 (R5.16, R6.18)."""
        if self.fresh_state is None:
            return False
        stale, info = self.fresh_state.snapshot()
        if stale is None:
            return False
        self.send_json(503, stale_body(self.fresh_cfg, stale, info), close=True,
                       headers={"Retry-After": "60"})
        return True

    def read_body(self, limit: int) -> bytes:
        """The declared length is checked against `limit` before anything is
        read, so no request can make the server read without bound (R9.10)."""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raise ValidationError(400, "chunked bodies are not supported; send Content-Length")
        raw = self.headers.get("Content-Length")
        if raw is None or not raw.strip().isdigit():
            raise ValidationError(400, "Content-Length is required")
        length = int(raw)
        if length > limit:
            raise ValidationError(413, f"body of {length} bytes exceeds the {limit}-byte limit")
        return self.rfile.read(length)

    def log_message(self, fmt, *args):
        # Quiet: healthchecks hit /health every few seconds and long-polls are routine.
        pass

    def log(self, msg: str) -> None:
        print(msg, file=sys.stderr, flush=True)


class KeptOpenHandler(JsonHandler):
    """A handler whose connection serves one call after another (R5.53).
    Until a call whose signature checked has been taken on it, the
    connection waits SILENCE_SECONDS for a call; after that, up to
    IDLE_AFTER_SIGNED_SECONDS. A call is sent whole within REQUEST_SECONDS
    (R5.49), as the watchdog of the listener sees to: the first counted from
    when the connection was taken, with the handshake in it, and each later
    one from its first byte, since the wait before it is not sending. A
    handler sets `signed_seen` when a call's signature checks, and calls
    `arrived()` once the whole call has been read, before the answer is
    worked out, so a long poll is never cut short."""

    protocol_version = "HTTP/1.1"
    signed_seen = False
    _alarm = None

    def setup(self) -> None:
        super().setup()
        self._alarm = getattr(self.connection, "grange_alarm", None)     # set when the connection was taken

    def handle_one_request(self):
        self.connection.settimeout(IDLE_AFTER_SIGNED_SECONDS if self.signed_seen else SILENCE_SECONDS)
        try:
            if not self.rfile.peek(1):
                self.close_connection = True
                return
        except OSError:
            self.close_connection = True
            return
        self.connection.settimeout(SILENCE_SECONDS)
        guard = getattr(self.connection, "grange_guard", None)
        if guard is not None and self._alarm is None:    # a later call: its time is its own
            self._alarm = self.server.watchdog.arm(guard, REQUEST_SECONDS)
        try:
            super().handle_one_request()
        finally:
            self.arrived()

    def arrived(self) -> None:
        Watchdog.disarm(self._alarm)
        self._alarm = None

    def send_json(self, code: int, body, close: bool = False, headers: dict = None) -> None:
        """An answer that the connection closes after says so, whatever made it close."""
        super().send_json(code, body, close=close or self.close_connection, headers=headers)
