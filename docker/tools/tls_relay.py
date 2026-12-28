#!/usr/bin/env python3
"""A relay for the test drivers (R10.10), run in a container of the image
under test.

A grange's port is encrypted, with X25519MLKEM768 and an ML-DSA-44 key
(R5.50), and a host's TLS library may have neither, as CI's OpenSSL 3.0 has
neither. So a driver sends its calls in plain HTTP to this relay, on a port of
the host's loopback, and the relay sends each one on, byte for byte, to its
grange over the encrypted port, holding the grange to the key its log gives
(R5.52). The answer comes back the same way. The relay changes nothing a call
is signed over: the method, the request target as it was written, the body,
and the headers.

  RELAY_ROUTES       JSON: the port the relay listens on -> the grange's address, as
                     {"17881": "grange-a:8080"}
  RELAY_ADMIN_PORT   where the driver says which key each grange is held to:
                     PUT /pins {"grange-a:8080": "sha256:..."}; GET /pins

A grange the relay holds to no key, or one that shows another key, or does
not answer, gets the driver's connection closed with no answer, as a grange
that does not answer would. Connections to a grange are kept open and used
again from one call to the next (R5.53).
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, "/app")
from grange import tls  # noqa: E402

HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade"}
PINS: dict = {}
SHOWN: dict = {}
LOCK = threading.Lock()
POOLS: dict = {}                       # grange address -> [idle HeldConnection]


def log(msg: str) -> None:
    print(f"relay: {msg}", file=sys.stderr, flush=True)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


def take(address: str):
    """(an idle connection to the grange, or a new one held to its pin, whether it is kept from before)."""
    with LOCK:
        pool = POOLS.setdefault(address, [])
        if pool:
            return pool.pop(), True
        pin = PINS.get(address)
    if pin is None:
        raise tls.KeyRefused(f"no TLS key to hold {address} to")
    host, _, port = address.rpartition(":")

    def check(shown: str) -> None:
        SHOWN[address] = shown
        tls.held_to(pin)(shown)
    return tls.HeldConnection(host, int(port), check, timeout=60), False


def give_back(address: str, conn) -> None:
    with LOCK:
        POOLS.setdefault(address, []).append(conn)


def relay_handler(address: str):
    class Relay(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def __getattr__(self, name: str):
            if name.startswith("do_"):
                return self.relay
            raise AttributeError(name)

        def relay(self) -> None:
            words = self.raw_requestline.split()
            target = words[1].decode("iso-8859-1") if len(words) >= 2 else self.path
            length = self.headers.get("Content-Length")
            body = self.rfile.read(int(length)) if length and length.strip().isdigit() else None
            headers = [(k, v) for k, v in self.headers.items() if k.lower() not in HOP]
            for attempt in (1, 2):
                try:
                    conn, kept = take(address)
                except tls.KeyRefused as e:
                    log(str(e))
                    self.close_connection = True
                    return
                try:
                    conn.putrequest(self.command, target, skip_host=True, skip_accept_encoding=True)
                    for name, value in headers:
                        conn.putheader(name, value)
                    conn.endheaders(body)
                    answer = conn.getresponse()
                    data = answer.read()
                except tls.KeyRefused as e:
                    conn.close()
                    log(f"{address}: {e}")
                    self.close_connection = True
                    return
                except (OSError, http.client.HTTPException) as e:
                    conn.close()
                    if kept and attempt == 1:
                        continue                 # the grange closed a kept connection: once more on a new one
                    log(f"{address}: {type(e).__name__}: {e}")
                    self.close_connection = True
                    return
                break
            if answer.will_close:
                conn.close()
            else:
                give_back(address, conn)
            self.send_response(answer.status, answer.reason)
            for name, value in answer.getheaders():
                if name.lower() not in HOP and name.lower() != "content-length":
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            if answer.will_close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
    return Relay


class Admin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def answer(self, code: int, body) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with LOCK:
            self.answer(200, {"pins": PINS, "shown": SHOWN})

    def do_PUT(self):
        try:
            given = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            assert isinstance(given, dict) and all(isinstance(v, str) for v in given.values())
        except (ValueError, AssertionError):
            return self.answer(400, {"error": "a JSON object of address -> hash"})
        with LOCK:
            for address, pin in given.items():
                if PINS.get(address) != pin:
                    for conn in POOLS.pop(address, []):
                        conn.close()
                PINS[address] = pin
        self.answer(200, {"pins": PINS})


def main() -> None:
    routes = json.loads(os.environ["RELAY_ROUTES"])
    servers = [Server(("0.0.0.0", int(port)), relay_handler(address)) for port, address in routes.items()]
    servers.append(Server(("0.0.0.0", int(os.environ.get("RELAY_ADMIN_PORT", "17880"))), Admin))
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    log(f"relaying {routes}")
    threading.Event().wait()


if __name__ == "__main__":
    main()
