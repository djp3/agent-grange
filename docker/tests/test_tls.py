"""The encrypted port (R3.15, R5.50 to R5.53, R10.10): the TLS key and the
certificate made from it, what the port takes and refuses, and a connection
kept open from one call to the next.

These run where Python is 3.15 or later on OpenSSL 3.5 or later, as in the
image (R8.2), and need the `openssl` command to make the key. Elsewhere they
are skipped.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from grange import httpbase, tls
from grange.api_local import LocalApp, make_handler
from grange.clock import SystemClock
from grange.httpbase import TlsServer
from grange.stats import Stats
from helpers import make_store
from keysupport import Reader, Signer, needs_openssl

BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
NO_BODY = {"Content-Length": "0"}    # a refused call that says it has no body leaves the connection open


def tls_here() -> bool:
    if shutil.which("openssl") is None:
        return False
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if not hasattr(context, "set_groups") or not hasattr(context, "set_server_sigalgs"):
        return False
    try:
        context.set_groups(tls.GROUP)
        context.set_server_sigalgs(tls.SIGALG)
    except (ssl.SSLError, ValueError):
        return False
    return True


needs_tls = unittest.skipUnless(tls_here(), "no Python 3.15 on OpenSSL 3.5 here to serve the encrypted port")


def openssl(*args: str) -> bytes:
    done = subprocess.run(["openssl", *args], capture_output=True, check=True)
    return done.stdout


class Directory(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="grange-tls-test-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.dir.chmod(0o700)


class HashTest(unittest.TestCase):
    """R5.51: the hash is the SHA-256 of the key's 1312 bytes, as R5.34 writes one."""

    def test_the_head_of_an_ml_dsa_44_key_and_its_hash(self):
        raw = bytes(range(256)) * 5 + bytes(32)
        self.assertEqual(len(raw), tls.KEY_BYTES)
        self.assertEqual(tls.raw_key(tls.SPKI_HEAD + raw), raw)
        hashed = tls.key_hash(raw)
        self.assertEqual((hashed[:7], len(hashed)), ("sha256:", 71))
        for spki in (tls.SPKI_HEAD + raw[:-1], tls.SPKI_HEAD[:-1] + b"\x01" + raw, b"", raw):
            self.assertIsNone(tls.raw_key(spki))

    def test_what_is_no_certificate_carries_no_key(self):
        for der in (None, b"", b"\x30", b"\x30\x03\x02\x01\x01", b"\x31\x00", bytes(100), b"\x30\x84\xff\xff\xff\xff"):
            self.assertIsNone(tls.hash_of_certificate(der))


@needs_tls
class KeyTest(Directory):
    """R5.51: made at the first start, the same one at the next, kept where
    only the grange can read it, and refused when it is not as it was made."""

    def test_a_key_is_made_once_and_the_same_one_used_after(self):
        private, first, made = tls.load_key(self.dir)
        self.assertTrue(made)
        self.assertEqual(private, self.dir / tls.PRIVATE_KEY_NAME)
        self.assertEqual(private.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), [tls.PRIVATE_KEY_NAME, tls.PUBLIC_KEY_NAME])
        again, second, made = tls.load_key(self.dir)
        self.assertEqual((again, second, made), (private, first, False))
        self.assertEqual(tls.public_key_hash(self.dir), first)
        public = openssl("pkey", "-in", str(private), "-pubout", "-outform", "DER")
        self.assertEqual(first, tls.key_hash(public[len(tls.SPKI_HEAD):]))

    def test_a_new_key_has_a_new_hash(self):
        """What `make new-tls-key` does (tls_key.py new)."""
        _, first, _ = tls.load_key(self.dir)
        tls.make_key(self.dir)
        _, second, made = tls.load_key(self.dir)
        self.assertNotEqual(first, second)
        self.assertFalse(made)
        self.assertEqual(tls.public_key_hash(self.dir), second)

    def test_a_key_others_can_read_is_refused(self):
        private, _, _ = tls.load_key(self.dir)
        private.chmod(0o644)
        with self.assertRaisesRegex(tls.TlsError, "read by others"):
            tls.load_key(self.dir)

    def test_halves_that_do_not_belong_together_are_refused(self):
        tls.load_key(self.dir)
        other = Path(tempfile.mkdtemp(dir=self.dir))
        tls.make_key(other)
        shutil.copy(other / tls.PUBLIC_KEY_NAME, self.dir / tls.PUBLIC_KEY_NAME)
        with self.assertRaisesRegex(tls.TlsError, "not the public half"):
            tls.load_key(self.dir)
        (self.dir / tls.PUBLIC_KEY_NAME).unlink()
        with self.assertRaisesRegex(tls.TlsError, "not the public half"):
            tls.load_key(self.dir)

    def test_a_key_of_another_kind_is_refused(self):
        openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.dir / tls.PRIVATE_KEY_NAME))
        (self.dir / tls.PRIVATE_KEY_NAME).chmod(0o600)
        with self.assertRaisesRegex(tls.TlsError, "not an ML-DSA-44 key"):
            tls.load_key(self.dir)

    def test_a_directory_it_cannot_write_to_is_refused(self):
        with self.assertRaisesRegex(tls.TlsError, "volume grange-tls"):
            tls.load_key(self.dir / "not-there")
        if os.getuid() != 0:                         # root writes anywhere
            self.dir.chmod(0o500)
            self.addCleanup(self.dir.chmod, 0o700)
            with self.assertRaisesRegex(tls.TlsError, "volume grange-tls"):
                tls.load_key(self.dir)

    def test_the_certificate_carries_the_key_and_names_the_grange(self):
        private, hashed, _ = tls.load_key(self.dir)
        pem = tls.make_certificate(private, "alice")
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        self.assertEqual(tls.hash_of_certificate(der), hashed)
        shown = subprocess.run(["openssl", "x509", "-noout", "-subject"], input=pem, capture_output=True,
                               check=True).stdout.decode()
        self.assertIn("CN=alice", shown.replace(" ", ""))

    def test_a_certificate_with_another_kind_of_key_carries_no_hash(self):
        key = self.dir / "ec.pem"
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key))
        pem = openssl("x509", "-new", "-key", str(key), "-subj", "/CN=other", "-days", "1")
        self.assertIsNone(tls.hash_of_certificate(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))))


def client(groups: str = None, maximum=None, server_sigalgs: str = None) -> ssl.SSLContext:
    context = tls.client_context()
    if groups is not None:
        context.set_groups(groups)
    if maximum is not None:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = maximum
    if server_sigalgs is not None:
        context.set_server_sigalgs(server_sigalgs)
    return context


@needs_tls
@needs_openssl
class PortTest(Directory):
    """R5.50, R5.53, against the local API's own handler behind TlsServer."""

    def setUp(self):
        super().setUp()
        self.held = tls.setup(self.dir, "alice")
        self.boss = Signer()
        self.store = make_store("alice", SystemClock(), groups=(("default", self.boss.public),))
        self.reader = Reader(self.boss, "alice-frolic")
        self.store.put_key(self.reader.entry)
        self.app = LocalApp(self.store, Stats(self.store.clock), BUILD,
                            tls_public_key_hash=self.held.public_key_hash)
        self.server = TlsServer(("127.0.0.1", 0), make_handler(self.app), self.held.context)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def connection(self) -> tls.HeldConnection:
        conn = tls.HeldConnection("127.0.0.1", self.port, tls.held_to(self.held.public_key_hash), timeout=10)
        self.addCleanup(conn.close)
        return conn

    def signed(self, target: str = "/v1/mesh") -> dict:
        return self.reader.call_headers(self.store.now_ms(), "GET", target)

    def get(self, conn, target: str = "/v1/mesh", headers: dict = None) -> tuple:
        conn.request("GET", target, headers=self.signed(target) if headers is None else headers)
        answer = conn.getresponse()
        data = answer.read()
        return answer.status, (json.loads(data) if data else None)

    def handshake(self, context: ssl.SSLContext):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            with context.wrap_socket(raw) as conn:
                return conn.version(), conn.group(), conn.server_sigalg(), conn.getpeercert(binary_form=True)
        finally:
            raw.close()

    def closed_without_a_byte(self, raw: socket.socket, within: float) -> float:
        """Seconds until the grange closed `raw`; fails if it sent anything first."""
        start = time.monotonic()
        raw.settimeout(within)
        try:
            got = raw.recv(100)
        except ConnectionResetError:
            got = b""
        self.assertEqual(got, b"")
        return time.monotonic() - start

    # ------------------------------------------------------------------ R5.50
    def test_the_hybrid_exchange_tls_1_3_and_the_grange_s_own_key(self):
        version, group, sigalg, der = self.handshake(client())
        self.assertEqual((version, group, sigalg), ("TLSv1.3", "X25519MLKEM768", "mldsa44"))
        self.assertEqual(tls.hash_of_certificate(der), self.held.public_key_hash)
        self.assertEqual(tls.hash_of_certificate(der), tls.public_key_hash(self.dir))

    def test_a_client_that_cannot_make_the_exchange_or_check_the_key_is_refused_in_the_handshake(self):
        for context in (client(groups="X25519"), client(groups="X25519:secp256r1:SecP256r1MLKEM768"),
                        client(maximum=ssl.TLSVersion.TLSv1_2),
                        client(server_sigalgs="ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ed25519")):
            with self.assertRaises(ssl.SSLError):
                self.handshake(context)
        self.assertEqual(self.handshake(client())[0], "TLSv1.3")        # and the grange still serves

    def test_plain_http_is_closed_with_no_answer(self):
        for request in (b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n", b"\x15\x03\x03\x00\x02\x02\x28", b"\x00"):
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
                raw.sendall(request)
                self.closed_without_a_byte(raw, 5)

    def test_no_session_ticket_so_every_connection_proves_the_key(self):
        self.assertEqual(self.held.context.num_tickets, 0)

    def test_the_mesh_gives_the_hash_of_the_key_the_certificate_carries(self):
        conn = self.connection()
        status, mesh = self.get(conn)
        self.assertEqual(status, 200)
        self.assertEqual(mesh["tls_public_key_hash"], conn.shown_hash)
        self.assertEqual(mesh["tls_public_key_hash"], self.held.public_key_hash)

    def test_a_caller_held_to_another_key_sends_nothing(self):
        other = "sha256:" + "0" * 64
        conn = tls.HeldConnection("127.0.0.1", self.port, tls.held_to(other), timeout=10)
        before = self.app.stats.signature_refusals
        with self.assertRaises(tls.KeyRefused) as refused:
            conn.request("GET", "/v1/mesh", headers={})
        self.assertEqual((refused.exception.shown, refused.exception.expected), (self.held.public_key_hash, other))
        self.assertIsNone(conn.sock)
        self.assertEqual(self.app.stats.signature_refusals, before)              # no call reached the grange

    # ------------------------------------------------------------------ R5.53
    def test_calls_follow_one_another_on_one_connection_each_checked_on_its_own(self):
        conn = self.connection()
        self.assertEqual(self.get(conn)[0], 200)
        sock = conn.sock
        self.assertEqual(self.get(conn, "/v1/agents")[0], 200)
        self.assertEqual(self.get(conn, "/version")[0], 200)
        self.assertIs(conn.sock, sock)                                           # no handshake made again
        self.assertEqual(self.get(conn, headers=NO_BODY)[0], 401)                # unsigned after signed
        again = dict(self.signed(), **NO_BODY)
        again["Grange-Signature"] = self.signed("/version")["Grange-Signature"]
        self.assertEqual(self.get(conn, headers=again)[0], 401)
        self.assertEqual(self.get(conn)[0], 200)
        self.assertIs(conn.sock, sock)

    def test_a_connection_with_no_signed_call_waits_the_shorter_time(self):
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.4), \
                mock.patch.object(httpbase, "IDLE_AFTER_SIGNED_SECONDS", 1.5):
            conn = self.connection()
            conn.connect()                                                       # a handshake, and no call
            took = self.closed_without_a_byte(conn.sock, 5)
            self.assertLess(took, 1.2)
            conn = self.connection()
            self.assertEqual(self.get(conn, headers=NO_BODY)[0], 401)            # a call that did not check
            self.assertIsNotNone(conn.sock)
            took = self.closed_without_a_byte(conn.sock, 5)
            self.assertLess(took, 1.2)

    def test_a_connection_that_took_a_signed_call_waits_the_longer_time_and_no_more(self):
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.4), \
                mock.patch.object(httpbase, "IDLE_AFTER_SIGNED_SECONDS", 1.5):
            conn = self.connection()
            self.assertEqual(self.get(conn)[0], 200)
            sock = conn.sock
            time.sleep(0.8)                                                      # past the shorter time
            self.assertEqual(self.get(conn)[0], 200)
            self.assertIs(conn.sock, sock)
            took = self.closed_without_a_byte(conn.sock, 5)
            self.assertGreater(took, 1.2)
            self.assertLess(took, 3.0)

    def test_a_handshake_that_does_not_finish_is_closed(self):
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.4):
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
                raw.sendall(b"\x16\x03\x01")                                     # the start of a record, and no more
                took = self.closed_without_a_byte(raw, 5)
                self.assertLess(took, 1.5)

    def test_a_call_begun_and_not_finished_is_closed_even_after_a_signed_call(self):
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.4), \
                mock.patch.object(httpbase, "IDLE_AFTER_SIGNED_SECONDS", 30):
            conn = self.connection()
            self.assertEqual(self.get(conn)[0], 200)
            start = time.monotonic()
            conn.sock.sendall(b"GET /v1/mesh HTTP/1.1\r\nHost: x\r\n")            # and the headers never end
            conn.sock.settimeout(5)
            try:
                got = conn.sock.recv(100)
            except (ConnectionResetError, ssl.SSLError):
                got = b""
            self.assertEqual(got, b"")
            self.assertLess(time.monotonic() - start, 1.5)

    def test_a_long_poll_is_a_call_for_as_long_as_it_is_held(self):
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.3), \
                mock.patch.object(httpbase, "REQUEST_SECONDS", 0.6):
            conn = self.connection()
            cursor = self.store.picture("default")["cursor"]
            target = f"/v1/agents?after={cursor}&wait=1.5"
            start = time.monotonic()
            status, _ = self.get(conn, target)
            self.assertEqual(status, 200)
            self.assertGreater(time.monotonic() - start, 1.2)

    def test_a_chunked_body_closes_the_connection_after_its_answer(self):
        conn = self.connection()
        conn.putrequest("GET", "/v1/mesh")
        for name, value in self.signed().items():
            conn.putheader(name, value)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        conn.send(b"5\r\nhello\r\n0\r\n\r\n")
        answer = conn.getresponse()
        answer.read()
        self.assertTrue(answer.will_close)


MAKEFILE = Path(__file__).resolve().parent.parent / "Makefile"           # not in the image


@unittest.skipUnless(MAKEFILE.is_file() and shutil.which("make"), "the Makefile and `make` are on the host")
class NewTlsKeyTargetTest(unittest.TestCase):
    """R5.51: `make new-tls-key` is what a grange that refuses its key at start
    says to run, so it asks nothing of the grange's own container, which is
    then not running. `make -n` prints the commands and runs none of them."""

    def commands(self, **env) -> list:
        given = {name: value for name, value in os.environ.items() if name != "COMPOSE_PROJECT_NAME"}
        done = subprocess.run(["make", "-n", "-C", str(MAKEFILE.parent), "new-tls-key", "GITHUB_TOKEN=unused"],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, check=True,
                              env=dict(given, GIT_OPTIONAL_LOCKS="0", **env))
        return done.stdout.splitlines()

    def test_the_key_is_made_in_a_container_of_its_own_with_the_granges_volume(self):
        for env, volume in (({}, "agent-grange_grange-tls"), ({"COMPOSE_PROJECT_NAME": "lab"}, "lab_grange-tls")):
            lines = self.commands(**env)
            made = [n for n, line in enumerate(lines) if "tls_key.py new" in line]
            self.assertEqual(len(made), 1, lines)
            self.assertIn("docker compose run --rm --no-deps", lines[made[0]])
            self.assertIn(f"-v {volume}:/var/lib/grange-tls", lines[made[0]])
            self.assertFalse([line for line in lines[:made[0] + 1] if "compose exec" in line], lines)
            started = [n for n, line in enumerate(lines) if line.startswith("docker compose up -d --wait")]
            self.assertTrue(started and started[0] > made[0], lines)     # and the grange starts with it


@needs_tls
class ServerContextTest(Directory):
    def test_without_the_ssl_of_python_3_15_the_grange_refuses_to_start(self):
        private, _, _ = tls.load_key(self.dir)
        certificate = tls.make_certificate(private, "alice")
        with mock.patch("grange.tls.hasattr", lambda obj, name: name != "set_groups", create=True):
            with self.assertRaisesRegex(tls.TlsError, "3.15"):
                tls.server_context(private, certificate)

    def test_setup_gives_the_hash_and_whether_it_made_the_key(self):
        first = tls.setup(self.dir, "alice")
        second = tls.setup(self.dir, "alice")
        self.assertEqual((first.made, second.made), (True, False))
        self.assertEqual(first.public_key_hash, second.public_key_hash)


if __name__ == "__main__":
    unittest.main()
