"""The tools hold a grange to the TLS key a person confirmed (R5.52, R8.20,
R10.10): the file they keep, the first connection that asks, a changed key
refused with both hashes, and the program of R8.17, which asks nobody.

The end-to-end tests run the tools against an in-process grange whose port is
encrypted, on a host whose Python is built on OpenSSL 3.5 or later.
"""
from __future__ import annotations

import io
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from grange import httpbase

import toolsupport
from toolsupport import TOOLS, ToolCase

HERE = (TOOLS / "known_granges.py").is_file()           # the tools are not in the image (R8.16)
if HERE:
    sys.path.insert(0, str(TOOLS))
    import known_granges  # noqa: E402
    from known_granges import Holder, Unconfirmed, address_of, read_known, remember  # noqa: E402
needs_tools = unittest.skipUnless(HERE, "the tools are on the host, not in the image")

A = "sha256:" + "a" * 64
B = "sha256:" + "b" * 64


class Terminal(io.StringIO):
    """Standard input as a person at a terminal types it."""

    def isatty(self) -> bool:
        return True


@needs_tools
class AddressTest(unittest.TestCase):
    def test_an_address_is_the_host_and_the_port_as_given(self):
        self.assertEqual(address_of("https://127.0.0.1:7788"), ("127.0.0.1", 7788, "127.0.0.1:7788"))
        self.assertEqual(address_of("https://192.168.1.20:7788/"), ("192.168.1.20", 7788, "192.168.1.20:7788"))
        self.assertEqual(address_of("https://grange-b:8080"), ("grange-b", 8080, "grange-b:8080"))
        self.assertEqual(address_of("https://[::1]:7788"), ("::1", 7788, "[::1]:7788"))

    def test_plain_http_and_what_is_no_address_are_refused(self):
        with self.assertRaisesRegex(Unconfirmed, "HTTPS since release 1.5.0"):
            address_of("http://127.0.0.1:7788")
        for url in ("not a url", "https://127.0.0.1", "https://127.0.0.1:7788/v1/mesh", "https://:7788",
                    "https://127.0.0.1:99999", "https://u:p@127.0.0.1:7788", "ftp://127.0.0.1:7788"):
            with self.assertRaisesRegex(Unconfirmed, "not a grange's address", msg=url):
                address_of(url)


@needs_tools
class FileTest(unittest.TestCase):
    """R8.20: one line an address, its owner's alone."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.home, ignore_errors=True))
        self.path = self.home / ".agent-grange" / "known_granges"

    def test_kept_where_only_its_owner_can_open_it(self):
        self.assertEqual(read_known(self.path), {})
        remember(self.path, "127.0.0.1:7788", A)
        remember(self.path, "192.168.1.20:7788", B)
        self.assertEqual(self.path.read_text(), f"127.0.0.1:7788 {A}\n192.168.1.20:7788 {B}\n")
        self.assertEqual((self.path.stat().st_mode & 0o777, self.path.parent.stat().st_mode & 0o777), (0o600, 0o700))
        self.assertEqual(read_known(self.path), {"127.0.0.1:7788": A, "192.168.1.20:7788": B})

    def test_a_last_line_with_no_line_break_is_not_run_together_with_the_next(self):
        """A person adds a line by hand, as the tools tell them to, and leaves the break out."""
        remember(self.path, "127.0.0.1:7788", A)
        self.path.write_text(f"127.0.0.1:7788 {A}")
        remember(self.path, "192.168.1.20:7788", B)
        self.assertEqual(self.path.read_text(), f"127.0.0.1:7788 {A}\n192.168.1.20:7788 {B}\n")
        self.path.write_text("")
        remember(self.path, "192.168.1.20:7788", B)
        self.assertEqual(self.path.read_text(), f"192.168.1.20:7788 {B}\n")

    def test_blank_lines_and_comments_are_passed_over_and_anything_else_stops(self):
        remember(self.path, "127.0.0.1:7788", A)
        self.path.write_text(f"# Alice's, by voice on 2026-12-27\n\n127.0.0.1:7788 {A}\n")
        self.assertEqual(read_known(self.path), {"127.0.0.1:7788": A})
        for line in ("127.0.0.1:7788", f"127.0.0.1:7788 {A} more", "127.0.0.1:7788 sha256:abc", f"{A}"):
            self.path.write_text(line + "\n")
            with self.assertRaisesRegex(Unconfirmed, "line 1 of"):
                read_known(self.path)

    def test_a_file_or_a_directory_others_can_change_stops_the_tools(self):
        remember(self.path, "127.0.0.1:7788", A)
        for mode in (0o640, 0o604, 0o620, 0o602):
            self.path.chmod(mode)
            with self.assertRaisesRegex(Unconfirmed, "chmod 600"):
                read_known(self.path)
        self.path.chmod(0o600)
        self.path.parent.chmod(0o770)
        with self.assertRaisesRegex(Unconfirmed, "chmod 700"):
            read_known(self.path)
        with self.assertRaisesRegex(Unconfirmed, "chmod 700"):
            remember(self.path, "grange-b:8080", B)
        self.path.parent.chmod(0o700)


class HolderTest(FileTest):
    """R5.52, as one tool holds one address to a key."""

    def holder(self, **how) -> Holder:
        return Holder(path=self.path, **how)

    def test_a_key_confirmed_is_taken_and_asks_nobody(self):
        remember(self.path, "127.0.0.1:7788", A)
        with mock.patch.object(sys, "stdin", Terminal("")):
            self.holder().check("127.0.0.1:7788", A)
        self.assertEqual(read_known(self.path), {"127.0.0.1:7788": A})

    def test_another_key_is_refused_with_both_hashes(self):
        remember(self.path, "127.0.0.1:7788", A)
        with mock.patch.object(sys, "stdin", Terminal("yes\n")):          # and nobody is asked to take it
            with self.assertRaises(Unconfirmed) as refused:
                self.holder().check("127.0.0.1:7788", B)
        said = str(refused.exception)
        self.assertIn(A, said)
        self.assertIn(B, said)
        self.assertIn("remove the line for 127.0.0.1:7788", said)
        self.assertEqual(read_known(self.path), {"127.0.0.1:7788": A})

    def test_the_first_time_a_person_at_the_terminal_confirms_it(self):
        shown = io.StringIO()
        with mock.patch.object(sys, "stdin", Terminal("yes\n")), mock.patch.object(sys, "stderr", shown):
            self.holder().check("192.168.1.20:7788", B)
        self.assertIn(B, shown.getvalue())
        self.assertIn("make up", shown.getvalue())
        self.assertEqual(read_known(self.path), {"192.168.1.20:7788": B})

    def test_a_key_not_confirmed_is_not_kept(self):
        for typed in ("no\n", "\n", "y\n", ""):
            with mock.patch.object(sys, "stdin", Terminal(typed)), mock.patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaisesRegex(Unconfirmed, "was not confirmed, so nothing was sent"):
                    self.holder().check("192.168.1.20:7788", B)
        self.assertFalse(self.path.exists())

    def test_with_nobody_at_a_terminal_it_stops_and_says_the_hash(self):
        with mock.patch.object(sys, "stdin", io.StringIO("yes\n")):
            with self.assertRaises(Unconfirmed) as refused:
                self.holder().check("127.0.0.1:7788", A)
        said = str(refused.exception)
        self.assertIn(A, said)
        self.assertIn(f"127.0.0.1:7788 {A}", said)
        self.assertIn("at a terminal", said)
        self.assertFalse(self.path.exists())

    def test_a_program_with_no_person_there_confirms_no_key_itself(self):
        with mock.patch.object(sys, "stdin", Terminal("yes\n")):
            with self.assertRaises(Unconfirmed) as refused:
                self.holder(may_ask=False).check("127.0.0.1:7788", A)
        self.assertIn(f"--tls-key-hash {A}", str(refused.exception))
        self.assertNotIn("at a terminal", str(refused.exception))
        self.assertFalse(self.path.exists())
        remember(self.path, "127.0.0.1:7788", A)                         # one a person confirmed beforehand
        self.holder(may_ask=False).check("127.0.0.1:7788", A)

    def test_a_hash_given_is_the_one_held_to_and_nothing_is_kept(self):
        remember(self.path, "127.0.0.1:7788", B)
        self.holder(given=A).check("127.0.0.1:7788", A)
        with self.assertRaisesRegex(Unconfirmed, "--tls-key-hash says"):
            self.holder(given=A).check("127.0.0.1:7788", B)
        self.assertEqual(read_known(self.path), {"127.0.0.1:7788": B})
        with self.assertRaisesRegex(Unconfirmed, "is not a key's hash"):
            Holder(given="5be1")

    def test_the_file_is_in_the_home_directory(self):
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            self.assertEqual(known_granges.known_file(), self.path)


@unittest.skipUnless(toolsupport.READY, "the tools need the openssl command at 3.5 or later, on the host")
class ToolsTest(ToolCase):
    """The three tools, end to end, against an encrypted in-process grange."""

    def test_the_key_tool_works_with_the_key_confirmed_and_sends_nothing_to_another(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 1)])
        self.confirm(self.address, A)
        del self.calls[:]
        code, printed = self.key_tool("new-key", "bob-docs")
        self.assertStopped(code, printed)
        self.assertIn(A, printed)
        self.assertIn(self.tls_hash, printed)
        self.assertEqual(self.calls, [])                                 # not one call reached the grange
        made = sorted(self.lead_dir("bob-docs").iterdir()) if self.lead_dir("bob-docs").exists() else []
        self.assertEqual([p.name for p in made if p.suffix in (".pem", ".json")], [])    # and nothing was made

    def test_the_key_tool_with_no_key_confirmed_and_nobody_at_a_terminal_stops(self):
        self.known.unlink()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertIn(f"{self.address} {self.tls_hash}", printed)
        self.assertEqual(self.calls, [])

    def slow_to_say(self, answer: str, seconds: float) -> Terminal:
        """A person who takes `seconds` to compare the hash and type `answer`."""
        class Slow(Terminal):
            def readline(self, *args):
                time.sleep(seconds)
                return super().readline(*args)
        return Slow(answer)

    def test_however_long_a_person_takes_to_compare_the_hash_the_call_goes_out(self):
        """R5.52: the grange closes a connection that sends nothing, here
        after 0.3 seconds, and a person takes longer. The call is signed after
        they have answered, and goes out on a connection made after it."""
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", "7")[0], 0)
        self.private("alice-web").rename(self.dir / "alice-web-private.pem")
        shutil.rmtree(self.out)                                          # the grange alone knows of serial 7
        self.known.unlink()
        del self.calls[:]
        began = toolsupport.now_ms()
        with mock.patch.object(httpbase, "SILENCE_SECONDS", 0.3):
            code, printed = self.key_tool("new-key", "alice-web", stdin=self.slow_to_say("yes\n", 1.0))
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.remembered(), [("alice-web", 8)])          # the read was answered, and the serial is right
        self.assertEqual([call[:2] for call in self.calls], [("GET", "/v1/mesh?group=default"), ("PUT", "/v1/key")])
        self.assertGreaterEqual(int(self.calls[0][3]) - began, 1000)     # signed after the person had answered
        self.assertEqual(known_granges.read_known(self.known), {self.address: self.tls_hash})

    def something_else(self, answer) -> str:
        """The address, as a URL, of a listener that is no grange: `answer` is what it does with a connection."""
        listener = socket.create_server(("127.0.0.1", 0))

        def serve() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:                                          # the test is over
                    return
                try:
                    answer(conn)
                except OSError:
                    pass
                finally:
                    conn.close()
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(listener.close)
        return f"https://127.0.0.1:{listener.getsockname()[1]}"

    def test_another_https_server_at_the_address_stops_it_in_a_line(self):
        """R5.52: a certificate with no ML-DSA-44 key is no grange's, whether
        the address is new or has a key confirmed."""
        key, certificate = self.dir / "rsa.pem", self.dir / "rsa-certificate.pem"
        done = toolsupport.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-keyout",
                                   str(key), "-out", str(certificate))
        self.assertEqual(done.returncode, 0, done.stderr)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)

        def serve(conn) -> None:
            with context.wrap_socket(conn, server_side=True) as held:
                held.recv(100)
        url = self.something_else(serve)
        for confirmed in (False, True):
            if confirmed:
                self.confirm(url.removeprefix("https://"), A)
            code, printed = self.key_tool("new-key", "alice-web", url=url)
            self.assertStopped(code, printed)
            self.assertIn("no ML-DSA-44 key", printed)
            self.assertIn(url, printed)

    def test_a_port_that_takes_a_connection_and_closes_it_is_a_grange_that_does_not_answer(self):
        """R8.16: as Docker's port proxy does with no grange behind it. The
        entry is made and not put, and nothing is said of releases or OpenSSL."""
        for number, answer in enumerate((lambda conn: None, lambda conn: conn.recv(4096))):
            for confirmed in (False, True):
                url = self.something_else(answer)
                if confirmed:
                    self.confirm(url.removeprefix("https://"), A)
                agent = f"alice-{number}-{int(confirmed)}"
                code, printed = self.key_tool("new-key", agent, url=url)
                self.assertEqual(code, 1, printed)
                self.assertIn("did not answer", printed)
                self.assertNotIn("1.4.0", printed)
                self.assertEqual(self.files(agent), [f"{agent}-entry-1.json", f"{agent}-private.pem"])

    def test_a_confirmed_key_that_cannot_be_kept_or_read_stops_it_and_says_why(self):
        """R8.20: it is the file that failed, and not the grange that is silent."""
        self.known.unlink()
        self.known.parent.chmod(0o500)
        self.addCleanup(self.known.parent.chmod, 0o700)
        code, printed = self.key_tool("new-key", "alice-web", stdin=Terminal("yes\n"))
        self.assertStopped(code, printed)
        self.assertIn(f"could not be kept in {self.known}", printed)
        self.assertNotIn("did not answer", printed)
        self.known.parent.chmod(0o700)
        self.known.mkdir(mode=0o700)                                     # there, and no file to read
        self.addCleanup(self.known.rmdir)
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertIn("could not be read", printed)
        self.assertEqual((self.calls, self.lead_dir("alice-web").exists() and self.files("alice-web")), ([], []))

    def test_a_key_a_person_does_not_confirm_stops_it_with_nothing_signed(self):
        self.known.unlink()
        self.watch_openssl()
        code, printed = self.key_tool("new-key", "alice-web", stdin=Terminal("no\n"))
        self.assertStopped(code, printed)
        self.assertIn("was not confirmed", printed)
        self.assertEqual(([did for did in self.openssl_did() if did != "version"], self.calls, self.known.exists()),
                         ([], [], False))

    def test_the_key_tool_holds_the_grange_to_a_hash_given(self):
        self.known.unlink()
        self.assertEqual(self.key_tool("new-key", "alice-web", "--tls-key-hash", self.tls_hash)[0], 0)
        self.assertFalse(self.known.exists())
        code, printed = self.key_tool("new-key", "bob-docs", "--tls-key-hash", A)
        self.assertStopped(code, printed)
        self.assertEqual(self.remembered(), [("alice-web", 1)])

    def test_the_statement_program_confirms_no_key_itself(self):
        import grange_statement
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        agents = self.dir / "agents.json"
        agents.write_text("[]")
        argv = ["--lead-agent=alice-web", "--private-key", self.private("alice-web"), "--agents", agents,
                "--passphrase-from", "env:GK_LEAD", "--env-file", self.env, "--grange-url", self.url]
        self.known.unlink()
        del self.calls[:]
        code, said, errors = toolsupport.run(grange_statement.main, argv, stdin="yes\n")
        self.assertEqual(code, 1)
        self.assertIn(self.tls_hash, errors)
        self.assertNotIn("at a terminal", errors)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.known.exists())
        code, said, errors = toolsupport.run(grange_statement.main, [*argv, "--tls-key-hash", self.tls_hash])
        self.assertEqual(code, 0, said + errors)
        self.assertIn("alice-web", self.board())

    def test_the_call_program_holds_the_grange_to_its_key(self):
        import grange_call
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only")[0], 0)
        entry = self.lead_dir("alice-frolic") / "alice-frolic-entry-1.json"
        argv = ["--private-key", self.private("alice-frolic"), "--entry-file", entry, "--passphrase-from",
                "env:GK_LEAD", "--env-file", self.env, "--grange-url", self.url, "GET", "/v1/mesh"]
        code, said, errors = toolsupport.run(grange_call.main, argv)
        self.assertEqual((code, said.splitlines()[0]), (0, "200"), said + errors)
        self.assertIn(f'"tls_public_key_hash": "{self.tls_hash}"', said)
        self.confirm(self.address, B)
        del self.calls[:]
        code, said, errors = toolsupport.run(grange_call.main, argv)
        self.assertEqual(code, 1)
        self.assertIn(B, errors)
        self.assertIn(self.tls_hash, errors)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
