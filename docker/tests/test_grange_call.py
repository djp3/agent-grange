"""The program that signs a call and sends it (R8.19, R10.9): `tools/grange_call.py`.

These run where the program is used: on a host with the `openssl` command at
3.5 or later, and are skipped elsewhere, as the tests of the other two tools
are. The keys in each test are ones `new-key` made (R8.16), each with a
passphrase, and openssl is told where to read that through its own `env:`
source. One test has a person there, at a pseudo-terminal, for openssl to ask.

  a call for each kind of key     signed by the program and taken by an in-process grange
  the entry file                  says the group, the kind, the id, and the key serial (R8.16)
  what is signed                  the text of R5.45, written out here, over what was sent
  what a key may not ask          the grange's refusal is printed, and the exit code is 1
  what it prints                  the status and the answer, and no passphrase or private key
"""
import json
import subprocess
import sys
import time
import unittest

from grange import keys
from grange.calls import Caller
from grange.config import WAIT_MAX_SECONDS

import toolsupport
from toolsupport import PASSPHRASES, TOOLS, ToolCase, at_a_terminal, call_text, checks, inside

READY = toolsupport.READY and (TOOLS / "grange_call.py").is_file()
if READY:
    import grange_call


@unittest.skipUnless(READY, "the program needs the openssl command at 3.5 or later, on the host")
class CallToolTest(ToolCase):
    def setUp(self):
        super().setUp()
        for run in (("new-key", "alice-web"), ("new-key", "alice-frolic", "--read-only")):
            code, printed = self.key_tool(*run)                        # as their super user made them and put them
            self.assertEqual(code, 0, printed)
        self.lead_key, self.lead_entry = self.private("alice-web"), self.entry_file("alice-web")
        self.reader_key, self.reader_entry = self.private("alice-frolic"), self.entry_file("alice-frolic")
        del self.calls[:]

    def entry_file(self, agent: str, serial: int = 1, group: str = "default"):
        return self.lead_dir(agent, group) / f"{agent}-entry-{serial}.json"

    def tool(self, *argv, key=None, passphrase="env:GK_LEAD", stdin: str = "", url=None, env=True) -> tuple:
        """(exit code, standard output, standard error) of one run."""
        argv = ["--private-key", key or self.lead_key, "--passphrase-from", passphrase,
                "--grange-url", url or self.url, *argv]
        if env:
            argv = ["--env-file", self.env, *argv]
        return toolsupport.run(grange_call.main, argv, stdin=stdin)

    def answered(self, ran: tuple) -> tuple:
        """(the status printed, the JSON printed after it or None) of a run that reached a grange."""
        code, said, errors = ran
        self.assertEqual(errors, "", said + errors)
        status, _, rest = said.partition("\n")
        self.assertRegex(status, r"^[0-9]{3}$", said)
        self.assertEqual(code, 0 if status.startswith("2") else 1, said)
        return int(status), (json.loads(rest) if rest.strip() else None)

    def assertStoppedInALine(self, ran: tuple) -> str:
        code, said, errors = ran
        self.assertEqual(code, 1, said + errors)
        self.assertNotIn("Traceback", said + errors)
        self.assertEqual(len((said + errors).strip().splitlines()), 1, said + errors)
        return said + errors

    # ------------------------------------------------------- a call of each kind
    def test_a_call_it_signs_for_each_kind_of_key_is_taken(self):
        """R10.9: a super user's, a lead agent's, and a read-only agent's,
        each answered 200 by the grange, which refused none of them."""
        status, mesh = self.answered(self.tool("--kind", "superuser", "GET", "/v1/mesh", key=self.superuser,
                                               passphrase="env:GK_SUPERUSER"))
        self.assertEqual((status, mesh["group"], [row["lead_agent"] for row in mesh["lead_agents"]]),
                         (200, "default", ["alice-web"]))
        status, mesh = self.answered(self.tool("--kind", "lead_agent", "--id", "alice-web", "--key-serial", "1",
                                               "GET", "/v1/mesh"))
        self.assertEqual((status, [row["read_only_agent"] for row in mesh["read_only_agents"]]),
                         (200, ["alice-frolic"]))
        status, board = self.answered(self.tool("--kind", "read_only_agent", "--id", "alice-frolic",
                                                "--key-serial", "1", "GET", "/v1/agents", key=self.reader_key))
        self.assertEqual((status, [group["name"] for group in board["groups"]]), (200, ["default"]))
        self.assertEqual([call[:3] for call in self.calls],
                         [("GET", "/v1/mesh", "superuser"), ("GET", "/v1/mesh", "lead_agent"),
                          ("GET", "/v1/agents", "read_only_agent")])
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_the_entry_file_says_all_that_a_call_is_signed_under(self):
        """R8.16 (Don, 2026-12-27): the entry file goes with the key, and it
        says the group, the kind, the id, and the serial. With it the program
        is told none of the four."""
        status, _ = self.answered(self.tool("--entry-file", self.reader_entry, "GET", "/v1/mesh",
                                            key=self.reader_key, env=False))
        self.assertEqual(status, 200)
        status, _ = self.answered(self.tool("--entry-file", self.lead_entry, "GET", "/v1/agents", env=False))
        self.assertEqual(status, 200)
        self.assertEqual([call[:3] for call in self.calls],
                         [("GET", "/v1/mesh", "read_only_agent"), ("GET", "/v1/agents", "lead_agent")])
        text = self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "--kind", "lead_agent",
                                                   "GET", "/v1/mesh"))
        self.assertIn("--entry-file", text)
        text = self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "--group", "staging",
                                                   "GET", "/v1/mesh"))
        self.assertIn("staging", text)
        self.assertStoppedInALine(self.tool("--entry-file", self.dir / "nowhere.json", "GET", "/v1/mesh"))
        self.assertStoppedInALine(self.tool("--entry-file", self.lead_key, "GET", "/v1/mesh"))    # no entry at all

    def test_a_removal_file_signs_nothing(self):
        """R4.23: a removal is the super user's word that the key is no key any more."""
        self.assertEqual(self.key_tool("remove-key", "alice-frolic", "--read-only")[0], 0)
        del self.calls[:]
        removal = self.lead_dir("alice-frolic") / "alice-frolic-removal-2.json"
        text = self.assertStoppedInALine(self.tool("--entry-file", removal, "GET", "/v1/mesh", key=self.reader_key))
        self.assertIn("removal", text)
        self.assertEqual(self.calls, [])
        status, refusal = self.answered(self.tool("--entry-file", self.reader_entry, "GET", "/v1/mesh",
                                                  key=self.reader_key))
        self.assertEqual((status, refusal["refusal_reason"], refusal["key_serial_remembered"]),
                         (401, "key_removed", 2))                      # and the grange says so of the key itself

    # ------------------------------------------------------------ what is signed
    def test_no_send_prints_the_headers_and_they_are_over_the_text_of_r5_45(self):
        """R5.44, R5.45: the six headers of a lead agent's call, and the four
        of a super user's. The text is written out here from the requirement,
        and grange's own check of a signature is asked whether the program's
        is over it. Nothing is sent."""
        code, said, errors = self.tool("--entry-file", self.lead_entry, "--no-send", "GET",
                                       "/v1/agents?after=9124&wait=30")
        self.assertEqual((code, errors), (0, ""), said + errors)
        headers = json.loads(said)
        self.assertEqual(sorted(headers), ["Grange-Group", "Grange-Key-Serial", "Grange-Signature",
                                           "Grange-Signed-At", "Grange-Signer-Id", "Grange-Signer-Kind"])
        self.assertEqual({name: value for name, value in headers.items() if name not in ("Grange-Signature",
                                                                                         "Grange-Signed-At")},
                         {"Grange-Group": "default", "Grange-Signer-Kind": "lead_agent",
                          "Grange-Signer-Id": "alice-web", "Grange-Key-Serial": "1"})
        self.assertLess(abs(int(headers["Grange-Signed-At"]) - toolsupport.now_ms()), 5000)
        self.assertEqual(len(headers["Grange-Signature"]), 3228)
        public_key = self.store.key_entry("default", "alice-web").public_key
        caller = Caller("default", "lead_agent", "alice-web", 1)
        text = call_text(caller, int(headers["Grange-Signed-At"]), "GET", "/v1/agents?after=9124&wait=30")
        self.assertTrue(checks(public_key, headers["Grange-Signature"], text))
        self.assertFalse(checks(public_key, headers["Grange-Signature"],
                                call_text(caller, int(headers["Grange-Signed-At"]), "GET", "/v1/agents")))
        code, said, errors = self.tool("--kind", "superuser", "--no-send", "PUT", "/v1/key", "--body",
                                       self.lead_entry, key=self.superuser, passphrase="env:GK_SUPERUSER")
        self.assertEqual((code, errors), (0, ""), said + errors)
        headers = json.loads(said)
        self.assertEqual(sorted(headers), ["Grange-Group", "Grange-Signature", "Grange-Signed-At",
                                           "Grange-Signer-Kind"])
        text = call_text(Caller("default", "superuser"), int(headers["Grange-Signed-At"]), "PUT", "/v1/key",
                         self.lead_entry.read_bytes())                 # the body, byte for byte
        self.assertTrue(checks(self.superuser_public, headers["Grange-Signature"], text))
        self.assertEqual(self.calls, [])

    def test_the_headers_it_prints_are_taken_by_a_grange_from_another_sender(self):
        """R10.9: it is what the drivers of the tests sign with. They take
        the headers and send the call themselves, to any grange of the group
        and more than once within the 60 seconds of R5.46."""
        code, said, _ = self.tool("--entry-file", self.reader_entry, "--no-send", "GET", "/v1/mesh",
                                  key=self.reader_key)
        self.assertEqual(code, 0)
        for _ in range(2):
            self.assertEqual(self.ask("GET", "/v1/mesh", headers=json.loads(said))[0], 200)
        self.assertEqual(self.ask("GET", "/v1/tailnet", headers=json.loads(said))[0], 401)   # signed for one call

    def test_the_query_and_the_method_are_signed_as_they_are_sent(self):
        status, board = self.answered(self.tool("--entry-file", self.reader_entry, "get", "/v1/agents?after=0&wait=0",
                                                key=self.reader_key))
        self.assertEqual(status, 200)
        self.assertEqual(self.calls[-1][:2], ("GET", "/v1/agents?after=0&wait=0"))
        status, refusal = self.answered(self.tool("--entry-file", self.reader_entry, "GET", "/v1/mesh?group=staging",
                                                  key=self.reader_key))
        self.assertEqual((status, refusal["refusal_reason"], refusal["group"]),
                         (403, "not_the_signers_group", "default"))

    # ------------------------------------------------------------------ a put
    def test_a_body_is_sent_and_signed_and_what_a_key_may_not_ask_is_said(self):
        """R5.47: the super user's key alone puts a key entry. The same body
        under a lead agent's key and under a read-only agent's is refused
        with 403 and the kinds that may; the program prints the refusal and
        ends with 1."""
        self.assertEqual(self.key_tool("new-key", "bob-docs", "--no-put")[0], 0)
        body = self.entry_file("bob-docs")
        for entry, key in ((self.lead_entry, self.lead_key), (self.reader_entry, self.reader_key)):
            status, refusal = self.answered(self.tool("--entry-file", entry, "PUT", "/v1/key", "--body", body, key=key))
            self.assertEqual((status, refusal["refusal_reason"], refusal["signer_kinds_allowed"]),
                             (403, "key_kind_not_allowed", ["superuser"]))
        self.assertEqual(self.remembered(), [("alice-web", 1)])
        status, answer = self.answered(self.tool("--kind", "superuser", "PUT", "/v1/key", "--body", body,
                                                 key=self.superuser, passphrase="env:GK_SUPERUSER"))
        self.assertEqual((status, answer), (204, None))
        self.assertEqual(self.remembered(), [("alice-web", 1), ("bob-docs", 1)])
        status, answer = self.answered(self.tool("--kind", "superuser", "PUT", "/v1/key", "--body", "-",
                                                 key=self.superuser, passphrase="env:GK_SUPERUSER",
                                                 stdin=body.read_text()))                  # or on standard input
        self.assertEqual(status, 204)

    def test_a_read_only_agents_key_reads_and_pings_and_puts_nothing(self):
        """R5.47 (Don, 2026-12-27): every read and the ping, and nothing that writes."""
        def ask(method: str, path: str, *more) -> tuple:
            return self.answered(self.tool("--entry-file", self.reader_entry, method, path, *more,
                                           key=self.reader_key))
        for path in ("/health", "/version", "/v1/agents", "/v1/mesh", "/v1/mesh/gossip?read_only_agent=alice-frolic",
                     "/v1/tailnet"):
            self.assertEqual(ask("GET", path)[0], 200, path)
        self.assertEqual(ask("POST", "/v1/tailnet/ping?peer=alice")[0], 404)       # asked, and no such peer here
        for method, path in (("PUT", "/v1/statement"), ("PUT", "/v1/key"), ("DELETE", "/v1/key")):
            status, refusal = ask(method, path, "--body", self.reader_entry)
            self.assertEqual((status, refusal["refusal_reason"], refusal["signer_kind"]),
                             (403, "key_kind_not_allowed", "read_only_agent"), (method, path))

    def test_a_long_poll_is_waited_for(self):
        """R5.7: a grange holds the call until the cursor moves or the wait
        is over, up to 30 seconds, and the program does not hang up first."""
        self.assertGreater(grange_call.ANSWER_SECONDS, WAIT_MAX_SECONDS)
        began = time.monotonic()
        status, board = self.answered(self.tool("--entry-file", self.lead_entry, "GET",
                                                f"/v1/agents?after={self.store.cursor}&wait=6"))
        self.assertEqual((status, board["cursor"]), (200, self.store.cursor))
        self.assertGreaterEqual(time.monotonic() - began, 6)             # it was held, and longer than 5 seconds

    # ------------------------------------------------------------ what it is told
    def test_what_it_is_told_is_checked_before_anything_is_signed(self):
        self.watch_openssl()
        for argv in (("GET", "/v1/mesh"),                                          # which key signs
                     ("--kind", "lead_agent", "GET", "/v1/mesh"),                  # its id and its serial
                     ("--kind", "lead_agent", "--id", "alice-web", "GET", "/v1/mesh"),
                     ("--kind", "lead_agent", "--id", "Alice", "--key-serial", "1", "GET", "/v1/mesh"),
                     ("--kind", "lead_agent", "--id", "alice-web", "--key-serial", "0", "GET", "/v1/mesh"),
                     ("--kind", "superuser", "--id", "alice-web", "GET", "/v1/mesh"),      # a super user has neither
                     ("--kind", "superuser", "--key-serial", "1", "GET", "/v1/mesh"),
                     ("--kind", "superuser", "--group", "Staging", "GET", "/v1/mesh"),
                     ("--entry-file", self.lead_entry, "GET", "v1/mesh"),                  # no request target
                     ("--entry-file", self.lead_entry, "GET", "/v1/mesh?group=a b"),
                     ("--entry-file", self.lead_entry, "GET", "/v1/mesh/gossip?lead_agent=caf\u00e9"),
                     ("--entry-file", self.lead_entry, "GET", "/v1/mesh#peers"),      # which urllib does not send
                     ("--entry-file", self.lead_entry, "GET", "/v1/mesh\x7f"),
                     ("--entry-file", self.lead_entry, "GET", "/v1/mesh\n"),
                     ("--entry-file", self.lead_entry, "PUT", "/v1/key", "--body", self.dir / "nowhere.json")):
            with self.subTest(argv=argv[:4]):
                self.assertStoppedInALine(self.tool(*argv))
        self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh",
                                            key=self.dir / "nowhere.pem"))
        self.assertEqual(([did for did in self.openssl_did() if did != "version"], self.calls), ([], []))

    def test_the_group_is_the_one_of_the_env_file_unless_it_is_given(self):
        """R8.19: a group is given, or it is the one group the local grange carries."""
        status, mesh = self.answered(self.tool("--kind", "superuser", "--group", "default", "GET", "/v1/mesh",
                                               key=self.superuser, passphrase="env:GK_SUPERUSER", env=False))
        self.assertEqual((status, mesh["group"]), (200, "default"))
        self.two_groups()
        text = self.assertStoppedInALine(self.tool("--kind", "superuser", "GET", "/v1/mesh", key=self.superuser,
                                                   passphrase="env:GK_SUPERUSER"))
        self.assertIn("several groups", text)
        status, mesh = self.answered(self.tool("--kind", "superuser", "--group", "staging", "GET", "/v1/mesh",
                                               key=self.another, passphrase="env:GK_SUPERUSER"))
        self.assertEqual((status, mesh["group"]), (200, "staging"))
        status, refusal = self.answered(self.tool("--kind", "superuser", "--group", "staging", "GET", "/v1/mesh",
                                                  key=self.superuser, passphrase="env:GK_SUPERUSER"))
        self.assertEqual((status, refusal["refusal_reason"]), (401, "signature_invalid"))   # the other group's key

    def test_the_grange_is_the_one_of_the_env_file_unless_it_is_given(self):
        port = self.server.server_address[1]
        self.env.write_text(self.env.read_text() + f"GRANGE_PORT={port}\n")
        code, said, errors = toolsupport.run(grange_call.main, [
            "--env-file", self.env, "--private-key", self.reader_key, "--passphrase-from", "env:GK_LEAD",
            "--entry-file", self.reader_entry, "GET", "/version"])
        self.assertEqual((code, said.splitlines()[0]), (0, "200"), said + errors)

    # ---------------------------------------------------------------- stopping
    def test_a_wrong_passphrase_stops_it_with_nothing_sent(self):
        self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh",
                                            passphrase="env:GK_WRONG"))
        self.assertEqual(self.calls, [])

    def test_a_key_that_is_not_the_entrys_is_refused_by_the_grange(self):
        status, refusal = self.answered(self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh",
                                                  key=self.reader_key))
        self.assertEqual((status, refusal["refusal_reason"]), (401, "signature_invalid"))

    def test_a_grange_that_does_not_answer(self):
        self.stop()
        text = self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh"))
        self.assertIn("did not answer", text)

    def test_an_openssl_older_than_3_5_is_said_and_nothing_is_sent(self):
        with unittest.mock.patch.dict("os.environ", {"PATH": self.an_openssl_too_old()}):
            text = self.assertStoppedInALine(self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh"))
        self.assertIn("3.5", text)
        self.assertEqual(self.calls, [])

    # ------------------------------------------------------------ what it prints
    def test_nothing_it_prints_is_a_secret(self):
        """R8.19, R10.9: no passphrase and no private key, when it goes well and when it does not."""
        runs = [self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh"),
                self.tool("--entry-file", self.lead_entry, "--no-send", "GET", "/v1/mesh"),
                self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh", passphrase="env:GK_WRONG"),
                self.tool("--entry-file", self.lead_entry, "GET", "/v1/mesh", key=self.reader_key),
                self.tool("--kind", "superuser", "PUT", "/v1/key", "--body", self.lead_entry, key=self.superuser,
                          passphrase="env:GK_SUPERUSER")]
        secrets = [*PASSPHRASES.values(), "PRIVATE KEY", *inside(self.lead_key), *inside(self.reader_key),
                   *inside(self.superuser)]
        for code, said, errors in runs:
            self.assertTrue((said + errors).strip())
            for secret in secrets:
                self.assertNotIn(secret, said + errors)

    def test_with_no_source_for_the_passphrase_openssl_asks_at_the_terminal(self):
        """Once for a call, and what is typed is not shown. The line before
        the prompt says which call is being signed."""
        command = [sys.executable, TOOLS / "grange_call.py", "--private-key", self.reader_key, "--entry-file",
                   self.reader_entry, "--grange-url", self.url, "GET", "/v1/mesh"]
        code, shown, asked = at_a_terminal(command, [PASSPHRASES["GK_LEAD"]], self.dir)
        self.assertEqual((code, asked), (0, 1), shown)
        self.assertIn("signing the call GET /v1/mesh", shown)
        self.assertIn("200", shown)
        mistyped = at_a_terminal(command, [PASSPHRASES["GK_WRONG"]], self.dir)
        self.assertEqual((mistyped[0], mistyped[2]), (1, 1), mistyped[1])
        for text in (shown, mistyped[1]):
            for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(self.reader_key)):
                self.assertNotIn(secret, text)

    def test_it_runs_as_a_command(self):
        """A process of its own: the status and the answer on standard output, and its exit code."""
        command = [sys.executable, str(TOOLS / "grange_call.py"), "--private-key", str(self.reader_key),
                   "--passphrase-from", "env:GK_LEAD", "--entry-file", str(self.reader_entry), "--grange-url",
                   self.url]
        for more, code, status in ((("GET", "/v1/mesh"), 0, "200"), (("PUT", "/v1/statement"), 1, "403"),
                                   (("GET", "/v1/nothing"), 1, "404")):
            done = subprocess.run([*command, *more], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  timeout=120, env=toolsupport.command_env(), cwd=str(self.dir))
            self.assertEqual((done.returncode, done.stdout.splitlines()[0], done.stderr), (code, status, ""),
                             done.stdout + done.stderr)

    def test_it_is_not_in_the_image_and_the_tool_it_replaced_is_gone(self):
        """R8.19: up to release 1.2.0 `curl` alone read a grange, with
        `tools/query_server.py` as a fallback; a call is signed now."""
        self.assertFalse((TOOLS / "query_server.py").exists())
        self.assertEqual(keys.SIGNER_KINDS, ("lead_agent", "read_only_agent", "superuser"))


if __name__ == "__main__":
    unittest.main()
