"""The super user's tool (R8.16, R10.8): `make new-key`, `make reload-key`, and `make remove-key`.

These run where the tool is used: on a host with the `openssl` command at 3.5
or later. The image does not hold the tool, and CI's hosts have an older
openssl, so there they are skipped. Passphrases are given to openssl through
its own `env:` source, which is how the tool runs with nobody at a terminal;
one test runs it at a pseudo-terminal, where openssl asks for them itself.

A key is a lead agent's (R3.12), its files lie in `<OUT>/<group>/<id>/`, and
an entry made again for a key that has not changed keeps its serial (decision
82). Statements are signed here with `openssl` alone, so that these tests ask
nothing of the program of R8.17.
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from grange import keys
from grange.calls import Caller
from grange.model import parse_key_entry

import toolsupport
from toolsupport import (AGENTS, ENCRYPTED, PASSPHRASES, REPO, TOOLS, ToolCase, at_a_terminal, call_text, checks,
                         inside, key_text, mode, openssl, read_only_key_text, read_only_removal_text, removal_text)

grange_key = toolsupport.grange_key
LARGEST_SERIAL = 9007199254740991                                      # R4.11


def said(printed: str) -> list:
    """The lines a run printed, without those that only say which call openssl
    is about to be asked to sign: each signature has a line of its own before
    its prompt (R8.16), and a test of what a tool said when it stopped is not
    about those."""
    return [line for line in printed.strip().splitlines() if not line.startswith("signing the call")]


@toolsupport.needs_the_host
class KeyToolTest(ToolCase):
    # ------------------------------------------------------------------ new-key
    def test_new_key_makes_a_pair_and_an_entry_and_the_grange_takes_it(self):
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.tree(), ["default/alice-web/alice-web-entry-1.json",       # <OUT>/<group>/<id>/
                                       "default/alice-web/alice-web-private.pem"])
        written = self.entry("alice-web", 1)
        self.assertEqual(sorted(written), ["sig", "signed"])
        public_key = written["signed"].pop("public_key")
        self.assertEqual(written["signed"],
                         {"format_version": 1, "group": "default", "lead_agent": "alice-web", "key_serial": 1})
        entry = parse_key_entry(self.entry("alice-web", 1))                        # well formed (R4.11)
        self.assertTrue(entry.verified_by(self.superuser_public))                  # grange's own check (R4.12)
        self.assertFalse(entry.verified_by(self.another_public))
        self.assertTrue(checks(self.superuser_public, entry.sig, key_text("default", "alice-web", 1, public_key)))
        self.assertEqual(public_key, self.public_half(self.private("alice-web")))  # the two files are one pair
        self.assertEqual((self.puts, self.remembered()), (["/v1/key"], [("alice-web", 1)]))
        self.assertEqual(self.store.key_entry("default", "alice-web"), entry)
        self.assertIn("204", printed)                                              # what the grange answered,
        self.assertRegex(printed, r"remembers.*\bserial 1\b")                      # and the serial it now remembers
        self.assertIn(str(self.private("alice-web")), printed)                     # the secret, left where it is

    def test_what_it_writes_is_its_owners_alone_and_the_private_key_has_a_passphrase(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        private = self.private("alice-web")
        self.assertEqual((mode(self.lead_dir("alice-web")), mode(private)), (0o700, 0o600))
        self.assertEqual(mode(self.lead_dir("alice-web") / "alice-web-entry-1.json") & 0o077, 0)
        self.assertTrue(private.read_text().startswith(ENCRYPTED))
        self.assertNotEqual(openssl("pkey", "-in", str(private), "-passin", "env:GK_WRONG", "-noout").returncode, 0)
        self.assertEqual(openssl("pkey", "-in", str(private), "-passin", "env:GK_LEAD", "-noout").returncode, 0)
        self.lead_dir("bob-docs").mkdir()                                          # one that was there, open to all
        os.chmod(self.lead_dir("bob-docs"), 0o755)
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)
        self.assertEqual((mode(self.lead_dir("bob-docs")), mode(self.private("bob-docs"))), (0o700, 0o600))

    def test_nothing_it_prints_is_a_secret(self):
        """R8.16: no passphrase and no private key, when it goes well and when it does not."""
        alice = self.private("alice-web")
        printed = [self.key_tool("new-key", "alice-web")[1],
                   self.key_tool("reload-key", "alice-web", "--private-key", alice)[1],
                   self.key_tool("reload-key", "alice-web", "--private-key", alice, "--passphrase-from",
                                 "env:GK_WRONG")[1],
                   self.key_tool("reload-key", "alice-web", "--private-key", alice, superuser=self.another)[1],
                   self.key_tool("new-key", "bob-docs", passphrase="env:GK_WRONG")[1],
                   self.key_tool("new-key", "alice-frolic", "--read-only")[1]]
        secrets = [*PASSPHRASES.values(), "PRIVATE KEY", *inside(alice), *inside(self.private("alice-frolic")),
                   *inside(self.superuser), *inside(self.another)]
        for text in printed:
            self.assertTrue(text.strip())
            for secret in secrets:
                self.assertNotIn(secret, text)

    def test_it_does_not_write_over_a_private_key(self):
        self.key_tool("new-key", "alice-web")
        private = self.private("alice-web")
        before = private.read_bytes()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertIn(str(private), printed)
        self.assertEqual((private.read_bytes(), self.files("alice-web"), self.remembered(), self.puts),
                         (before, ["alice-web-entry-1.json", "alice-web-private.pem"], [("alice-web", 1)], ["/v1/key"]))

    def test_the_name_of_a_new_private_key_is_taken_in_one_step(self):
        """A file that appears between the look and the write is not written over."""
        self.lead_dir("alice-web").mkdir(parents=True)
        self.private("alice-web").write_text("somebody else's, made a moment ago\n")
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertEqual((self.private("alice-web").read_text(), self.files("alice-web"), self.puts),
                         ("somebody else's, made a moment ago\n", ["alice-web-private.pem"], []))

    def test_new_key_for_a_lead_agent_that_has_an_entry_gives_the_next_serial(self):
        """R8.16: a new key is a new serial, whether the entry before it is
        known from the grange and a file, from the grange alone, or from a
        file alone."""
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", "4")[0], 0)
        first = parse_key_entry(self.entry("alice-web", 4))
        self.private("alice-web").rename(self.dir / "handed-over.pem")            # as a super user does with a new key
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual(code, 0, printed)
        second = parse_key_entry(self.entry("alice-web", 5))
        self.assertNotEqual(second.public_key, first.public_key)
        self.assertTrue(second.verified_by(self.superuser_public))
        self.assertEqual(self.store.key_entry("default", "alice-web"), second)
        shutil.rmtree(self.lead_dir("alice-web"))                                  # the grange alone knows of 5
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual((self.files("alice-web"), self.remembered()),
                         (["alice-web-entry-6.json", "alice-web-private.pem"], [("alice-web", 6)]))
        self.private("alice-web").unlink()
        self.start()                                                               # a file alone knows of 6
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 7)])

    # --------------------------------------------------------------- reload-key
    def test_reload_key_of_a_key_that_has_not_changed_keeps_its_serial(self):
        """R8.16, decision 82: the same public key and the same serial, which a
        grange that remembers the first entry takes as no change, so the lead
        agent's statements, signed with that serial, go on being taken."""
        self.key_tool("new-key", "alice-web")
        first = parse_key_entry(self.entry("alice-web", 1))
        brought = self.dir / "brought-back.pem"
        shutil.copy(self.private("alice-web"), brought)
        self.assertEqual(self.put_statement(self.signed(brought, "alice-web", 12, AGENTS)), 204)
        cursor = self.store.cursor
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", brought)
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])
        second = parse_key_entry(self.entry("alice-web", 1))                       # written over: an entry is no secret
        self.assertEqual((second.public_key, second.key_serial), (first.public_key, 1))
        self.assertTrue(second.verified_by(self.superuser_public))
        self.assertEqual(self.puts, ["/v1/key", "/v1/statement", "/v1/key"])
        self.assertIn("204", printed)
        self.assertRegex(printed, r"remembers.*\bserial 1\b")
        self.assertEqual((self.remembered(), self.store.cursor), ([("alice-web", 1)], cursor))      # no change
        listed = self.board()["alice-web"]
        self.assertEqual((listed["statement_serial"], listed["agents"]), (12, AGENTS))
        self.assertEqual(self.put_statement(self.signed(brought, "alice-web", 13, AGENTS[:1])), 204)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS[:1])
        self.assertEqual(brought.read_bytes(), self.private("alice-web").read_bytes())             # only read
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", brought, "--replace")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1)]), printed)   # a new serial is for a new key
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS[:1])

    def test_reload_key_to_a_grange_that_has_forgotten_takes_the_serial_from_the_entry_file(self):
        """The example of R8.16: every grange has restarted, the entry file is
        still there, and nothing on the lead agent's machine has to change."""
        self.key_tool("new-key", "alice-web", "--serial", "3")
        first = parse_key_entry(self.entry("alice-web", 3))
        sent_again = self.dir / "alice-web-private.pem"
        self.private("alice-web").rename(sent_again)
        self.start()                                                               # a grange that remembers nothing
        self.assertEqual(self.remembered(), [])
        self.assertEqual(self.put_statement(self.signed(sent_again, "alice-web", 12, AGENTS, key_serial=3)), 409)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", sent_again)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 3)]), printed)
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-3.json"])
        self.assertEqual(self.store.key_entry("default", "alice-web").public_key, first.public_key)
        self.assertEqual(self.put_statement(self.signed(sent_again, "alice-web", 13, AGENTS, key_serial=3)), 204)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)

    def test_reload_key_with_no_entry_file_takes_the_serial_from_what_the_grange_remembers(self):
        self.key_tool("new-key", "alice-web", "--serial", "4")
        first = self.store.key_entry("default", "alice-web")
        kept = self.dir / "kept-elsewhere.pem"
        self.private("alice-web").rename(kept)
        shutil.rmtree(self.out)                                                    # the entry files were not kept
        self.assertEqual(self.put_statement(self.signed(kept, "alice-web", 12, AGENTS, key_serial=4)), 204)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", kept)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 4)]), printed)
        self.assertEqual(self.tree(), ["default/alice-web/alice-web-entry-4.json"])
        self.assertEqual(parse_key_entry(self.entry("alice-web", 4)).public_key, first.public_key)
        self.assertEqual((mode(self.lead_dir("alice-web")), mode(self.lead_dir("alice-web") / "alice-web-entry-4.json")
                          & 0o077), (0o700, 0))
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)              # its statement still stands
        self.assertEqual(self.put_statement(self.signed(kept, "alice-web", 13, AGENTS, key_serial=4)), 204)

    def test_reload_key_when_neither_the_grange_nor_a_file_knows_the_key_gives_serial_1(self):
        """R5.31: nobody remembers the entry, and the private key is all that was kept."""
        self.key_tool("new-key", "alice-web", "--serial", "6")
        kept = self.dir / "kept-elsewhere.pem"
        self.private("alice-web").rename(kept)
        shutil.rmtree(self.out)
        self.start()
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", kept)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1)]), printed)
        self.assertEqual(self.tree(), ["default/alice-web/alice-web-entry-1.json"])
        self.assertTrue(parse_key_entry(self.entry("alice-web", 1)).verified_by(self.superuser_public))

    def test_reload_key_stops_at_a_key_other_than_the_one_the_grange_remembers(self):
        """R8.16: the wrong file, or a new key. A new key is said with
        REPLACE=1, and gets the next serial; what the key before it signed is
        dropped (R4.14)."""
        self.key_tool("new-key", "alice-web")
        self.key_tool("new-key", "bob-docs")
        alices, bobs = self.private("alice-web"), self.private("bob-docs")
        first = self.store.key_entry("default", "alice-web")
        self.assertEqual(self.put_statement(self.signed(alices, "alice-web", 12, AGENTS)), 204)
        puts = list(self.puts)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", bobs)
        self.assertStopped(code, printed)
        self.assertEqual((self.store.key_entry("default", "alice-web"), self.puts), (first, puts))
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", bobs, "--replace")
        self.assertEqual(code, 0, printed)
        now = self.store.key_entry("default", "alice-web")
        self.assertEqual((now.public_key, now.key_serial), (parse_key_entry(self.entry("bob-docs", 1)).public_key, 2))
        self.assertEqual(parse_key_entry(self.entry("alice-web", 2)), now)
        self.assertTrue(now.verified_by(self.superuser_public))
        self.assertRegex(printed, r"remembers.*\bserial 2\b")
        self.assertNotIn("alice-web", self.board())
        self.assertEqual(self.put_statement(self.signed(alices, "alice-web", 13, AGENTS)), 409)
        self.assertEqual(self.put_statement(self.signed(bobs, "alice-web", 1, AGENTS, key_serial=2)), 204)

    # --------------------------------------------------------------- the serial
    def test_the_serial_given_is_the_serial(self):
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", "7")[0], 0)
        self.assertEqual((self.files("alice-web"), self.remembered()),
                         (["alice-web-entry-7.json", "alice-web-private.pem"], [("alice-web", 7)]))
        alice = self.private("alice-web")
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", alice, "--serial", "9")[0], 0)
        self.assertEqual(parse_key_entry(self.entry("alice-web", 9)).key_serial, 9)
        self.assertEqual(self.remembered(), [("alice-web", 9)])
        code, printed = self.key_tool("new-key", "bob-docs", "--serial", str(LARGEST_SERIAL))
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 9), ("bob-docs", LARGEST_SERIAL)]), printed)
        puts = list(self.puts)
        for bad in ("0", "-1", str(LARGEST_SERIAL + 1)):
            code, printed = self.key_tool("reload-key", "alice-web", "--private-key", alice, "--serial", bad)
            self.assertStopped(code, printed)
        self.assertEqual((self.puts, len(self.files("alice-web"))), (puts, 3))

    def test_the_serial_worked_out_is_from_the_grange_or_the_entry_files_whichever_is_higher(self):
        """R8.16, R10.8: the newest entry there is, in what the grange
        remembers and in the files. Its own serial for the key it holds, and
        one more for another key."""
        self.key_tool("new-key", "alice-web", "--serial", "3")
        alice = self.dir / "alice-web-private.pem"
        self.private("alice-web").rename(alice)
        seventh = self.lead_dir("alice-web") / "alice-web-entry-7.json"
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", alice, "--serial", "7")[0], 0)
        seventh.unlink()                                               # the grange remembers 7, the files know of 3
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", alice)[0], 0)
        self.assertEqual((self.files("alice-web"), self.remembered()),
                         (["alice-web-entry-3.json", "alice-web-entry-7.json"], [("alice-web", 7)]))
        self.start().put_key(parse_key_entry(self.entry("alice-web", 3)))
        self.assertEqual(self.remembered(), [("alice-web", 3)])        # the files know of 7, the grange remembers 3
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", alice)[0], 0)
        self.assertEqual((self.files("alice-web"), self.remembered()),
                         (["alice-web-entry-3.json", "alice-web-entry-7.json"], [("alice-web", 7)]))
        seventh.unlink()                                               # a new key, with the grange ahead
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 8)])
        self.private("alice-web").unlink()
        self.start().put_key(parse_key_entry(self.entry("alice-web", 3)))
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)  # and one with the files ahead
        self.assertEqual(self.remembered(), [("alice-web", 9)])

    def test_an_older_serial_is_refused_by_the_grange_and_said(self):
        self.key_tool("new-key", "alice-web", "--serial", "5")
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"),
                                      "--serial", "2")
        self.assertStopped(code, printed)
        status, answer = self.ask("PUT", "/v1/key", self.entry("alice-web", 2))
        self.assertEqual(status, 409)
        self.assertIn("409", printed)
        self.assertIn(answer["error"], printed)                        # what the grange answered (R8.16)
        self.assertEqual(self.remembered(), [("alice-web", 5)])

    def test_a_serial_that_one_key_has_had_is_not_given_to_a_second(self):
        """R8.16, R4.14: two entries with one serial and different keys are
        never made. SERIAL= that another key of the lead agent has had stops
        the tool before it makes a key or signs an entry, whether that key's
        entry is known from the grange, from a file, or from both. The call
        that reads what the grange remembers is the one thing it has signed
        by then (R8.16): openssl signs once, and checks no entry's signature."""
        self.key_tool("new-key", "alice-web", "--serial", "3")
        self.key_tool("new-key", "bob-docs")
        alices, third = self.dir / "alice-web-private.pem", self.lead_dir("alice-web") / "alice-web-entry-3.json"
        self.private("alice-web").rename(alices)                       # handed over: `new-key` may run again
        first, bobs, puts = self.store.key_entry("default", "alice-web"), self.entry("bob-docs", 1), list(self.puts)
        self.watch_openssl()

        def stopped_with_nothing_made_or_signed(*run: str) -> None:
            code, printed = self.key_tool(*run)
            self.assertStopped(code, printed)
            did = self.openssl_did()
            self.assertEqual(("genpkey" in did, did.count("-sign"), "-verify" in did, self.puts),
                             (False, 1, False, puts), did)
        stopped_with_nothing_made_or_signed("new-key", "alice-web", "--serial", "3")
        self.assertEqual((self.files("alice-web"), self.store.key_entry("default", "alice-web")),
                         (["alice-web-entry-3.json"], first))
        stopped_with_nothing_made_or_signed("reload-key", "bob-docs", "--private-key", alices, "--replace",
                                            "--serial", "1")
        self.assertEqual((self.entry("bob-docs", 1), self.remembered()), (bobs, [("alice-web", 3), ("bob-docs", 1)]))
        third.rename(self.dir / "kept-elsewhere.json")                 # the grange alone knows of serial 3
        stopped_with_nothing_made_or_signed("new-key", "alice-web", "--serial", "3")
        self.assertEqual(self.files("alice-web"), [])
        (self.dir / "kept-elsewhere.json").rename(third)
        self.start()                                                   # and now a file alone
        puts = []
        stopped_with_nothing_made_or_signed("new-key", "alice-web", "--serial", "3")
        self.assertEqual((self.files("alice-web"), self.remembered()), (["alice-web-entry-3.json"], []))
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", alices, "--serial", "3")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 3)]), printed)       # its own key's serial
        code, printed = self.key_tool("new-key", "alice-web", "--serial", "5")              # one no key has had
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 5)]), printed)

    def test_entry_files_of_release_1_1_0_moved_under_the_group_are_seen(self):
        """R8.16: keys made with release 1.1.0 are moved under their group's
        directory so that the tool sees the serials already used. An entry of
        that release names its id as `grange` where one of this release says
        `lead_agent` (4.4); the text signed is the same (R4.10), and the tool
        reads it as the same entry."""
        for lead in ("alice", "bob"):
            self.assertEqual(self.key_tool("new-key", lead, "--serial", "3", "--no-put")[0], 0)
            entry = self.entry(lead, 3)
            signed = entry["signed"]
            entry["signed"] = {"format_version": signed["format_version"], "group": signed["group"],
                               "grange": signed["lead_agent"], "key_serial": signed["key_serial"],
                               "public_key": signed["public_key"]}
            (self.lead_dir(lead) / f"{lead}-entry-3.json").write_text(json.dumps(entry, indent=2) + "\n")
        code, printed = self.key_tool("reload-key", "alice", "--private-key", self.private("alice"))
        self.assertEqual((code, self.remembered()), (0, [("alice", 3)]), printed)   # the same key keeps its serial
        self.assertEqual(self.files("alice"), ["alice-entry-3.json", "alice-private.pem"])
        again = self.entry("alice", 3)                                 # written over, as this release writes one
        self.assertEqual((again["signed"]["lead_agent"], "grange" in again["signed"]), ("alice", False))
        self.assertTrue(parse_key_entry(again).verified_by(self.superuser_public))
        self.private("bob").rename(self.dir / "bob-private.pem")
        code, printed = self.key_tool("new-key", "bob", "--serial", "3", "--no-put")       # another key has had it
        self.assertStopped(code, printed)
        self.assertEqual(self.files("bob"), ["bob-entry-3.json"])
        code, printed = self.key_tool("new-key", "bob", "--no-put")                         # a new key gets the next
        self.assertEqual((code, self.files("bob")), (0, ["bob-entry-3.json", "bob-entry-4.json", "bob-private.pem"]),
                         printed)
        self.assertEqual((self.entry("bob", 3)["signed"]["grange"], self.entry("bob", 4)["signed"]["key_serial"]),
                         ("bob", 4))

    def test_after_the_last_serial_there_is_no_key_is_made_and_none_signed(self):
        """R4.11: a serial is at most 9007199254740991, so the key that has
        that one can have none after it. The tool says so before it makes or
        signs anything, and the key keeps the entry it has."""
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", str(LARGEST_SERIAL))[0], 0)
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)
        alices = self.dir / "alice-web-private.pem"
        self.private("alice-web").rename(alices)
        first, puts = self.store.key_entry("default", "alice-web"), list(self.puts)
        self.watch_openssl()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertEqual(len(said(printed)), 1, printed)
        self.assertNotIn("genpkey", self.openssl_did())
        self.assertEqual(self.files("alice-web"), [f"alice-web-entry-{LARGEST_SERIAL}.json"])
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("bob-docs"), "--replace")
        self.assertStopped(code, printed)
        self.assertNotIn("-verify", self.openssl_did())                # no entry was signed, which is checked at once
        self.assertEqual((self.store.key_entry("default", "alice-web"), self.puts), (first, puts))
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", alices)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", LARGEST_SERIAL), ("bob-docs", 1)]), printed)

    # --------------------------------------------------------------- the groups
    def test_the_group_given_and_the_group_left_out_with_one_carried(self):
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual((code, parse_key_entry(self.entry("alice-web", 1)).group), (0, "default"), printed)
        code, printed = self.key_tool("new-key", "bob-docs", "--group", "default")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1), ("bob-docs", 1)]), printed)
        code, printed = self.key_tool("new-key", "alice", "--group", "staging")    # not a group of this `.env`
        self.assertStopped(code, printed)
        self.assertEqual((self.tree(), len(self.puts)), (["default/alice-web/alice-web-entry-1.json",
                                                          "default/alice-web/alice-web-private.pem",
                                                          "default/bob-docs/bob-docs-entry-1.json",
                                                          "default/bob-docs/bob-docs-private.pem"], 2))

    def test_with_several_groups_carried_the_group_has_to_be_named(self):
        self.two_groups()
        for more in ((), ("--group", "bob")):                          # none, and one the grange does not carry
            code, printed = self.key_tool("new-key", "alice-web", *more)
            self.assertStopped(code, printed)
        self.assertFalse(self.out.exists())                            # no key was made
        self.assertEqual(self.key_tool("new-key", "alice-web", "--group", "default")[0], 0)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))
        self.assertStopped(code, printed)
        self.assertEqual((self.puts, self.remembered("default"), self.remembered("staging")),
                         (["/v1/key"], [("alice-web", 1)], []))

    def test_an_entry_for_a_second_group_is_signed_by_that_groups_super_user(self):
        """4.6, step 11: `staging` has a super user of its own, and the same
        lead agent has there an entry, a key, and serials of their own."""
        self.two_groups()
        code, printed = self.key_tool("new-key", "alice-web", "--group", "staging", superuser=self.another)
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.tree(), ["staging/alice-web/alice-web-entry-1.json",
                                       "staging/alice-web/alice-web-private.pem"])
        entry = parse_key_entry(self.entry("alice-web", 1, "staging"))
        self.assertEqual((entry.group, entry.lead_agent, entry.key_serial), ("staging", "alice-web", 1))
        self.assertTrue(entry.verified_by(self.another_public))
        self.assertFalse(entry.verified_by(self.superuser_public))
        self.assertTrue(checks(self.another_public, entry.sig, key_text("staging", "alice-web", 1, entry.public_key)))
        self.assertEqual((self.remembered("staging"), self.remembered("default")), ([("alice-web", 1)], []))
        code, printed = self.key_tool("new-key", "bob-docs", "--group", "staging")  # the super user of `default`
        self.assertStopped(code, printed)
        self.assertEqual((self.files("bob-docs", "staging"), self.remembered("staging")), ([], [("alice-web", 1)]))
        self.assertEqual(self.key_tool("new-key", "alice-web", "--group", "default", "--serial", "5")[0], 0)
        self.assertEqual((self.remembered("staging"), self.remembered("default")),
                         ([("alice-web", 1)], [("alice-web", 5)]))
        code, printed = self.key_tool("reload-key", "alice-web", "--group", "staging", "--private-key",
                                      self.private("alice-web", "staging"), superuser=self.another)
        self.assertEqual(code, 0, printed)                             # another key in `default` is nothing to it
        self.assertEqual((self.remembered("staging"), self.files("alice-web", "staging")),
                         ([("alice-web", 1)], ["alice-web-entry-1.json", "alice-web-private.pem"]))
        self.assertEqual(self.store.key_entry("staging", "alice-web").public_key, entry.public_key)

    def test_a_group_with_no_super_user_key_is_refused_before_a_key_is_made(self):
        self.start(groups=(("default", self.superuser_public), ("staging", "")))
        self.env_of_groups({"default": self.superuser_public, "staging": None})
        code, printed = self.key_tool("new-key", "alice-web", "--group", "staging")
        self.assertStopped(code, printed)
        self.assertIn("staging", printed)
        self.env_of_groups({"default": None})
        self.assertStopped(*self.key_tool("new-key", "alice-web"))
        self.env.write_text("GRANGE_ID=djp3\nGRANGE_GROUPS=\nGRANGE_GROUP=default\nGRANGE_SUPERUSER_PUBLIC_KEY=\n")
        self.assertStopped(*self.key_tool("new-key", "alice-web"))
        self.assertEqual((self.out.exists(), self.puts), (False, []))

    def test_a_groups_value_that_is_not_one_is_said_plainly(self):
        """R5.39: each of these stops a grange at start with one line, and
        stops the tool with one before a key is made. The one key of a `.env`
        written for 1.1.0 is not read in its place."""
        key = json.dumps(self.superuser_public)
        many = "{" + ", ".join(f'"alice-{n}": null' for n in range(17)) + "}"
        for value in ("{not JSON", '["default"]', "{}", '{"Default": ' + key + "}", '{"default": 7}',
                      '{"default": "ml-dsa-44:AAAA"}', '{"default": ' + key + ', "default": ' + key + "}", many):
            self.env.write_text(f"GRANGE_ID=djp3\nGRANGE_GROUPS='{value}'\nGRANGE_GROUP=default\n"
                                f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
            code, printed = self.key_tool("new-key", "alice-web")
            with self.subTest(value[:32]):
                self.assertStopped(code, printed)
                self.assertIn("GRANGE_GROUPS", printed)
                self.assertEqual(len(printed.strip().splitlines()), 1, printed)
        self.assertEqual((self.out.exists(), self.puts), (False, []))

    def test_the_super_user_key_is_read_from_groups_and_from_the_one_key_when_that_is_empty(self):
        """R8.16, section 7. The `.env` of every other test here has
        GRANGE_GROUPS empty, as one written for 1.1.0 and filled in from
        `.env.example` has."""
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertStopped(*self.key_tool("new-key", "bob-docs", superuser=self.another))
        self.env.write_text(f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")      # and with none at all
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 1), ("bob-docs", 1)])
        self.start(groups=(("staging", self.another_public),))
        self.env.write_text(f"GRANGE_GROUPS='{json.dumps({'staging': self.another_public})}'\n"
                            f"GRANGE_GROUP=default\nGRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
        code, printed = self.key_tool("new-key", "alice", superuser=self.another)
        self.assertEqual(code, 0, printed)                             # GRANGE_GROUPS is read, and not the other two
        self.assertTrue(parse_key_entry(self.entry("alice", 1, "staging")).verified_by(self.another_public))
        self.assertEqual(self.remembered("staging"), [("alice", 1)])
        self.assertStopped(*self.key_tool("new-key", "bob"))
        self.assertEqual(self.remembered("staging"), [("alice", 1)])

    def test_the_one_group_is_the_one_the_env_file_names(self):
        """R8.16: the group is read from `.env`, since a call cannot be signed
        before its group is known (R5.44). A grange that does not carry that
        group refuses the tool's first call, the one that reads, with 401 and
        its code (R5.46), and the tool stops there with no key made. With
        nothing to ask, the entry is made for the group `.env` names."""
        self.env.write_text(f"GRANGE_GROUP='staging'\nGRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)                              # this grange carries `default` alone
        self.assertIn("401", printed)
        self.assertIn("group_not_carried", printed)
        self.assertEqual((self.tree(), self.remembered(), self.puts), ([], [], []))
        self.assertEqual([call[:2] for call in self.calls], [("GET", "/v1/mesh?group=staging")])
        self.stop()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual(code, 1, printed)                             # not put: nothing answers
        self.assertEqual(parse_key_entry(self.entry("alice-web", 1, "staging")).group, "staging")

    def test_a_group_name_that_is_not_one_is_said_before_anything_is_made(self):
        """Section 7: a group's name follows the rule for GRANGE_ID, and a
        grange with another does not start. Nothing is made under such a
        name, or where one like `../../alice` would lead from OUT."""
        self.watch_openssl()
        for name in ("Staging", "sta_ging", "-staging", "staging-", "two words", "s" * 57, "../../alice"):
            self.env.write_text(f"GRANGE_GROUP={name}\nGRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
            for command, more in (("new-key", ()), ("reload-key", ("--private-key", self.another))):
                code, printed = self.key_tool(command, "alice-web", *more)
                with self.subTest(name=name, command=command):
                    self.assertStopped(code, printed)
                    self.assertIn("GRANGE_GROUP", printed)
                    self.assertEqual(len(printed.strip().splitlines()), 1, printed)
        self.assertEqual((self.out.exists(), (self.tmp / "alice").exists(), self.puts), (False, False, []))
        self.assertEqual([did for did in self.openssl_did() if did != "version"], [])

    # ---------------------------------------------------------------- stopping
    def test_a_super_user_key_that_is_not_the_one_in_env_stops_it_with_nothing_left(self):
        """R8.16: nothing put, no entry written, and a key just made removed."""
        code, printed = self.key_tool("new-key", "alice-web", superuser=self.another)
        self.assertStopped(code, printed)
        self.assertEqual((self.remembered(), self.files("alice-web"), self.tree(), self.puts), ([], [], [], []))
        self.key_tool("new-key", "bob-docs")
        bobs = self.private("bob-docs")
        before = bobs.read_bytes()
        for more in ((), ("--serial", "2"), ("--replace",)):
            code, printed = self.key_tool("reload-key", "bob-docs", "--private-key", bobs, *more,
                                          superuser=self.another)
            self.assertStopped(code, printed)
        self.assertEqual((self.remembered(), self.puts), ([("bob-docs", 1)], ["/v1/key"]))
        self.assertEqual(self.files("bob-docs"), ["bob-docs-entry-1.json", "bob-docs-private.pem"])
        self.assertEqual(bobs.read_bytes(), before)                    # his key is not touched

    def test_a_mistyped_passphrase_stops_it_at_the_first_thing_signed(self):
        """R8.16: the call that reads what the grange remembers is signed
        first, with the super user's key. A passphrase that is not that key's
        stops the tool there: no call is sent, no key is made, and it says
        that nothing was."""
        code, printed = self.key_tool("new-key", "alice-web", passphrase="env:GK_WRONG")
        self.assertStopped(code, printed)
        self.assertIn("passphrase", printed)
        self.assertIn("nothing was made", printed)
        self.assertEqual((self.remembered(), self.tree(), self.puts, self.calls), ([], [], [], []))
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        alice = self.private("alice-web")
        self.assertEqual(self.remembered(), [("alice-web", 1)])
        for wrong in (("--passphrase-from", "env:GK_WRONG"), ("--serial", "2", "--passphrase-from", "env:GK_WRONG")):
            code, printed = self.key_tool("reload-key", "alice-web", "--private-key", alice, *wrong)
            self.assertStopped(code, printed)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", alice, "--serial", "2",
                                      passphrase="env:GK_WRONG")
        self.assertStopped(code, printed)
        self.assertEqual((self.files("alice-web"), self.puts),
                         (["alice-web-entry-1.json", "alice-web-private.pem"], ["/v1/key"]))

    def test_a_passphrase_mistyped_once_the_key_is_made_keeps_the_new_key_and_says_how_to_go_on(self):
        """At a terminal each signature has its own prompt. The first is
        answered rightly, a key is made, and the passphrase for the entry's
        signature is mistyped: the new key is kept, nothing is put, and the
        tool says that `reload-key` makes its entry."""
        typed, superusers = PASSPHRASES["GK_TYPED"], PASSPHRASES["GK_SUPERUSER"]
        code, shown, asked = at_a_terminal(
            [sys.executable, TOOLS / "grange_key.py", "new-key", "--id=alice-web", "--env-file", self.env,
             "--superuser-private-key", self.superuser, "--grange-url", self.url, "--out", self.out],
            [superusers, typed, typed, PASSPHRASES["GK_WRONG"]], self.dir)
        self.assertEqual((code, asked), (1, 4), shown)
        self.assertEqual((self.remembered(), self.files("alice-web"), self.puts), ([], ["alice-web-private.pem"], []))
        self.assertIn("reload-key", shown)
        alice = self.private("alice-web")
        self.assertIn(str(alice), shown)
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", alice,
                                       "--passphrase-from", "env:GK_TYPED")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 1)])

    def test_a_passphrase_mistyped_for_the_call_that_puts_says_what_was_made_and_how_to_go_on(self):
        """The third prompt of a run: the files are written by then. The tool
        says that nothing was sent, which command sends it, and, for a new
        key, where its private key is."""
        superusers, typed, wrong = (PASSPHRASES[name] for name in ("GK_SUPERUSER", "GK_TYPED", "GK_WRONG"))

        def run(command: str, answers: list) -> str:
            code, shown, asked = at_a_terminal(
                [sys.executable, TOOLS / "grange_key.py", command, "--id=alice-web", "--env-file", self.env,
                 "--superuser-private-key", self.superuser, "--grange-url", self.url, "--out", self.out],
                answers, self.dir)
            self.assertEqual((code, asked), (1, len(answers)), shown)
            return " ".join(shown.split())

        shown = run("new-key", [superusers, typed, typed, superusers, wrong])
        self.assertEqual((self.remembered(), self.files("alice-web"), self.puts),
                         ([], ["alice-web-entry-1.json", "alice-web-private.pem"], []))
        self.assertIn("The entry was made and signed, and not put: run `make reload-key` for alice-web", shown)
        self.assertIn(f"The private key is {self.private('alice-web')}", shown)
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"),
                                       "--passphrase-from", "env:GK_TYPED")[0], 0)
        shown = run("remove-key", [superusers, superusers, wrong])
        self.assertIn("The removal was made and signed, and not sent: run `make remove-key` for alice-web", shown)
        self.assertEqual((self.remembered(), self.removals), ([("alice-web", 1)], []))

    def test_a_directory_inside_the_checkout_is_refused(self):
        inside_it = REPO / "docker" / "keys-made-by-a-test"
        self.addCleanup(shutil.rmtree, inside_it, ignore_errors=True)  # were the tool ever to make it
        code, printed = self.key_tool("new-key", "alice-web", out=inside_it)
        self.assertStopped(code, printed)
        self.assertEqual((inside_it.exists(), self.remembered(), self.puts), (False, [], []))
        self.key_tool("new-key", "bob-docs")
        code, printed = self.key_tool("reload-key", "bob-docs", "--private-key", self.private("bob-docs"),
                                      out=inside_it)
        self.assertStopped(code, printed)
        self.assertEqual((inside_it.exists(), self.puts), (False, ["/v1/key"]))

    def test_a_link_that_leads_into_the_checkout_is_refused_too(self):
        """R8.16: outside the checkout, wherever a link in its path leads."""
        inside_it = REPO / "docker" / "keys-made-by-a-test"
        self.addCleanup(shutil.rmtree, inside_it, ignore_errors=True)
        (self.out / "default").mkdir(parents=True)
        self.lead_dir("alice-web").symlink_to(inside_it, target_is_directory=True)      # the id's own directory
        (self.out / "staging").symlink_to(inside_it, target_is_directory=True)           # its group's
        linked = self.dir / "a-link"
        linked.symlink_to(inside_it, target_is_directory=True)                           # and the one given as OUT
        self.two_groups()
        for more, out in ((("--group", "default"), self.out), (("--group", "staging"), self.out),
                          (("--group", "default"), linked)):
            superuser = self.another if "staging" in more else self.superuser
            code, printed = self.key_tool("new-key", "alice-web", *more, superuser=superuser, out=out)
            with self.subTest(more=more, out=out.name):
                self.assertStopped(code, printed)
                self.assertEqual((inside_it.exists(), self.puts), (False, []))
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        self.lead_dir("bob-docs").symlink_to(elsewhere, target_is_directory=True)        # a link to a place outside
        self.assertEqual(self.key_tool("new-key", "bob-docs", "--group", "default")[0], 0)
        self.assertEqual(sorted(p.name for p in elsewhere.iterdir()), ["bob-docs-entry-1.json", "bob-docs-private.pem"])

    def test_a_second_run_for_an_id_is_turned_away_while_the_first_goes_on(self):
        """R8.16: two at once could choose one serial, or one could undo what
        the other made. The first run here is a process of its own, held where
        openssl waits to be told the new key's passphrase."""
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)   # a key file for the second run to bring
        bobs = self.private("bob-docs")
        told_later = self.dir / "told-later"
        os.mkfifo(told_later)
        first = subprocess.Popen(
            [sys.executable, str(TOOLS / "grange_key.py"), "new-key", "--id=alice-web", "--superuser-private-key",
             str(self.superuser), "--superuser-passphrase-from", "env:GK_SUPERUSER", "--env-file", str(self.env),
             "--grange-url", self.url, "--out", str(self.out), "--new-passphrase-from",
             f"file:{told_later}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env=toolsupport.command_env(), cwd=str(self.dir))
        self.addCleanup(first.stdout.close)
        self.addCleanup(first.wait)
        self.addCleanup(first.kill)
        telling = None
        waited_until = time.monotonic() + 30
        while telling is None:                                         # until openssl has opened it to read
            try:
                telling = os.open(told_later, os.O_WRONLY | os.O_NONBLOCK)
            except OSError:
                if first.poll() is not None or time.monotonic() > waited_until:
                    self.fail("the first run did not come to ask for the passphrase")
                time.sleep(0.02)
        try:
            code, printed = self.key_tool("reload-key", "alice-web", "--private-key", bobs, "--replace")
            self.assertStopped(code, printed)
            self.assertEqual((self.remembered(), self.puts), ([("bob-docs", 1)], ["/v1/key"]))
            self.assertEqual(self.key_tool("reload-key", "bob-docs", "--private-key", bobs)[0], 0)    # another id
        finally:
            os.write(telling, (PASSPHRASES["GK_LEAD"] + "\n").encode())
            os.close(telling)
        printed = first.communicate(timeout=60)[0]
        self.assertEqual(first.returncode, 0, printed)
        self.assertEqual((self.files("alice-web"), self.remembered()),
                         (["alice-web-entry-1.json", "alice-web-private.pem"], [("alice-web", 1), ("bob-docs", 1)]))
        self.assertEqual(parse_key_entry(self.entry("alice-web", 1)).public_key,
                         self.public_half(self.private("alice-web")))
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))
        self.assertEqual(code, 0, printed)                             # and nothing holds it now

    @unittest.skipUnless(shutil.which("make"), "no `make` command here")
    def test_replace_is_asked_for_with_one_and_nothing_else(self):
        """The make targets pass --replace for REPLACE=1 alone, and --group
        for GROUP=. `make -n` prints the command and does not run it; the
        token is given so that nothing is asked for one."""
        def passed(target: str, *settings: str) -> list:
            done = subprocess.run(["make", "-n", "-C", str(TOOLS.parent), target, "ID=alice-web", "PRIVATE_KEY=a.pem",
                                   "SUPERUSER_PRIVATE_KEY=s.pem", "GITHUB_TOKEN=unused", *settings],
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                  env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"))
            return [text for text in done.stdout.splitlines() if "grange_key.py" in text][-1].split()

        def replace(*settings: str) -> bool:
            return "--replace" in passed("reload-key", *settings)
        self.assertEqual([replace(), replace("REPLACE=0"), replace("REPLACE="), replace("REPLACE=no"),
                          replace("REPLACE=true"), replace("REPLACE=1")], [False, False, False, False, False, True])
        for target in ("new-key", "reload-key", "remove-key"):
            plain = passed(target)
            self.assertIn(f"{target} --id=\"alice-web\"", " ".join(plain))
            self.assertFalse([word for word in plain if word.startswith("--group")])
            self.assertIn('--group="staging"', passed(target, "GROUP=staging"))
        self.assertNotIn("--replace", passed("new-key", "REPLACE=1"))
        for target in ("new-key", "reload-key", "remove-key"):         # READ_ONLY is passed on for 1 alone (R8.16)
            self.assertEqual(["--read-only" in passed(target, *setting) for setting in
                              ((), ("READ_ONLY=0",), ("READ_ONLY=",), ("READ_ONLY=yes",), ("READ_ONLY=1",))],
                             [False, False, False, False, True], target)
        removing = passed("remove-key", "REPLACE=1", "SERIAL=4", "OUT=/elsewhere")
        self.assertEqual([word for word in removing if word.startswith(("--replace", "--private-key"))], [])
        self.assertTrue({'--serial="4"', '--out="/elsewhere"'} <= set(removing), removing)
        makefile = (TOOLS.parent / "Makefile").read_text()             # and what it says above them names them all
        above = makefile[:makefile.index("\nKEY_TOOL")]
        new_key, _, rest = above[above.rindex("#   make new-key "):].partition("#   make reload-key ")
        reload_key, _, remove_key = rest.partition("#   make remove-key ")
        self.assertNotIn("PRIVATE_KEY=<file> SUPERUSER", remove_key)   # it reads no key of the lead agent's
        for said, settings in ((new_key, ()), (reload_key, ("PRIVATE_KEY", "REPLACE")), (remove_key, ())):
            for setting in ("ID", "SUPERUSER_PRIVATE_KEY", "GROUP", "OUT", "SERIAL", *settings):
                self.assertRegex(said, rf"(?:^|[ \[]){setting}=", setting)

    def test_the_env_file_is_read_as_compose_reads_it(self):
        """A comment after a value is not part of it, and it begins at a `#`
        with a space before it; a `#` inside quotes is part of the value; and
        in double quotes a backslash keeps what follows it, with `\\n`, `\\r`
        and `\\t` a newline, a return and a tab. The six rows from `"a\\tb"` on
        are what Docker Compose 5.8.1 itself gave for each of them."""
        for text, value in (("team", "team"), ("team # the mesh's name", "team"),
                            ("team#one", "team#one"), ('"team # one"', "team # one"),
                            ("'team # one' # note", "team # one"), ('"team" # note', "team"), ("", ""),
                            ("  spaced  ", "spaced"), ("# only a comment", "# only a comment"),
                            ('"a\\tb"', "a\tb"), ('"a\\nb"', "a\nb"), ("abc\t# note", "abc\t# note"),
                            ("abc # note", "abc"), ('"q\\"r"', 'q"r'), ('"x\\\\y"', "x\\y"),
                            ('"a\\rb"', "a\rb"),
                            ('"a \\"team\\" # one" # note', 'a "team" # one'), ('"back\\\\slash"', "back\\slash"),
                            ("'{\"default\": null}'", '{"default": null}'), ('{"default": null}', '{"default": null}'),
                            ('"{\\"default\\": null}"', '{"default": null}')):
            self.assertEqual(grange_key.env_value(text), value, text)
        self.env.write_text('GRANGE_GROUP="de\\tfault"\n' f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
        self.assertEqual(grange_key.read_env(self.env)["GRANGE_GROUP"], "de\tfault")
        code, printed = self.key_tool("new-key", "alice-web")          # a tab in it, and so not a group's name
        self.assertStopped(code, printed)
        self.assertIn("GRANGE_GROUP", printed)
        self.assertEqual((len(printed.strip().splitlines()), self.out.exists(), self.puts), (1, False, []), printed)
        self.env.write_text(f"GRANGE_GROUP=default # the group's name\n"
                            f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public} # public, not a secret\n"
                            f"GRANGE_PORT=   # empty means the default\n")
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual((code, parse_key_entry(self.entry("alice-web", 1)).group), (0, "default"), printed)
        self.assertEqual(grange_key.read_env(self.env)["GRANGE_PORT"], "")
        groups = json.dumps({"default": self.superuser_public})        # in single quotes, or in none (R5.39),
        escaped = groups.replace('"', '\\"')                           # or in double ones, as compose has JSON there
        for line in (f"GRANGE_GROUPS='{groups}'", f"GRANGE_GROUPS='{groups}' # one group", f"GRANGE_GROUPS={groups}",
                     f"GRANGE_GROUPS={groups} # one group", f'GRANGE_GROUPS="{escaped}"',
                     f'GRANGE_GROUPS="{escaped}" # one group'):
            self.env.write_text(f"# the groups\n\n{line}\nGRANGE_SUPERUSER_PUBLIC_KEY={self.another_public}\n")
            code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))
            self.assertEqual(code, 0, line[:20] + line[-20:] + printed)

    def test_a_grange_that_does_not_answer(self):
        """The entry is written and the key kept, and `reload-key` puts it
        when the grange is there again."""
        self.stop()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])
        self.assertIn(str(self.private("alice-web")), printed)
        self.start()
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1)]), printed)
        code, printed = self.key_tool("new-key", "bob-docs", url="https://127.0.0.1:1")   # nor does one that is nowhere
        self.assertStopped(code, printed)
        self.assertEqual((self.files("bob-docs"), self.puts), (["bob-docs-entry-1.json", "bob-docs-private.pem"],
                                                               ["/v1/key"]))
        self.assertIn(str(self.private("bob-docs")), printed)

    def test_what_it_is_told_is_checked_before_anything_is_made(self):
        for lead in ("Alice", "", "alice.web", "-alice", "alice-", "alice web", "a" * 57):
            code, printed = self.key_tool("new-key", lead)
            self.assertStopped(code, printed)
            self.assertIn("lead agent id", printed)
        code, printed = self.key_tool("new-key", "alice-web", superuser=self.dir / "nowhere.pem")
        self.assertStopped(code, printed)
        self.assertIn("SUPERUSER_PRIVATE_KEY", printed)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.dir / "nowhere.pem")
        self.assertStopped(code, printed)
        self.assertIn("PRIVATE_KEY", printed)
        for env in (b"GRANGE_ID=djp3\n", b"GRANGE_SUPERUSER_PUBLIC_KEY=ml-dsa-44:AAAA\n",
                    b"GRANGE_SUPERUSER_PUBLIC_KEY=" + self.superuser_public.encode() + b"\nGRANGE_ID=\xff\xfe\n"):
            self.env.write_bytes(env)                                  # no key, no key at all, and not text
            code, printed = self.key_tool("new-key", "alice-web")
            self.assertStopped(code, printed)
            self.assertEqual(len(printed.strip().splitlines()), 1, printed)
        self.env.write_text(f"GRANGE_ID=djp3\nGRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
        for url, said in (("not a url", "not a grange's address"), (self.url.replace("https", "http"), "HTTPS")):
            code, printed = self.key_tool("new-key", "alice-web", url=url)       # R3.15: an address is https://
            self.assertStopped(code, printed)
            self.assertIn(said, printed)
        self.env.unlink()                                              # and with no `.env` at all
        self.assertStopped(*self.key_tool("new-key", "alice-web"))
        self.assertEqual((self.out.exists(), self.puts), (False, []))  # no key was made for any of these

    def test_no_put_writes_the_entry_and_puts_nothing(self):
        code, printed = self.key_tool("new-key", "alice-web", "--no-put")
        self.assertEqual((code, self.remembered(), self.puts, self.files("alice-web")),
                         (0, [], [], ["alice-web-entry-1.json", "alice-web-private.pem"]), printed)
        self.assertTrue(parse_key_entry(self.entry("alice-web", 1)).verified_by(self.superuser_public))
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"), "--no-put")
        self.assertEqual((code, self.remembered(), self.puts, self.files("alice-web")),
                         (0, [], [], ["alice-web-entry-1.json", "alice-web-private.pem"]), printed)
        self.assertEqual(self.ask("PUT", "/v1/key", self.entry("alice-web", 1))[0], 204)   # for whoever puts it later

    def test_a_public_key_line_and_the_form_openssl_reads(self):
        self.assertEqual(grange_key.public_line((self.tmp / "superuser-public.pem").read_text()), self.superuser_public)
        self.assertEqual(grange_key.public_line(grange_key.public_pem(self.superuser_public)), self.superuser_public)
        self.assertEqual(len(self.superuser_public), 1762)
        with self.assertRaises(grange_key.Stop):
            grange_key.public_line("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
        with self.assertRaises(grange_key.Stop):
            grange_key.public_pem("ml-dsa-44:AAAA")

    def test_an_openssl_older_than_3_5_is_said_before_anything_is_made(self):
        """R8.16: the `openssl` command, version 3.5 or later."""
        for path in (self.an_openssl_too_old(), str(self.dir)):        # an older one, and none at all
            with mock.patch.dict(os.environ, {"PATH": path}):
                code, printed = self.key_tool("new-key", "alice-web")
            self.assertStopped(code, printed)
            self.assertIn("3.5", printed)
        self.assertEqual((self.out.exists(), self.puts), (False, []))

    def test_at_a_terminal_openssl_asks_for_each_passphrase_and_shows_none(self):
        """The example of R8.16: for `new-key` a new passphrase twice and the
        super user key's three times, to read what the grange remembers, to
        sign the entry, and to put it; for `reload-key` the agent key's once
        and the super user key's three times. The tool is given no source for
        any of them here, so openssl asks. The call that reads is signed
        first, so the super user key's passphrase is the first asked for."""
        def run(command: str, lead: str, typed: list, *more) -> tuple:
            return at_a_terminal([sys.executable, TOOLS / "grange_key.py", command, f"--id={lead}", "--env-file",
                                  self.env, "--superuser-private-key", self.superuser, "--grange-url", self.url,
                                  "--out", self.out, *more], typed, self.dir)
        typed, superusers = PASSPHRASES["GK_TYPED"], PASSPHRASES["GK_SUPERUSER"]
        code, shown, asked = run("new-key", "alice-web", [superusers, typed, typed, superusers, superusers])
        self.assertEqual((code, asked, self.remembered()), (0, 5, [("alice-web", 1)]), shown)
        alice = self.private("alice-web")
        self.assertEqual(parse_key_entry(self.entry("alice-web", 1)).public_key,
                         self.public_half(alice, "env:GK_TYPED"))
        self.assertIn(str(alice), shown)
        again = run("reload-key", "alice-web", [superusers, typed, superusers, superusers], "--private-key", alice)
        self.assertEqual((again[0], again[2], self.remembered(), self.puts),
                         (0, 4, [("alice-web", 1)], ["/v1/key"] * 2), again[1])
        mistyped = run("reload-key", "alice-web", [superusers, PASSPHRASES["GK_WRONG"]], "--private-key", alice)
        self.assertEqual((mistyped[0], mistyped[2]), (1, 2), mistyped[1])
        unlike = run("new-key", "bob-docs", [superusers, typed, PASSPHRASES["GK_WRONG"]])    # the second time, another
        self.assertEqual((unlike[0], unlike[2], self.files("bob-docs")), (1, 3, []), unlike[1])
        self.assertEqual((self.remembered(), self.puts), ([("alice-web", 1)], ["/v1/key"] * 2))
        for text in (shown, again[1], mistyped[1], unlike[1]):
            for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(alice), *inside(self.superuser)):
                self.assertNotIn(secret, text)

    def test_it_runs_as_a_command(self):
        """As `make new-key` runs it: a process of its own, with its exit code
        and one line on standard error when it stops."""
        command = [sys.executable, str(TOOLS / "grange_key.py"), "new-key", "--id=alice-web",
                   "--superuser-private-key", str(self.superuser), "--superuser-passphrase-from", "env:GK_SUPERUSER",
                   "--new-passphrase-from", "env:GK_LEAD", "--env-file", str(self.env), "--grange-url", self.url,
                   "--out", str(self.out)]
        for code, lines in ((0, 0), (1, 1)):                           # the second finds the private key there
            done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
                                  env=toolsupport.command_env(), cwd=str(self.dir))
            self.assertEqual((done.returncode, len(done.stderr.splitlines())), (code, lines), done.stdout + done.stderr)
        self.assertEqual((self.remembered(), self.puts), ([("alice-web", 1)], ["/v1/key"]))
        self.assertTrue(parse_key_entry(self.entry("alice-web", 1)).verified_by(self.superuser_public))


@toolsupport.needs_the_host
class RemoveKeyTest(ToolCase):
    """`make remove-key` (R8.16): a removal of a lead agent's key (R4.23), signed with the super user's key
    and sent to the local grange with `DELETE /v1/key` (R5.43)."""

    def with_a_key(self, lead: str = "alice-web") -> tuple:
        """The lead agent has a key and a statement on the board: (its private key file, its entry)."""
        self.assertEqual(self.key_tool("new-key", lead)[0], 0)
        private = self.private(lead)
        self.assertEqual(self.put_statement(self.signed(private, lead, 12, AGENTS)), 204)
        self.assertIn(lead, self.board())
        return private, parse_key_entry(self.entry(lead, 1))

    def test_it_signs_a_removal_with_the_next_serial_and_the_grange_takes_it(self):
        private, entry = self.with_a_key()
        kept = private.read_bytes()
        cursor = self.store.cursor
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.files("alice-web"),                                  # it deletes nothing
                         ["alice-web-entry-1.json", "alice-web-private.pem", "alice-web-removal-2.json"])
        written = self.removal("alice-web", 2)
        self.assertEqual(sorted(written), ["sig", "signed"])
        self.assertEqual(written["signed"], {"format_version": 1, "group": "default", "lead_agent": "alice-web",
                                             "key_serial": 2, "public_key": None})
        removal = parse_key_entry(written)                                         # well formed (R4.11)
        self.assertTrue(removal.removed)
        self.assertTrue(removal.verified_by(self.superuser_public))                # grange's own check (R4.12)
        self.assertFalse(removal.verified_by(self.another_public))
        self.assertTrue(checks(self.superuser_public, removal.sig, removal_text("default", "alice-web", 2)))
        self.assertFalse(checks(self.superuser_public, removal.sig,
                                key_text("default", "alice-web", 2, entry.public_key)))
        self.assertEqual((self.removals, self.puts), (["/v1/key"], ["/v1/key", "/v1/statement"]))
        self.assertEqual(self.store.key_entry("default", "alice-web"), removal)
        self.assertEqual((self.board(), self.remembered()), ({}, [("alice-web", 2)]))
        self.assertGreater(self.store.cursor, cursor)
        self.assertIsNone(self.listed("alice-web")["public_key_hash"])
        self.assertIn("204", printed)                                              # what the grange answered,
        self.assertRegex(printed, r"remembers.*\bserial 2\b.*no key")              # and what it now remembers
        self.assertEqual(self.put_statement(self.signed(private, "alice-web", 13, AGENTS)), 409)   # `key_removed`
        self.assertEqual(self.ask("PUT", "/v1/key", self.entry("alice-web", 1))[0], 409)          # the removed entry
        self.assertEqual(private.read_bytes(), kept)                               # the key file was not touched
        for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(private), *inside(self.superuser)):
            self.assertNotIn(secret, printed)

    def test_it_makes_no_key_and_reads_none_of_the_lead_agents(self):
        """openssl signs three times and checks once, and nothing else
        (R8.16): the call that reads what the grange remembers, the removal,
        whose signature is checked at once, and the call that sends it."""
        self.with_a_key()
        self.watch_openssl()
        self.assertEqual(self.key_tool("remove-key", "alice-web")[0], 0)
        did = self.openssl_did()
        self.assertEqual([what for what in did if what != "version"], ["-sign", "-sign", "-verify", "-sign"])

    def test_run_again_it_signs_the_same_removal(self):
        """A removal made again keeps its serial, so sending it again changes nothing where it is remembered,
        and a grange that has forgotten it takes it (R9.17)."""
        self.with_a_key()
        self.assertEqual(self.key_tool("remove-key", "alice-web")[0], 0)
        cursor = self.store.cursor
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered(), self.store.cursor), (0, [("alice-web", 2)], cursor), printed)
        self.assertEqual(self.files("alice-web"),
                         ["alice-web-entry-1.json", "alice-web-private.pem", "alice-web-removal-2.json"])
        self.assertEqual(self.removals, ["/v1/key"] * 2)
        self.start()                                                               # every grange has restarted
        self.assertEqual(self.ask("PUT", "/v1/key", self.entry("alice-web", 1))[0], 204)   # and the old entry is back
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 2)]), printed)
        self.assertIsNone(self.listed("alice-web")["public_key_hash"])

    def test_after_a_removal_a_key_gets_the_next_serial_whichever_key_it_is(self):
        """R4.23, R8.16: that is how a lead agent is given a key again. The same key, signed again, has serial
        3, and a new one after the next removal has serial 5."""
        private, entry = self.with_a_key()
        self.assertEqual(self.key_tool("remove-key", "alice-web")[0], 0)
        brought = self.dir / "brought-back.pem"
        shutil.copy(private, brought)
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", brought)    # no REPLACE needed
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 3)]), printed)
        again = parse_key_entry(self.entry("alice-web", 3))
        self.assertEqual(again.public_key, entry.public_key)
        self.assertIsNotNone(self.listed("alice-web")["public_key_hash"])
        self.assertEqual(self.put_statement(self.signed(brought, "alice-web", 1, AGENTS, key_serial=1)), 409)
        self.assertEqual(self.put_statement(self.signed(brought, "alice-web", 1, AGENTS, key_serial=3)), 204)
        self.assertIn("alice-web", self.board())
        self.assertEqual(self.key_tool("remove-key", "alice-web")[0], 0)
        self.assertEqual((self.remembered(), self.board()), ([("alice-web", 4)], {}))
        private.rename(self.dir / "handed-over.pem")
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 5)]), printed)
        self.assertNotEqual(parse_key_entry(self.entry("alice-web", 5)).public_key, entry.public_key)

    def test_the_removal_files_count_when_the_grange_has_forgotten(self):
        """The serial is worked out from the files as well, since a grange forgets on a restart."""
        private, _ = self.with_a_key()
        self.assertEqual(self.key_tool("remove-key", "alice-web")[0], 0)
        self.start()
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", private)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 3)]), printed)

    def test_with_no_entry_anywhere_it_stops_unless_the_serial_is_given(self):
        code, printed = self.key_tool("remove-key", "bob-docs")
        self.assertStopped(code, printed)
        self.assertIn("SERIAL=", printed)
        self.assertEqual((self.tree(), self.removals, self.remembered()), ([], [], []))
        code, printed = self.key_tool("remove-key", "bob-docs", "--serial", "4")
        self.assertEqual((code, self.tree(), self.remembered()),
                         (0, ["default/bob-docs/bob-docs-removal-4.json"], [("bob-docs", 4)]), printed)
        self.assertTrue(parse_key_entry(self.removal("bob-docs", 4)).verified_by(self.superuser_public))

    def test_what_the_grange_alone_remembers_is_enough(self):
        """With no file here: the serial after the one the local grange remembers."""
        self.with_a_key()
        shutil.rmtree(self.lead_dir("alice-web"))
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.files("alice-web"), self.remembered()),
                         (0, ["alice-web-removal-2.json"], [("alice-web", 2)]), printed)

    def test_a_serial_that_an_entry_has_had_is_not_given_to_a_removal_nor_a_removals_to_a_key(self):
        """R4.14: two entries must not share a serial."""
        private, _ = self.with_a_key()
        code, printed = self.key_tool("remove-key", "alice-web", "--serial", "1")
        self.assertStopped(code, printed)
        self.assertEqual((self.removals, self.remembered()), ([], [("alice-web", 1)]))
        self.assertEqual(self.key_tool("remove-key", "alice-web", "--serial", "7")[0], 0)
        self.assertEqual(self.remembered(), [("alice-web", 7)])
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", private, "--serial", "7")
        self.assertStopped(code, printed)
        self.assertEqual(self.remembered(), [("alice-web", 7)])

    def test_a_serial_that_is_not_higher_is_refused_by_the_grange_and_said(self):
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", "9")[0], 0)
        shutil.rmtree(self.lead_dir("alice-web"))                                  # only the grange knows of 9
        code, printed = self.key_tool("remove-key", "alice-web", "--serial", "3")
        self.assertEqual(code, 1, printed)
        self.assertIn("409", printed)
        self.assertEqual(self.remembered(), [("alice-web", 9)])
        self.assertIsNotNone(self.listed("alice-web")["public_key_hash"])

    def test_a_super_user_key_that_is_not_the_one_in_env_stops_it_with_nothing_sent(self):
        self.with_a_key()
        code, printed = self.key_tool("remove-key", "alice-web", superuser=self.another)
        self.assertStopped(code, printed)
        self.assertIn("does not check", printed)
        self.assertEqual((self.removals, self.remembered()), ([], [("alice-web", 1)]))
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])
        self.assertIn("alice-web", self.board())

    def test_a_removal_in_a_second_group_is_signed_by_that_groups_super_user(self):
        self.two_groups()
        self.assertEqual(self.key_tool("new-key", "alice-web", "--group", "default")[0], 0)
        self.assertEqual(self.key_tool("new-key", "alice-web", "--group", "staging", superuser=self.another)[0], 0)
        code, printed = self.key_tool("remove-key", "alice-web")                   # several groups, and none named
        self.assertStopped(code, printed)
        self.assertIn("GROUP=", printed)
        code, printed = self.key_tool("remove-key", "alice-web", "--group", "staging", superuser=self.another)
        self.assertEqual(code, 0, printed)
        self.assertEqual((self.remembered("default"), self.remembered("staging")),
                         ([("alice-web", 1)], [("alice-web", 2)]))
        removal = parse_key_entry(self.removal("alice-web", 2, group="staging"))
        self.assertEqual((removal.group, removal.verified_by(self.another_public),
                          removal.verified_by(self.superuser_public)), ("staging", True, False))
        self.assertIsNone(self.listed("alice-web", "staging")["public_key_hash"])
        self.assertIsNotNone(self.listed("alice-web", "default")["public_key_hash"])

    def test_a_grange_that_does_not_answer(self):
        """The removal is written, and running the command again sends it when the grange is there."""
        self.with_a_key()
        entry = self.entry("alice-web", 1)
        self.stop()
        code, printed = self.key_tool("remove-key", "alice-web", "--serial", "2")
        self.assertEqual(code, 1, printed)
        self.assertIn("did not answer", printed)
        self.assertIn("make remove-key", printed)
        self.assertIn("alice-web-removal-2.json", self.files("alice-web"))
        self.start()
        self.assertEqual(self.ask("PUT", "/v1/key", entry)[0], 204)
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered(), self.removals), (0, [("alice-web", 2)], ["/v1/key"]), printed)

    def test_no_put_writes_the_removal_and_sends_nothing(self):
        self.with_a_key()
        code, printed = self.key_tool("remove-key", "alice-web", "--no-put")
        self.assertEqual((code, self.removals, self.remembered()), (0, [], [("alice-web", 1)]), printed)
        self.assertEqual(self.ask("DELETE", "/v1/key", self.removal("alice-web", 2))[0], 204)   # for whoever sends it
        self.assertEqual(self.remembered(), [("alice-web", 2)])

    def test_what_it_is_told_is_checked_before_anything_is_signed(self):
        for lead in ("Alice", "", "alice.web", "a" * 57):
            code, printed = self.key_tool("remove-key", lead)
            self.assertStopped(code, printed)
            self.assertIn("lead agent id", printed)
        code, printed = self.key_tool("remove-key", "alice-web", superuser=self.dir / "nowhere.pem")
        self.assertStopped(code, printed)
        self.assertIn("SUPERUSER_PRIVATE_KEY", printed)
        self.assertEqual((self.out.exists(), self.removals), (False, []))

    def test_at_a_terminal_openssl_asks_for_the_super_user_keys_passphrase_alone(self):
        """The example of R8.16: he is asked for the super user key's
        passphrase three times, and for no other."""
        self.with_a_key()
        code, shown, asked = at_a_terminal(
            [sys.executable, TOOLS / "grange_key.py", "remove-key", "--id=alice-web", "--env-file", self.env,
             "--superuser-private-key", self.superuser, "--grange-url", self.url, "--out", self.out],
            [PASSPHRASES["GK_SUPERUSER"]] * 3, self.dir)
        self.assertEqual((code, asked, self.remembered()), (0, 3, [("alice-web", 2)]), shown)
        for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(self.superuser)):
            self.assertNotIn(secret, shown)


@toolsupport.needs_the_host
class HeardFromTheGroupTest(ToolCase):
    """R8.16, decision 91: what the local grange remembers counts only when it has had a successful exchange
    about the group in the last 30 seconds, or no peer may carry the group. Otherwise the tool waits up to 15
    seconds for an exchange, and then stops before it makes or signs anything, unless SERIAL= is given. The
    grange here is in touch with one peer that carries the group until a test says otherwise, and the wait is
    made short."""

    def setUp(self):
        super().setUp()
        self.view = toolsupport.GroupView(last_ok_age_s=1.0)
        self.start(group_view=self.view)
        for name, value in (("GROUP_WAIT_SECONDS", 1.0), ("GROUP_POLL_SECONDS", 0.05)):
            patcher = mock.patch.object(grange_key, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_grange_in_touch_with_the_group_is_counted_on_without_a_wait(self):
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1)]), printed)
        self.view.last_ok_age_s = 30.0                                  # the last 30 seconds, the 30th included
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 2)]), printed)
        self.assertNotIn("waiting", printed)

    def test_a_removal_from_a_grange_cut_off_from_the_group_is_not_signed(self):
        """The example of R8.16: Don's grange has been off the tailnet for an hour and remembers serial 1. The
        removal would get serial 2, which another machine may already have given a key, so nothing is signed."""
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.view.last_ok_age_s = 3600.0
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertIn("waiting up to", printed)
        self.assertIn("3600 seconds ago", printed)
        self.assertIn("SERIAL=", printed)
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])
        self.assertEqual((self.removals, self.remembered()), ([], [("alice-web", 1)]))

    def test_an_exchange_older_than_30_seconds_is_not_enough(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.view.last_ok_age_s = 31.0
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertEqual((self.removals, self.remembered()), ([], [("alice-web", 1)]))

    def test_no_key_is_made_while_the_grange_has_not_heard_from_the_group_since_it_started(self):
        self.view.last_ok_age_s = None
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertIn("since it started", printed)
        self.assertEqual((self.tree(), self.puts, self.remembered()), ([], [], []))

    def test_reload_key_waits_for_the_group_too(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.view.last_ok_age_s = None
        code, printed = self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))
        self.assertStopped(code, printed)
        self.assertEqual(self.puts, ["/v1/key"])                       # the first put, and no second

    def test_it_goes_on_once_the_grange_hears_from_the_group(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.view.last_ok_age_s = None
        heard = threading.Timer(0.2, setattr, (self.view, "last_ok_age_s", 0.1))
        heard.start()
        self.addCleanup(heard.cancel)
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 2)]), printed)
        self.assertIn("waiting up to", printed)
        self.assertIn("going on", printed)

    def test_with_no_peer_that_may_carry_the_group_there_is_no_one_to_hear_from(self):
        self.view.last_ok_age_s = None
        self.view.carries = [False, False]                              # both said they carry other groups
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 1)]), printed)
        self.view.carries = []                                          # alone on the tailnet
        code, printed = self.key_tool("remove-key", "alice-web")
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 2)]), printed)
        self.assertNotIn("waiting", printed)
        self.view.carries = [False, None]                               # one not yet known
        code, printed = self.key_tool("new-key", "bob-docs")
        self.assertStopped(code, printed)
        self.assertEqual(self.remembered(), [("alice-web", 2)])

    def test_with_the_serial_given_it_does_not_wait(self):
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.view.last_ok_age_s = None
        with mock.patch.object(grange_key, "GROUP_WAIT_SECONDS", 60.0):
            started = time.monotonic()
            code, printed = self.key_tool("remove-key", "alice-web", "--serial", "5")
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual((code, self.remembered()), (0, [("alice-web", 5)]), printed)
        self.assertNotIn("waiting", printed)


@toolsupport.needs_the_host
class ReadOnlyAgentTest(ToolCase):
    """R8.16, R4.24: READ_ONLY=1 with any of the three commands says that ID
    is a read-only agent's. The key is made the same way and is the same kind
    of key. What differs is the entry, which names a `read_only_agent` and is
    signed over a text of its own, and a removal likewise."""

    def test_new_key_makes_the_same_pair_and_an_entry_that_names_a_read_only_agent(self):
        code, printed = self.key_tool("new-key", "alice-frolic", "--read-only")
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.tree(), ["default/alice-frolic/alice-frolic-entry-1.json",   # the same names and place
                                       "default/alice-frolic/alice-frolic-private.pem"])
        written = self.entry("alice-frolic", 1)
        public_key = written["signed"].pop("public_key")
        self.assertEqual(written["signed"],
                         {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic", "key_serial": 1})
        entry = parse_key_entry(self.entry("alice-frolic", 1))
        self.assertEqual((entry.kind, entry.agent_id), (keys.READ_ONLY_AGENT, "alice-frolic"))
        self.assertTrue(entry.verified_by(self.superuser_public))
        text = read_only_key_text("default", "alice-frolic", 1, public_key)        # written out from R4.24
        self.assertTrue(checks(self.superuser_public, entry.sig, text))
        self.assertFalse(checks(self.superuser_public, entry.sig, key_text("default", "alice-frolic", 1, public_key)))
        self.assertEqual(public_key, self.public_half(self.private("alice-frolic")))
        self.assertIn("ENCRYPTED", self.private("alice-frolic").read_text())       # a passphrase, as any key has
        self.assertEqual(self.listed("alice-frolic", kind="read_only_agent"),
                         {"read_only_agent": "alice-frolic", "key_serial": 1,
                          "public_key_hash": keys.key_hash(public_key)})
        self.assertEqual((self.remembered(), self.board()), ([], {}))              # no lead agent, and on no board
        self.assertIn("read-only agent", printed)
        self.assertIn("entry file", printed)                                       # it goes with the key (R8.16)

    def test_a_lead_agents_entry_says_that_its_entry_file_goes_with_the_key(self):
        """R8.16 (Don, 2026-12-27): the entry file goes with the key, and the tool says so when it ends."""
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual(code, 0, printed)
        self.assertIn("entry file", printed)
        self.assertIn("no secret", printed)

    def test_reload_key_keeps_the_serial_and_a_new_key_takes_the_next(self):
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only")[0], 0)
        frolics = self.private("alice-frolic")
        code, printed = self.key_tool("reload-key", "alice-frolic", "--read-only", "--private-key", frolics)
        self.assertEqual((code, self.listed("alice-frolic", kind="read_only_agent")["key_serial"]), (0, 1), printed)
        self.start()                                                   # a grange that has forgotten
        code, printed = self.key_tool("reload-key", "alice-frolic", "--read-only", "--private-key", frolics)
        self.assertEqual((code, self.listed("alice-frolic", kind="read_only_agent")["key_serial"]), (0, 1), printed)
        frolics.rename(self.dir / "handed-over.pem")
        code, printed = self.key_tool("new-key", "alice-frolic", "--read-only")
        self.assertEqual((code, self.listed("alice-frolic", kind="read_only_agent")["key_serial"]), (0, 2), printed)

    def test_reload_key_stops_at_a_key_other_than_the_one_the_grange_remembers(self):
        """The tool learns which key the grange remembers from `public_key_hash` in /v1/mesh (R8.16)."""
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only")[0], 0)
        self.assertEqual(self.key_tool("new-key", "alice-grange-viz", "--read-only")[0], 0)
        other = self.private("alice-grange-viz")
        code, printed = self.key_tool("reload-key", "alice-frolic", "--read-only", "--private-key", other)
        self.assertStopped(code, printed)
        self.assertIn("REPLACE=1", printed)
        code, printed = self.key_tool("reload-key", "alice-frolic", "--read-only", "--private-key", other, "--replace")
        self.assertEqual((code, self.listed("alice-frolic", kind="read_only_agent")["key_serial"]), (0, 2), printed)

    def test_remove_key_signs_a_removal_over_its_own_text_and_the_grange_takes_it(self):
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only")[0], 0)
        code, printed = self.key_tool("remove-key", "alice-frolic", "--read-only")
        self.assertEqual(code, 0, printed)
        written = self.removal("alice-frolic", 2)
        self.assertEqual(written["signed"], {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic",
                                             "key_serial": 2, "public_key": None})
        self.assertTrue(checks(self.superuser_public, written["sig"],
                               read_only_removal_text("default", "alice-frolic", 2)))
        self.assertFalse(checks(self.superuser_public, written["sig"], removal_text("default", "alice-frolic", 2)))
        self.assertEqual(self.listed("alice-frolic", kind="read_only_agent"),
                         {"read_only_agent": "alice-frolic", "key_serial": 2, "public_key_hash": None})
        self.assertEqual(self.removals, ["/v1/key"])

    def test_an_id_is_given_to_one_kind(self):
        """R8.16, R4.24: the tool stops when the id has files there of the
        other kind, or when the local grange remembers an entry of the other
        kind for it, before it makes a key or signs an entry."""
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only")[0], 0)
        for run in (("new-key", "alice-web", "--read-only"), ("remove-key", "alice-web", "--read-only"),
                    ("new-key", "alice-frolic"), ("remove-key", "alice-frolic"),
                    ("reload-key", "alice-frolic", "--private-key", self.private("alice-frolic"))):
            before = self.tree(), list(self.puts), list(self.removals)
            code, printed = self.key_tool(*run)
            with self.subTest(run=run):
                self.assertStopped(code, printed)
                self.assertIn("one kind", printed)
                self.assertEqual((self.tree(), self.puts, self.removals), before)
        # With the files gone the grange alone knows, and that is enough.
        shutil.rmtree(self.out)
        code, printed = self.key_tool("new-key", "alice-web", "--read-only")
        self.assertStopped(code, printed)
        self.assertIn("remembers an entry for alice-web as a lead agent", printed)
        self.assertEqual(self.tree(), [])
        # And with the grange gone the files alone know.
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)
        self.stop()
        code, printed = self.key_tool("new-key", "bob-docs", "--read-only")
        self.assertStopped(code, printed)
        self.assertIn("one kind", printed)

    def test_the_two_kinds_have_serials_of_their_own(self):
        """R4.24: an id means one thing among lead agents and another among
        read-only agents, each with its own serials. Here two ids, one of
        each kind: the serial of the one says nothing of the other's."""
        self.assertEqual(self.key_tool("new-key", "alice-web", "--serial", "7")[0], 0)
        code, printed = self.key_tool("new-key", "alice-frolic", "--read-only")
        self.assertEqual((code, self.listed("alice-frolic", kind="read_only_agent")["key_serial"]), (0, 1), printed)
        self.assertEqual(self.remembered(), [("alice-web", 7)])


@toolsupport.needs_the_host
class TheToolsOwnCallsTest(ToolCase):
    """R8.16, R5.44: every call is signed, and the tool signs its calls with
    the super user's private key. It signs two: one reads /v1/mesh for the
    group, and one puts the entry or sends the removal."""

    def signed_by_the_super_user(self, call: tuple, body: bytes = b"") -> None:
        """A call the in-process grange saw carries a super user's four
        headers. That its signature checked is the grange's own answer."""
        method, target, kind, signed_at = call
        self.assertEqual(kind, "superuser", call)
        self.assertRegex(signed_at, r"^[1-9][0-9]{12}$")
        self.assertLess(abs(int(signed_at) - toolsupport.now_ms()), 60_000)

    def test_it_makes_two_calls_and_each_is_signed_with_the_super_user_key(self):
        for run, last in ((("new-key", "alice-web"), ("PUT", "/v1/key")),
                          (("reload-key", "alice-web", "--private-key", None), ("PUT", "/v1/key")),
                          (("remove-key", "alice-web"), ("DELETE", "/v1/key"))):
            run = tuple(self.private("alice-web") if word is None else word for word in run)
            del self.calls[:]
            code, printed = self.key_tool(*run)
            with self.subTest(run=run[0]):
                self.assertEqual(code, 0, printed)
                self.assertEqual([call[:2] for call in self.calls], [("GET", "/v1/mesh?group=default"), last])
                for call in self.calls:
                    self.signed_by_the_super_user(call)
        self.assertEqual(self.stats.signature_refusals, 0)             # the grange refused none of them

    def test_it_asks_for_nothing_but_the_mesh_of_the_group(self):
        """Up to release 1.2.0 the tool read /v1/mesh/gossip as well. The
        serial and the hash of the key in /v1/mesh are all it needs (R8.16),
        so that three signatures are enough."""
        self.two_groups()
        code, printed = self.key_tool("new-key", "alice-web", "--group", "staging", superuser=self.another)
        self.assertEqual(code, 0, printed)
        self.assertEqual([call[:2] for call in self.calls], [("GET", "/v1/mesh?group=staging"), ("PUT", "/v1/key")])
        self.assertFalse([call for call in self.calls if "gossip" in call[1]])

    def test_openssl_signs_three_times_in_a_run(self):
        """R8.16 (Don, 2026-12-27): with the entry itself that is three
        signatures by the super user's key in a run, and openssl asks for
        that key's passphrase at each."""
        self.watch_openssl()
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual([what for what in self.openssl_did() if what != "version"],
                         ["-sign", "genpkey", "-sign", "-verify", "-sign"])
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.private("alice-web"))[0], 0)
        self.assertEqual([what for what in self.openssl_did() if what != "version"],
                         ["-sign", "pkey", "-sign", "-verify", "-sign"])

    def test_the_signature_of_a_call_is_over_the_text_of_r5_45(self):
        """The text is written out here from R5.45, and the grange's own
        check of a signature is asked whether the tool's is over it."""
        seen = []
        real = grange_key.Grange.send

        def watching(grange, method, target, data=None, headers=None):
            seen.append((method, target, data or b"", dict(headers or {})))
            return real(grange, method, target, data, headers)
        with mock.patch.object(grange_key.Grange, "send", watching):
            self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual(len(seen), 2)
        for method, target, data, headers in seen:
            self.assertEqual(sorted(name for name in headers if name.startswith("Grange-")),
                             ["Grange-Group", "Grange-Signature", "Grange-Signed-At", "Grange-Signer-Kind"])
            text = call_text(Caller("default", "superuser"), int(headers["Grange-Signed-At"]), method, target, data)
            self.assertTrue(checks(self.superuser_public, headers["Grange-Signature"], text), (method, target))
        self.assertEqual(json.loads(seen[1][2]), self.entry("alice-web", 1))        # the body put is the entry file's

    def test_a_grange_that_did_not_answer_the_read_is_not_asked_again(self):
        """R8.16: the tool signs no second call, writes the entry file, and
        says that the entry was not put."""
        self.stop()
        self.watch_openssl()
        code, printed = self.key_tool("new-key", "alice-web")
        self.assertEqual(code, 1, printed)
        self.assertIn("did not answer", printed)
        self.assertEqual([what for what in self.openssl_did() if what != "version"],
                         ["-sign", "genpkey", "-sign", "-verify"])              # the read, the key, the entry
        self.assertEqual(self.files("alice-web"), ["alice-web-entry-1.json", "alice-web-private.pem"])

    def test_a_grange_that_refuses_the_read_stops_it_before_anything_is_made(self):
        """R8.16: a grange that refuses the first call stops the tool before
        it makes or signs anything else, with the grange's refusal said. Here
        the key that signs is not the super user's of the group: 401,
        `signature_invalid` (R5.46)."""
        self.watch_openssl()
        code, printed = self.key_tool("new-key", "alice-web", superuser=self.another)
        self.assertStopped(code, printed)
        self.assertIn("401", printed)
        self.assertIn("signature_invalid", printed)
        self.assertEqual([what for what in self.openssl_did() if what != "version"], ["-sign"])
        self.assertEqual((self.tree(), self.puts, self.remembered()), ([], [], []))
        self.assertEqual(self.stats.signature_refusals, 1)

    def test_while_it_waits_for_the_group_it_sends_the_same_signed_call_again(self):
        """R8.16: a grange answers a call for as long as its time of signing
        is within 60 seconds (R5.46), so the wait costs no signature."""
        view = toolsupport.GroupView(last_ok_age_s=None)
        self.start(group_view=view)
        self.watch_openssl()
        with mock.patch.object(grange_key, "GROUP_WAIT_SECONDS", 0.5), \
                mock.patch.object(grange_key, "GROUP_POLL_SECONDS", 0.05):
            code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        reads = [call for call in self.calls if call[:2] == ("GET", "/v1/mesh?group=default")]
        self.assertGreater(len(reads), 2)
        self.assertEqual(len(reads), len(self.calls))                  # and nothing else was asked
        self.assertEqual(len({call[3] for call in reads}), 1)          # one time of signing: one signature
        self.assertEqual([what for what in self.openssl_did() if what != "version"], ["-sign"])

    def test_a_signature_that_took_too_long_is_made_again(self):
        """R5.46 gives a call 60 seconds from when it was signed, and the
        time is written before openssl asks for the passphrase. A passphrase
        typed slowly uses that up, so the tool signs the call afresh, and
        gives up after three tries with nothing sent."""
        self.watch_openssl()
        with mock.patch.object(grange_key, "SIGNING_SECONDS", -1.0):   # every signature took too long
            code, printed = self.key_tool("new-key", "alice-web")
        self.assertStopped(code, printed)
        self.assertEqual([what for what in self.openssl_did() if what != "version"], ["-sign"] * 3)
        self.assertEqual((self.calls, self.tree()), ([], []))
        self.assertIn("signing it again", printed)


if __name__ == "__main__":
    unittest.main()
