"""The program that signs a list and puts it (R8.17, R10.8): `tools/grange_statement.py`.

These run where the program is used: on a host with the `openssl` command at
3.5 or later, and are skipped elsewhere, as the tests of the super user's tool
are. The lead agent's key in each test is one `new-key` made (R8.16), with a
passphrase, and openssl is told where to read that through its own `env:` or
`file:` source: a lead agent signs with no person there (R9.21). One test has
a person there, at a pseudo-terminal, for openssl to ask.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from grange.calls import Caller
from grange.clock import FakeClock
from grange.model import parse_key_entry, parse_statement

import toolsupport
from toolsupport import (AGENTS, PASSPHRASES, TOOLS, ToolCase, at_a_terminal, call_text, checks, inside, now_ms,
                         statement_text)

READY = toolsupport.READY and (TOOLS / "grange_statement.py").is_file()
if READY:
    import grange_statement

SIGNED_FIELDS = ["agents", "expires_at", "format_version", "group", "key_serial", "lead_agent", "statement_serial"]
HOURS_72 = 72 * 3600                                                   # R4.20


@unittest.skipUnless(READY, "the program needs the openssl command at 3.5 or later, on the host")
class StatementToolTest(ToolCase):
    def setUp(self):
        super().setUp()
        code, printed = self.key_tool("new-key", "alice-web")          # as her super user made it and put it
        self.assertEqual(code, 0, printed)
        self.key = self.private("alice-web")
        self.agents = self.dir / "agents.json"
        self.agents.write_text(json.dumps(AGENTS))
        self.puts.clear()                                              # what is put from here on

    def tool(self, *more, lead="alice-web", key=None, agents=None, passphrase="env:GK_LEAD", stdin="",
             url=None) -> tuple:
        """(exit code, standard output, standard error) of one run."""
        argv = [f"--lead-agent={lead}", "--private-key", key or self.key, "--agents", agents or self.agents,
                "--passphrase-from", passphrase, "--env-file", self.env, "--grange-url", url or self.url, *more]
        return toolsupport.run(grange_statement.main, argv, stdin=stdin)

    def printed(self, *more, **how) -> dict:
        """The statement a run with --no-put prints."""
        code, said, errors = self.tool("--no-put", *more, **how)
        self.assertEqual((code, errors), (0, ""), said + errors)
        return json.loads(said)

    def taken(self, group: str = "default") -> int:
        """The statement serial the grange has taken for the lead agent."""
        return self.listed("alice-web", group)["statement_serial"]

    def assertStoppedInALine(self, ran: tuple) -> str:
        """Exit code 1, and one plain line to say why."""
        code, said, errors = ran
        self.assertEqual(code, 1, said + errors)
        self.assertNotIn("Traceback", said + errors)
        self.assertEqual(len((said + errors).strip().splitlines()), 1, said + errors)
        return said + errors

    # ----------------------------------------------------------- signs and puts
    def test_it_signs_a_list_and_the_grange_takes_it(self):
        """R8.17, R10.8: with the private key `new-key` made, and the lead
        agent's agents are on the board."""
        code, said, errors = self.tool()
        self.assertEqual((code, errors), (0, ""), said + errors)
        self.assertEqual(self.puts, ["/v1/statement"])
        self.assertIn("204", said)                                     # what the grange answered
        listed = self.board()["alice-web"]
        self.assertEqual((listed["agents"], listed["key_serial"]), (AGENTS, 1))
        self.assertEqual(listed["key"], self.entry("alice-web", 1))
        held = self.store.statement("default", "alice-web")
        self.assertEqual((held.group, held.lead_agent, held.statement_serial, held.expires_at),
                         ("default", "alice-web", listed["statement_serial"], listed["expires_at"]))
        self.assertTrue(held.verified_by(self.store.key_entry("default", "alice-web")))   # grange's own check (R4.17)
        self.assertTrue(checks(self.store.key_entry("default", "alice-web").public_key, held.sig,
                               statement_text(held.to_json()["signed"])))

    def test_the_statement_it_makes_is_verified_by_granges_own_check(self):
        """R4.15 to R4.17: well formed, signed over the text the requirement
        gives, and no longer verified when anything signed is changed."""
        statement = self.printed()
        signed = statement["signed"]
        self.assertEqual((sorted(statement), sorted(signed)), (["sig", "signed"], SIGNED_FIELDS))
        self.assertEqual((signed["format_version"], signed["group"], signed["lead_agent"], signed["key_serial"],
                          signed["agents"]), (1, "default", "alice-web", 1, AGENTS))
        entry = parse_key_entry(self.entry("alice-web", 1))
        self.assertTrue(parse_statement(statement).verified_by(entry))
        self.assertTrue(checks(entry.public_key, statement["sig"], statement_text(signed)))
        changes = ({"agents": [dict(AGENTS[0], state="idle"), AGENTS[1]]},
                   {"agents": [dict(AGENTS[0], github_account="bob"), AGENTS[1]]}, {"agents": AGENTS[:1]},
                   {"agents": AGENTS[::-1]}, {"lead_agent": "bob-docs"}, {"group": "staging"}, {"key_serial": 2},
                   {"statement_serial": signed["statement_serial"] + 1}, {"expires_at": signed["expires_at"] + 1})
        for change in changes:
            changed = dict(statement, signed=dict(signed, **change))
            self.assertFalse(checks(entry.public_key, statement["sig"], statement_text(changed["signed"])), change)
            self.assertFalse(parse_statement(changed).verified_by(entry), change)
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)   # and by no other lead agent's key
        self.assertFalse(checks(parse_key_entry(self.entry("bob-docs", 1)).public_key, statement["sig"],
                                statement_text(signed)))

    def test_agents_may_hold_any_character_and_a_field_that_is_not_an_agents_is_dropped(self):
        """R4.1, R4.4, R4.15: the three are opaque strings, a line feed
        included, and nothing else about a session leaves the machine."""
        odd = [{"github_account": "alice", "agent_name": "alice-web-pr-98\nfix tests", "state": "busy", "pid": 4242},
               {"github_account": "bob", "agent_name": "bob-docs-pr-7 «les tests»", "state": "not a state yet"},
               {"github_account": "bob", "agent_name": "bob-docs-pr-7 «les tests»", "state": "not a state yet"}]
        told = [{name: agent[name] for name in ("github_account", "agent_name", "state")} for agent in odd]
        self.agents.write_text(json.dumps(odd), encoding="utf-8")
        statement = self.printed()
        self.assertEqual(statement["signed"]["agents"], told)          # a list: the same agent twice is two (R4.2)
        self.assertTrue(parse_statement(statement).verified_by(parse_key_entry(self.entry("alice-web", 1))))
        self.assertTrue(checks(self.store.key_entry("default", "alice-web").public_key, statement["sig"],
                               statement_text(statement["signed"])))
        self.assertEqual(self.tool()[0], 0)
        self.assertEqual(self.board()["alice-web"]["agents"], told)

    def test_an_empty_list_takes_the_agents_off_the_board(self):
        """R4.20: a lead agent that is stopping signs an empty list, and shows
        with no agents until that expires."""
        self.assertEqual(self.tool()[0], 0)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)
        self.agents.write_text("[]")
        code, said, errors = self.tool()
        self.assertEqual((code, errors), (0, ""), said + errors)
        self.assertEqual(self.board()["alice-web"]["agents"], [])
        self.assertEqual(self.listed("alice-web")["agents"], 0)
        self.assertTrue(self.store.statement("default", "alice-web").verified_by(
            self.store.key_entry("default", "alice-web")))

    def test_agents_from_a_file_and_from_standard_input(self):
        self.assertEqual(self.tool(agents=self.agents)[0], 0)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)
        code, said, errors = self.tool(agents="-", stdin=json.dumps(AGENTS[1:]))
        self.assertEqual((code, errors), (0, ""), said + errors)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS[1:])

    def test_no_put_prints_the_statement_and_puts_nothing(self):
        code, said, errors = self.tool("--no-put")
        self.assertEqual((code, errors, self.puts), (0, "", []))
        self.assertNotIn("alice-web", self.board())
        parse_statement(json.loads(said))                              # all it printed is the statement,
        self.assertEqual(self.put_statement(json.loads(said)), 204)    # and it is one a grange takes
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)

    # ------------------------------------------------------------- the serials
    def test_the_key_serial_is_the_one_the_grange_remembers(self):
        self.assertEqual(self.printed()["signed"]["key_serial"], 1)
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.key, "--serial", "4")[0], 0)
        self.assertEqual(self.printed()["signed"]["key_serial"], 4)
        self.assertEqual(self.tool()[0], 0)
        self.assertEqual(self.board()["alice-web"]["key_serial"], 4)
        given = self.printed("--key-serial", "9", "--statement-serial", "3")                 # or the one given
        self.assertEqual(given["signed"]["key_serial"], 9)

    def test_with_no_key_serial_given_the_grange_says_which_and_the_program_signs_under_it(self):
        """R8.17, R5.44: a call names its key's serial. Given none, the
        program signs its first call under 1; a grange that remembers
        another refuses it with 401 and `key_serial_remembered` (R5.46), and
        the program signs again under that one. Given one, it signs under it
        and is told when the grange remembers another."""
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.key, "--serial", "4")[0], 0)
        del self.calls[:]
        self.assertEqual(self.tool()[0], 0)
        self.assertEqual([call[:2] for call in self.calls],
                         [("GET", "/v1/mesh?group=default")] * 2 + [("PUT", "/v1/statement")])
        self.assertEqual({call[2] for call in self.calls}, {"lead_agent"})
        self.assertEqual((self.stats.signature_refusals, self.board()["alice-web"]["key_serial"]), (1, 4))
        text = self.assertStoppedInALine(self.tool("--key-serial", "9"))
        self.assertIn("401", text)
        self.assertIn("key_serial_mismatch", text)
        self.assertIn("serial 4", text)

    def test_the_entry_file_says_the_key_serial_and_the_group(self):
        """R8.17: with the entry file that came with the key, no call is
        signed under a serial the grange does not have, and none is refused."""
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.key, "--serial", "4")[0], 0)
        self.env_of_groups({"default": self.superuser_public, "staging": self.another_public})
        entry = self.lead_dir("alice-web") / "alice-web-entry-4.json"
        del self.calls[:]
        code, said, errors = self.tool("--entry-file", entry)
        self.assertEqual(code, 0, said + errors)
        self.assertEqual([call[:2] for call in self.calls],
                         [("GET", "/v1/mesh?group=default"), ("PUT", "/v1/statement")])
        self.assertEqual((self.stats.signature_refusals, self.board()["alice-web"]["key_serial"]), (0, 4))
        self.assertEqual(self.key_tool("new-key", "alice-frolic", "--read-only", "--group", "default")[0], 0)
        reader = self.lead_dir("alice-frolic") / "alice-frolic-entry-1.json"
        for more, how in ((("--entry-file", entry, "--key-serial", "4"), {}),
                          (("--entry-file", entry, "--group", "staging"), {}),
                          (("--entry-file", entry), {"lead": "bob-docs"}),
                          (("--entry-file", reader), {"lead": "alice-frolic"})):
            with self.subTest(more=more[2:], **how):
                self.assertStoppedInALine(self.tool(*more, **how))

    def test_the_statement_serial_is_the_time_when_none_is_taken_and_one_more_after(self):
        """R8.17: the time in milliseconds, then one more than the grange has taken."""
        self.assertEqual(self.taken(), 0)
        before = now_ms()
        self.assertEqual(self.tool()[0], 0)
        first = self.taken()
        self.assertTrue(before <= first <= now_ms(), (before, first))
        for more in (1, 2):
            self.assertEqual(self.tool()[0], 0)
            self.assertEqual(self.taken(), first + more)
        self.assertEqual(self.printed()["signed"]["statement_serial"], first + 3)
        self.assertEqual(self.tool("--statement-serial", str(first + 40))[0], 0)             # the one given,
        self.assertEqual(self.taken(), first + 40)
        self.assertEqual(self.tool()[0], 0)                                                  # and one more than it
        self.assertEqual(self.taken(), first + 41)

    def test_a_grange_that_has_restarted_does_not_lead_to_a_serial_used_again(self):
        """R8.17: it has taken none, and the serial is the time and not 1."""
        for _ in range(3):
            self.assertEqual(self.tool()[0], 0)
        last = self.taken()
        self.start()                                                   # and it has forgotten the entry too
        self.assertEqual(self.key_tool("reload-key", "alice-web", "--private-key", self.key)[0], 0)
        self.assertEqual(self.taken(), 0)
        before = now_ms()
        code, said, errors = self.tool()
        self.assertEqual(code, 0, said + errors)
        self.assertTrue(max(before, last + 1) <= self.taken() <= now_ms(), (before, last, self.taken()))

    def test_one_more_than_the_last_taken_though_that_statement_has_expired(self):
        """R4.19: a grange keeps the serials of the newest statement it has
        taken after that statement has expired."""
        clock = FakeClock(wall=time.time())
        self.start(clock=clock).put_key(parse_key_entry(self.entry("alice-web", 1)))
        self.assertEqual(self.tool("--stands-for", "60")[0], 0)
        first = self.taken()
        clock.advance(120)
        self.store.expire()
        self.assertNotIn("alice-web", self.board())
        self.assertEqual((self.listed("alice-web")["expires_at"], self.taken()), (None, first))
        with mock.patch.object(time, "time", clock.wall):              # the machine's clock has gone on as well (R4.21)
            code, said, errors = self.tool("--stands-for", "600")
        self.assertEqual((code, self.taken()), (0, first + 1), said + errors)
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)

    def test_a_new_key_starts_from_the_time_again(self):
        """R4.14, R8.17: under a new key serial the grange has taken none."""
        self.assertEqual(self.tool("--statement-serial", "5")[0], 0)
        self.key.rename(self.dir / "the-first-key.pem")
        self.assertEqual(self.key_tool("new-key", "alice-web")[0], 0)
        self.assertEqual((self.listed("alice-web")["key_serial"], self.taken()), (2, 0))
        before = now_ms()
        code, said, errors = self.tool()
        self.assertEqual(code, 0, said + errors)
        listed = self.board()["alice-web"]
        self.assertEqual(listed["key_serial"], 2)
        self.assertTrue(before <= listed["statement_serial"] <= now_ms())

    # ------------------------------------------------------------ how long ahead
    def test_it_expires_as_far_ahead_as_it_is_told(self):
        """R8.17: by this machine's clock; 300 seconds unless told otherwise,
        and never more than the 72 hours of R4.20."""
        for more, seconds in (((), 300), (("--stands-for", "90"), 90), (("--stands-for", "2.5"), 2.5),
                              (("--stands-for", str(HOURS_72)), HOURS_72)):
            before = time.time()
            expires_at = self.printed(*more)["signed"]["expires_at"]
            after = time.time()
            self.assertTrue((before + seconds) * 1000 - 1 <= expires_at <= (after + seconds) * 1000 + 1,
                            (more, before, expires_at, after))
        before = time.time()
        self.assertEqual(self.tool("--stands-for", "90")[0], 0)
        expires_at = self.board()["alice-web"]["expires_at"]
        self.assertTrue((before + 90) * 1000 - 1 <= expires_at <= (time.time() + 90) * 1000 + 1)
        code, said, errors = self.tool("--stands-for", str(HOURS_72))  # the most there is, and a grange takes it
        self.assertEqual(code, 0, said + errors)
        self.watch_openssl()
        for never in ("0", "-5", str(HOURS_72 + 1), f"{HOURS_72}.5", "1e13", "inf", "nan"):
            for more in ((), ("--no-put",)):
                with self.subTest(never=never, more=more):
                    self.assertStoppedInALine(self.tool("--stands-for", never, *more))
        self.assertEqual((self.puts, "-sign" in self.openssl_did()), (["/v1/statement"] * 2, False))

    # ----------------------------------------------------------------- stopping
    def test_a_wrong_passphrase_stops_it_with_nothing_put(self):
        self.assertStoppedInALine(self.tool(passphrase="env:GK_WRONG"))
        self.assertEqual((self.puts, self.board()), ([], {}))

    def test_a_passphrase_mistyped_for_the_call_that_puts_says_that_nothing_was_put(self):
        right, wrong = PASSPHRASES["GK_LEAD"], PASSPHRASES["GK_WRONG"]
        code, shown, asked = at_a_terminal(
            [sys.executable, TOOLS / "grange_statement.py", "--lead-agent=alice-web", "--private-key", self.key,
             "--agents", self.agents, "--env-file", self.env, "--grange-url", self.url],
            [right, right, wrong], self.dir)
        self.assertEqual((code, asked), (1, 3), shown)
        self.assertIn("The statement was signed, and was not put", " ".join(shown.split()))
        self.assertEqual((self.puts, self.board()), ([], {}))

    def test_a_key_file_that_is_not_there_or_is_no_key_stops_it(self):
        text = self.assertStoppedInALine(self.tool(key=self.dir / "nowhere.pem"))
        self.assertIn("nowhere.pem", text)
        self.assertStoppedInALine(self.tool(key=self.agents))
        self.assertEqual((self.puts, self.board()), ([], {}))

    def test_a_lead_agent_with_no_entry_on_the_grange_stops_it(self):
        text = self.assertStoppedInALine(self.tool(lead="bob-docs"))
        self.assertIn("bob-docs", text)
        self.assertEqual(self.puts, [])
        self.assertIn("no_key_entry", text)                                         # the call's own refusal (R5.46)
        code, said, errors = self.tool("--key-serial", "1", lead="bob-docs")       # told the serial, it asks,
        text = self.assertStoppedInALine((code, said, errors))                     # and says what the grange answers
        self.assertIn("401", text)
        self.assertEqual((self.puts, self.board()), ([], {}))
        text = self.assertStoppedInALine(self.tool("--key-serial", "1", "--statement-serial", "5", lead="bob-docs"))
        self.assertIn("401", text)                                                 # the put itself, refused as a call
        self.assertEqual((self.puts, self.board()), (["/v1/statement"], {}))
        for lead in ("Bob", "bob_docs", "-bob", ""):
            self.assertStoppedInALine(self.tool(lead=lead))
        self.assertEqual(self.puts, ["/v1/statement"])

    def test_a_list_of_agents_that_is_not_one_stops_it(self):
        """R4.16: at most 200 agents, each with its three strings of at most 256 bytes."""
        one = AGENTS[0]
        for text in ("", "not JSON", "{}", '"alice"', json.dumps(one), json.dumps(["alice"]),
                     json.dumps([{"github_account": "alice", "agent_name": "alice-web-pr-98"}]),
                     json.dumps([dict(one, state=7)]), json.dumps([dict(one, state=None)]),
                     json.dumps([dict(one, agent_name="n" * 257)]), json.dumps([one] * 201)):
            self.agents.write_text(text)
            with self.subTest(text[:40]):
                self.assertStoppedInALine(self.tool())
                self.assertStoppedInALine(self.tool(agents="-", stdin=text))
        self.assertStoppedInALine(self.tool(agents=self.dir / "nowhere.json"))
        self.assertEqual((self.puts, self.board()), ([], {}))
        self.agents.write_text(json.dumps([dict(one, agent_name="n" * 256)] * 200))          # the most there may be
        self.assertEqual(self.tool()[0], 0)
        self.assertEqual(self.listed("alice-web")["agents"], 200)

    def test_a_refusal_by_the_grange_is_said_and_changes_nothing(self):
        """R8.17: it says what the grange answered. R5.1: a refusal says which
        check failed. The grange's words for each are the ones it gives a
        second pair of hands that puts the same statement."""
        self.assertEqual(self.tool("--statement-serial", "12")[0], 0)
        self.agents.write_text(json.dumps(AGENTS[:1]))
        refused = {"a serial that is not newer": ("--statement-serial", "12"),
                   "an older serial": ("--statement-serial", "11")}
        for name, more in refused.items():
            with self.subTest(name):
                answered = self.ask("PUT", "/v1/statement", self.printed(*more))
                self.assertEqual(answered[0], 409)
                text = self.assertStoppedInALine(self.tool(*more))
                self.assertIn("409", text)
                self.assertIn(answered[1]["refusal_reason"], text)     # the code, for whoever reads the line
                why, text = (re.sub(r"\d{13}", "a time", told) for told in (answered[1]["error"], text))
                self.assertIn(why, text)                               # the grange's words, the times of two runs apart
        listed = self.board()["alice-web"]
        self.assertEqual((listed["statement_serial"], listed["agents"]), (12, AGENTS))

    def test_a_call_the_grange_refuses_is_said_and_nothing_is_put(self):
        """R5.46: the call's signature is checked before the statement is
        looked at. A key serial the grange does not remember, and a key that
        is not the lead agent's, each stop the program at its first call with
        the grange's 401 and its code, and no statement is put. The grange
        says the same to a call written out and signed here by hand."""
        self.assertEqual(self.key_tool("new-key", "bob-docs")[0], 0)
        bobs = self.private("bob-docs")
        self.puts.clear()                                              # what is put from here on
        refused = {"a key serial the grange does not remember":
                       (("--key-serial", "2"), {}, Caller("default", "lead_agent", "alice-web", 2), self.key,
                        "key_serial_mismatch"),
                   "another lead agent's key":
                       ((), {"key": bobs}, Caller("default", "lead_agent", "alice-web", 1), bobs,
                        "signature_invalid")}
        for name, (more, how, caller, private, code) in refused.items():
            with self.subTest(name):
                answered = self.ask("GET", "/v1/mesh?group=default", caller=caller, private=private,
                                    passphrase="env:GK_LEAD")
                self.assertEqual((answered[0], answered[1]["refusal_reason"]), (401, code))
                text = self.assertStoppedInALine(self.tool(*more, **how))
                self.assertIn("401", text)
                self.assertIn(code, text)
                self.assertIn(answered[1]["error"], text)
        self.assertEqual((self.puts, self.board()), ([], {}))

    def test_a_time_the_granges_clock_does_not_take_is_refused_and_said(self):
        """R4.20, R4.21, R5.1: the program signs by this machine's clock, and
        a grange holds the time against its own. One half a minute slow finds
        72 hours too far ahead; one 40 seconds fast finds 20 seconds gone.
        The refusal gives the statement's time and the grange's clock. Both
        clocks are within the 60 seconds a call is given (R5.46), so the call
        is taken and it is the statement that is refused."""
        for slow_by, more, stands_for in ((30, ("--stands-for", str(HOURS_72)), HOURS_72),
                                          (-40, ("--stands-for", "20"), 20)):
            with self.subTest(slow_by=slow_by):
                self.start(clock=FakeClock(wall=time.time() - slow_by)).put_key(
                    parse_key_entry(self.entry("alice-web", 1)))
                before = now_ms()
                text = self.assertStoppedInALine(self.tool(*more))
                self.assertIn("409", text)
                times = [int(digits) for digits in re.findall(r"\d{13}", text)]
                self.assertIn(self.store.now_ms(), times)              # this grange's clock, which stands still here
                self.assertTrue([t for t in times if before - 1 <= t - stands_for * 1000 <= now_ms() + 1], text)
                self.assertEqual((self.puts, self.board(), self.taken()), (["/v1/statement"], {}, 0))

    def test_a_clock_more_than_a_minute_from_the_granges_has_the_call_itself_refused(self):
        """R5.46: a call signed more than 60 seconds from the grange's clock
        is refused with 401, and the refusal gives both times, so the program
        can say by how much the clocks differ. No statement is put."""
        for slow_by, code in ((120, "signed_too_far_ahead"), (-600, "signed_too_long_ago")):
            with self.subTest(slow_by=slow_by):
                self.start(clock=FakeClock(wall=time.time() - slow_by)).put_key(
                    parse_key_entry(self.entry("alice-web", 1)))
                before = now_ms()
                text = self.assertStoppedInALine(self.tool())
                self.assertIn("401", text)
                self.assertIn(code, text)
                times = [int(digits) for digits in re.findall(r"\d{13}", text)]
                self.assertIn(self.store.now_ms(), times)              # this grange's clock, which stands still here
                self.assertTrue([t for t in times if before - 1 <= t <= now_ms() + 1], text)   # and the call's own
                self.assertEqual((self.puts, self.board(), self.taken()), ([], {}, 0))

    def test_its_calls_are_signed_with_the_lead_agents_key_over_the_text_of_r5_45(self):
        """R8.17: its two calls, the one that reads the serial and the put,
        are signed with the lead agent's key, as the statement is. The text
        is written out here from R5.45, and grange's own check of a signature
        is asked whether the program's is over it."""
        seen = []
        real = toolsupport.grange_key.Grange.send

        def watching(grange, method, target, data=None, headers=None):
            seen.append((method, target, data or b"", dict(headers or {})))
            return real(grange, method, target, data, headers)
        with mock.patch.object(toolsupport.grange_key.Grange, "send", watching):
            self.assertEqual(self.tool()[0], 0)
        self.assertEqual([(method, target) for method, target, _, _ in seen],
                         [("GET", "/v1/mesh?group=default"), ("PUT", "/v1/statement")])
        public_key = self.store.key_entry("default", "alice-web").public_key
        caller = Caller("default", "lead_agent", "alice-web", 1)
        for method, target, data, headers in seen:
            self.assertEqual({name: headers[name] for name in ("Grange-Group", "Grange-Signer-Kind",
                                                               "Grange-Signer-Id", "Grange-Key-Serial")},
                             {"Grange-Group": "default", "Grange-Signer-Kind": "lead_agent",
                              "Grange-Signer-Id": "alice-web", "Grange-Key-Serial": "1"})
            text = call_text(caller, int(headers["Grange-Signed-At"]), method, target, data)
            self.assertTrue(checks(public_key, headers["Grange-Signature"], text), (method, target))
        self.assertEqual(json.loads(seen[1][2]), self.store.statement("default", "alice-web").to_json())
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_with_both_serials_given_the_put_is_its_one_call(self):
        self.assertEqual(self.tool("--key-serial", "1", "--statement-serial", "7")[0], 0)
        self.assertEqual([call[:2] for call in self.calls if call[2] == "lead_agent"], [("PUT", "/v1/statement")])
        self.assertEqual(self.taken(), 7)

    def test_a_grange_that_does_not_answer(self):
        self.stop()
        self.assertStoppedInALine(self.tool())
        self.assertStoppedInALine(self.tool("--key-serial", "1"))
        self.start().put_key(parse_key_entry(self.entry("alice-web", 1)))
        self.assertEqual(self.tool()[0], 0)
        for more in ((), ("--key-serial", "1")):                       # nor does one that is nowhere
            self.assertStoppedInALine(self.tool(*more, url="not a url"))
        self.assertEqual(self.puts, ["/v1/statement"])

    def test_an_env_file_that_cannot_be_gone_by_stops_it_before_anything_is_signed(self):
        """What stops a grange at start (section 7, R5.39), or cannot be read
        at all, stops the program with one line."""
        self.watch_openssl()
        key = self.superuser_public
        for env in (f"GRANGE_GROUP=Staging\nGRANGE_SUPERUSER_PUBLIC_KEY={key}\n".encode(),
                    f"GRANGE_GROUP=../../alice\nGRANGE_SUPERUSER_PUBLIC_KEY={key}\n".encode(),
                    b"GRANGE_GROUPS='{not JSON'\n", b"GRANGE_GROUPS='{}'\n", b"GRANGE_ID=\xff\xfe\n", None):
            self.env.unlink()
            if env is not None:
                self.env.write_bytes(env)
            with self.subTest(env):
                self.assertStoppedInALine(self.tool())
            self.env.write_bytes(b"")
        self.assertEqual((self.puts, "-sign" in self.openssl_did(), self.board()), ([], False, {}))

    def test_nothing_it_prints_is_a_secret(self):
        """R8.17, R10.8: no passphrase and no private key, when it goes well and when it does not."""
        runs = [self.tool(), self.tool("--no-put"), self.tool(passphrase="env:GK_WRONG"),
                self.tool("--statement-serial", "1"), self.tool(lead="bob-docs"), self.tool("--stands-for", "0")]
        self.assertEqual([code for code, _, _ in runs], [0, 0, 1, 1, 1, 1])
        for _, said, errors in runs:
            self.assertTrue((said + errors).strip())
            for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(self.key)):
                self.assertNotIn(secret, said + errors)

    # --------------------------------------------------------------- the groups
    def test_with_several_groups_the_group_is_named_and_the_statement_is_for_it_alone(self):
        """R4.18, and 4.6 step 11: a key for `staging`, and a statement that
        checks there and nowhere else."""
        self.two_groups()
        code, printed = self.key_tool("reload-key", "alice-web", "--group", "default", "--private-key", self.key)
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.key_tool("new-key", "alice-web", "--group", "staging", superuser=self.another)[0], 0)
        staging = self.private("alice-web", "staging")
        self.puts.clear()
        self.assertStoppedInALine(self.tool(key=staging))              # which group, it is not told
        self.assertStoppedInALine(self.tool("--group", "bob", key=staging))
        self.assertEqual(self.puts, [])
        code, said, errors = self.tool("--group", "staging", key=staging)
        self.assertEqual((code, errors), (0, ""), said + errors)
        self.assertEqual((self.board("staging")["alice-web"]["agents"], self.board("default")), (AGENTS, {}))
        held = self.store.statement("staging", "alice-web")
        self.assertEqual(held.group, "staging")
        self.assertTrue(held.verified_by(self.store.key_entry("staging", "alice-web")))
        self.assertFalse(held.verified_by(self.store.key_entry("default", "alice-web")))
        text = self.assertStoppedInALine(self.tool("--group", "staging"))          # her key for `default`
        self.assertIn("401", text)                                     # the call is not signed by her key for `staging`
        self.assertIn("signature_invalid", text)
        self.assertEqual(self.tool("--group", "default")[0], 0)
        self.assertEqual(self.board("default")["alice-web"]["agents"], AGENTS)

    def test_the_one_group_given_and_left_out(self):
        self.assertEqual(self.printed()["signed"]["group"], "default")
        self.assertEqual(self.printed("--group", "default")["signed"]["group"], "default")
        self.assertStoppedInALine(self.tool("--group", "staging"))     # not a group of this `.env`
        self.assertEqual(self.puts, [])

    # ------------------------------------------------------- with nobody there
    def test_the_passphrase_comes_from_wherever_openssl_is_told_and_nothing_is_kept(self):
        """R8.17, R9.21: here a file, and what was written on the way to a
        signature is gone when the program ends."""
        told = self.dir / "told"
        told.write_text(PASSPHRASES["GK_LEAD"] + "\n")
        scratch = self.dir / "scratch"
        scratch.mkdir()
        before = self.files("alice-web")
        with mock.patch.object(tempfile, "tempdir", str(scratch)):
            code, said, errors = self.tool(passphrase=f"file:{told}")
            self.assertEqual((code, errors), (0, ""), said + errors)
            self.assertStoppedInALine(self.tool(passphrase=f"file:{self.agents}"))
        self.assertEqual((list(scratch.iterdir()), self.files("alice-web")), ([], before))
        self.assertEqual(self.board()["alice-web"]["agents"], AGENTS)

    def test_with_no_source_for_the_passphrase_openssl_asks_at_the_terminal(self):
        """Its own account of its options: at each signature, which is three
        times for the call that reads, the statement, and the put (R8.17,
        R5.44), and what is typed is not shown."""
        command = [sys.executable, TOOLS / "grange_statement.py", "--lead-agent", "alice-web", "--private-key",
                   self.key, "--agents", self.agents, "--env-file", self.env, "--grange-url", self.url]
        code, shown, asked = at_a_terminal(command, [PASSPHRASES["GK_LEAD"]] * 3, self.dir)
        self.assertEqual((code, asked), (0, 3), shown)
        self.assertEqual((self.board()["alice-web"]["agents"], self.puts), (AGENTS, ["/v1/statement"]))
        mistyped = at_a_terminal(command, [PASSPHRASES["GK_WRONG"]], self.dir)
        self.assertEqual((mistyped[0], mistyped[2], self.puts), (1, 1, ["/v1/statement"]), mistyped[1])
        for text in (shown, mistyped[1]):
            for secret in (*PASSPHRASES.values(), "PRIVATE KEY", *inside(self.key)):
                self.assertNotIn(secret, text)

    def test_an_openssl_older_than_3_5_is_said_and_nothing_is_put(self):
        """R8.17: run on a host with `openssl` 3.5 or later."""
        for path in (self.an_openssl_too_old(), str(self.dir)):        # an older one, and none at all
            with mock.patch.dict(os.environ, {"PATH": path}):
                text = self.assertStoppedInALine(self.tool())
            self.assertIn("3.5", text)
        self.assertEqual(self.puts, [])

    def test_it_runs_as_a_command(self):
        """A process of its own, the list on its standard input, and its exit code."""
        command = [sys.executable, str(TOOLS / "grange_statement.py"), "--lead-agent", "alice-web", "--private-key",
                   str(self.key), "--agents", "-", "--passphrase-from", "env:GK_LEAD", "--env-file", str(self.env),
                   "--grange-url", self.url, "--statement-serial", "12"]
        for code, lines in ((0, 0), (1, 0)):                           # the second is not newer, and is refused
            done = subprocess.run(command, input=json.dumps(AGENTS), capture_output=True, text=True, timeout=120,
                                  env=toolsupport.command_env(), cwd=str(self.dir))
            self.assertEqual((done.returncode, len(done.stderr.splitlines()), len(done.stdout.splitlines())),
                             (code, lines, 1), done.stdout + done.stderr)
        listed = self.board()["alice-web"]
        self.assertEqual((listed["statement_serial"], listed["agents"], self.puts),
                         (12, AGENTS, ["/v1/statement", "/v1/statement"]))


if __name__ == "__main__":
    unittest.main()
