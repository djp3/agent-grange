"""Replay of the example at the end of requirements section 5.7, "A signed call, local API" (R10.9).

Don is the super user of `default`, and Alice of `staging`, which her grange and Don's carry beside `default`
(4.6, step 11); Bob's grange carries `default` alone. The granges are real Stores on fake clocks, driven by the
mesh of the replay of 4.6, and each has its local API on an in-process server on loopback, so every call of the
example is a real request with its six headers. The keys are real ML-DSA-44 keys made for the run. Each of the
nine steps is a test, and asserts what the text gives for it: the status, the code, and the fields. Steps 2 to 9
begin where step 1 ends, with frolic's key remembered by every grange of `default`.

The text gives one time, 09:00:00 UTC on 2026-12-27, for the read of step 2. The replay starts a minute before
it, and steps 3 to 9 follow the read.

Step 6 has frolic call a second grange of Alice's, `alice-desk`. The replay has three granges, `djp3`, `alice`,
and `bob`, and each of them stands for it in turn: the key is answered by every grange of its group. That a
grange's port is published on its own machine alone is the compose file's doing (R8.18), which the plain driver
checks and no test in one process can.
"""
from __future__ import annotations

import json
import threading
import time
import unittest

from grange import keys
from grange.api_local import LocalApp, make_handler
from grange.calls import Caller
from grange.httpbase import Server
from grange.state import KEY
from grange.stats import Stats

from helpers import agent, board, signed_call
from keysupport import Lead, Reader, Signer, needs_openssl
from test_example_46 import DEFAULT, FIVE_MINUTES_MS, STAGING, Mesh, clock
from test_signed_calls import (BOSS, BUILD, EXAMPLE_TARGET, EXAMPLE_TEXT, GROUP, ID, KIND, LEAD, NINE_O_CLOCK, READ,
                               SERIAL, SIGNATURE, SIGNED_AT, header, wire)

DAY = 27                         # of December 2026
GRANGES = ("djp3", "alice", "bob")


@needs_openssl
class WorkedExampleTest(unittest.TestCase):

    def setUp(self):
        self.don, self.alices = Signer(), Signer()                  # the super users of `default` and of `staging`
        both = ((DEFAULT, self.don.public), (STAGING, self.alices.public))
        self.env = {"djp3": both, "alice": both, "bob": ((DEFAULT, self.don.public),)}
        self.m = Mesh(clock("08:58:00", DAY))
        self.apps, self.ports, self.servers = {}, {}, {}
        for gid in GRANGES:
            self.start(gid)
        # 4.6: Alice's lead agent has a key in each of her two groups, and its statement is on the board of `staging`
        self.alice_web, self.staged = Lead(self.don, "alice-web"), Lead(self.alices, "alice-web", STAGING)
        alice = self.store("alice")
        alice.put_key(self.alice_web.entry)
        alice.put_key(self.staged.entry)
        alice.put_statement(self.staged.statement(alice.now_ms() + FIVE_MINUTES_MS,
                                                  [agent("acme-web-pr-102 review", "waiting", "alice")]))
        self.m.to("08:59:00", DAY)
        self.frolic = Reader(self.don, "alice-frolic")              # Alice's frolic, and the key Don will sign it
        self.of_default = (self.don, Caller(DEFAULT, BOSS))         # Don, as his super user key signs a call

    # ------------------------------------------------------------------------------------- the granges
    def store(self, gid: str):
        return self.m.nodes[gid].store

    def start(self, gid: str, repairs: bool = True):
        """A grange starts, with its local API on the listener the published port leads to."""
        store = self.m.start(gid, self.env[gid], repairs=repairs)
        self.apps[gid] = LocalApp(store, Stats(self.m.nodes[gid].clock), BUILD)
        self.servers[gid] = []
        self.ports[gid] = self.listen(gid)
        return store

    def listen(self, gid: str, health_unsigned: bool = False) -> int:
        """One listener of a grange's local API, on loopback and a port the
        system picks. `health_unsigned` makes it the one on the container's
        loopback address (R5.48)."""
        server = Server(("127.0.0.1", 0), make_handler(self.apps[gid], health_unsigned))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.servers[gid].append(server)
        self.addCleanup(self.close, server)
        return server.server_address[1]

    @staticmethod
    def close(server) -> None:
        if server.socket.fileno() != -1:
            server.shutdown()
            server.server_close()

    def stop(self, gid: str) -> None:
        for server in self.servers.pop(gid):
            self.close(server)
        self.m.stop(gid)

    def within(self, limit: int, condition) -> int:
        """Let at most `limit` seconds pass until `condition` holds. Returns how many did."""
        self.m.flush()
        for waited in range(limit + 1):
            if condition():
                return waited
            if waited < limit:
                self.m.step()
        self.fail(f"not within {limit} seconds")

    def remembered(self, entry) -> bool:
        """Every running grange of `default` remembers this entry for `alice-frolic` among its read-only agents."""
        return all(store.key_entry(DEFAULT, "alice-frolic", READ) == entry for store in self.m.stores())

    # --------------------------------------------------------------------------------------- the calls
    def call(self, gid: str, method: str, target: str, by, body: bytes = None, signed_at: int = None,
             port: int = None) -> tuple:
        """One call to a grange, signed with the key of `by`, a lead agent,
        a read-only agent, or (the key, the caller it signs as), at that
        grange's clock unless a time is given: (status, JSON, headers)."""
        signer, caller = by if isinstance(by, tuple) else (by.signer, by.caller)
        signed_at = self.store(gid).now_ms() if signed_at is None else signed_at
        return signed_call(port or self.ports[gid], method, target, signer=signer, caller=caller,
                           signed_at=signed_at, body=body)

    def send(self, gid: str, method: str, target: str, headers: dict = None, body: bytes = None,
             port: int = None) -> tuple:
        """One call with these headers and no others of the six: unsigned when there are none."""
        return signed_call(port or self.ports[gid], method, target, body=body, headers=headers or {})

    def ask(self, gid: str = "alice", target: str = "/v1/agents", **how) -> tuple:
        """Frolic reads a grange, with its key."""
        return self.call(gid, "GET", target, self.frolic, **how)

    def assert_refused(self, answer: tuple, status: int, code: str, **fields) -> dict:
        """`answer` is the refusal of R5.42 for `code`: under `status`, with
        the words, the code, and beside them the fields given here and no
        others. A 401 has the header HTTP asks of one (R5.46)."""
        got, body, headers = answer
        self.assertIsInstance(body, dict, answer)
        self.assertEqual((got, body.get("refusal_reason")), (status, code), body)
        self.assertIsInstance(body.get("error"), str, body)
        self.assertEqual(sorted(body), sorted(["error", "refusal_reason", *fields]), body)
        for name, value in fields.items():
            self.assertIs(type(body[name]), type(value), name)
            self.assertEqual(sorted(body[name]) if isinstance(value, list) else body[name],
                             sorted(value) if isinstance(value, list) else value, name)
        if status == 401:
            self.assertEqual(header(headers, "WWW-Authenticate"), "Grange-Signature", headers)
        return body

    def wait_until(self, condition, seconds: float = 5) -> None:
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "not within the time allowed")
            time.sleep(0.005)

    # ------------------------------------------------------------------------------------------ step 1
    def a_key_for_frolic(self) -> None:
        """Step 1, as the steps after it find it, and then the time of step 2."""
        answer = self.call("djp3", "PUT", "/v1/key", self.of_default, wire(self.frolic.entry))
        self.assertEqual(answer[:2], (204, None))
        self.within(5, lambda: self.remembered(self.frolic.entry))
        self.m.to("09:00:00", DAY)
        self.assertEqual(self.store("alice").now_ms(), NINE_O_CLOCK)

    def test_step_1_a_key_for_frolic(self):
        """5.7, example, step 1: the tool signs the entry of R4.24 with
        serial 1 and puts it to Don's grange, in a call signed with his super
        user key. Within the 5 seconds of R6.14 every grange of `default`
        remembers it."""
        djp3, alice, bob = (self.store(gid) for gid in GRANGES)
        entry = self.frolic.entry                           # what `make new-key ID=alice-frolic READ_ONLY=1` signs
        self.assertEqual(entry.to_json()["signed"],
                         {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic",
                          "key_serial": 1, "public_key": self.frolic.signer.public})
        self.assertTrue(entry.verified_by(self.don.public))
        sent, now = wire(entry), djp3.now_ms()
        headers = self.don.call_headers(Caller(DEFAULT, BOSS), now, "PUT", "/v1/key", sent)
        self.assertEqual(list(headers), [GROUP, KIND, SIGNED_AT, SIGNATURE])        # a super user's call has four,
        self.assertEqual((headers[GROUP], headers[KIND]), ("default", "superuser"))
        text = keys.call_text("default", "superuser", None, None, now, "PUT", "/v1/key", sent)
        self.assertEqual(text.count(b"\n"), 7)                                      # and its text seven lines (R5.45)
        cursors, pushed = self.m.cursors(), len(self.m.pushes)
        self.assertEqual(self.send("djp3", "PUT", "/v1/key", headers, sent)[:2], (204, None))
        self.assertLessEqual(self.within(5, lambda: self.remembered(entry)), 5)
        self.assertEqual(sorted(p.to for p in self.m.pushes[pushed:] if (p.frm, p.kind) == ("djp3", KEY)),
                         ["alice", "bob"])                                          # his grange pushes the entry
        for gid in GRANGES:                                                         # `/v1/mesh` on each lists it
            status, mesh, _ = self.call(gid, "GET", "/v1/mesh", self.of_default)
            self.assertEqual(status, 200)
            self.assertEqual(mesh["read_only_agents"],
                             [{"read_only_agent": "alice-frolic", "key_serial": 1,
                               "public_key_hash": keys.key_hash(self.frolic.signer.public)}])
            self.assertNotIn("alice-frolic", [row["lead_agent"] for row in mesh["lead_agents"]])
        self.assertEqual(self.m.cursors(), cursors)                                 # no board changes (R4.24)
        for store in (djp3, alice, bob):
            self.assertIsNone(store.key_entry(DEFAULT, "alice-frolic"))             # it is no lead agent's entry,
        for store in (djp3, alice):
            self.assertIsNone(store.key_entry(STAGING, "alice-frolic", READ))       # and it is signed into one group

    # ------------------------------------------------------------------------------------------ step 2
    def test_step_2_a_read(self):
        """5.7, example, step 2: at 09:00:00 UTC on 2026-12-27 frolic sends
        the call at the head of the section. Its signature checks over the
        173 bytes of R5.45, the call is held as a long poll, and it is
        answered with the board of `default`."""
        self.a_key_for_frolic()
        alice = self.store("alice")
        self.assertTrue(alice.cfg.carries(DEFAULT))                                 # the grange carries `default`,
        self.assertEqual(alice.key_entry(DEFAULT, "alice-frolic", READ).key_serial, 1)      # remembers frolic's key,
        alice.cursor = 9124                             # and has been up a while: the cursor frolic last read is 9124
        headers = self.frolic.call_headers(NINE_O_CLOCK, "GET", EXAMPLE_TARGET)
        self.assertEqual({name: value for name, value in headers.items() if name != SIGNATURE},
                         {GROUP: "default", KIND: "read_only_agent", ID: "alice-frolic", SERIAL: "1",
                          SIGNED_AT: "1798362000000"})
        text = keys.call_text("default", "read_only_agent", "alice-frolic", 1, NINE_O_CLOCK, "GET", EXAMPLE_TARGET, b"")
        self.assertEqual((text, len(text)), (EXAMPLE_TEXT, 173))
        self.assertTrue(keys.verify(keys.key_bytes(self.frolic.signer.public), keys.sig_bytes(headers[SIGNATURE]),
                                    EXAMPLE_TEXT))
        lines = [f"{name}: {value}\r\n" for name, value in headers.items()]         # 5.7: the six headers are
        self.assertEqual((len(lines), sum(map(len, lines)), len(lines[-1])), (6, 3395, 3248))   # 3395 bytes
        answers = []
        poll = threading.Thread(target=lambda: answers.append(self.send("alice", "GET", EXAMPLE_TARGET, headers)),
                                daemon=True)
        poll.start()
        self.wait_until(lambda: alice.long_polls == 1)                              # held as a long poll,
        self.assertEqual(answers, [])
        statement = self.alice_web.statement(alice.now_ms() + FIVE_MINUTES_MS,
                                             [agent("acme-web-pr-98 fix tests", "busy", "alice")])
        self.assertEqual(self.call("alice", "PUT", "/v1/statement", self.alice_web, wire(statement))[0], 204)
        poll.join(10)                                                               # and answered when a board changes
        self.assertFalse(poll.is_alive())
        status, picture, _ = answers[0]
        self.assertEqual(status, 200)
        self.assertGreater(picture["cursor"], 9124)
        self.assertEqual([group["name"] for group in picture["groups"]], ["default"])       # the board of `default`,
        self.assertEqual(picture["groups"][0]["lead_agents"],
                         [{"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 1,
                           "expires_at": statement.expires_at, "key": self.alice_web.entry.to_json(),
                           "agents": [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests",
                                       "state": "busy"}]}])
        self.assertEqual(list(board(alice, STAGING)), ["alice-web"])                # and nothing of `staging`, which
        self.assertNotIn("acme-web-pr-102 review", json.dumps(picture))             # has a board here too (R5.5)

    # ------------------------------------------------------------------------------------------ step 3
    def test_step_3_no_signature(self):
        """5.7, example, step 3: a script asks for `/v1/agents` with `curl`,
        as it did up to release 1.2.0: 401, `call_not_signed`. It asks for
        `/v1/nothing`: 401 again, and not 404."""
        self.a_key_for_frolic()
        self.assert_refused(self.send("alice", "GET", "/v1/agents"), 401, "call_not_signed")
        self.assert_refused(self.send("alice", "GET", "/v1/nothing"), 401, "call_not_signed")
        self.assertEqual(self.send("alice", "GET", "/v1/nothing")[:2], self.send("alice", "GET", "/v1/agents")[:2])
        self.assertEqual(self.ask(target="/v1/nothing")[0], 404)                    # it is 404 for a caller with a key

    # ------------------------------------------------------------------------------------------ step 4
    def test_step_4_a_write(self):
        """5.7, example, step 4: a statement for `alice-frolic`, signed with
        frolic's key and put in a call signed with that key: 403,
        `key_kind_not_allowed`. The call again with `lead_agent` in
        `Grange-Signer-Kind`: 401, `no_key_entry`. Had there been a lead
        agent of that name with that serial, its key would be another, and
        the answer 401, `signature_invalid`."""
        self.a_key_for_frolic()
        alice = self.store("alice")
        statement = wire(self.frolic.statement(alice.now_ms() + FIVE_MINUTES_MS,
                                               [agent("acme-web-pr-98 fix tests", "busy", "alice")]))
        signed = self.frolic.call_headers(alice.now_ms(), "PUT", "/v1/statement", statement)
        before = self.m.snapshot()
        self.assert_refused(self.send("alice", "PUT", "/v1/statement", signed, statement), 403,
                            "key_kind_not_allowed", signer_kind="read_only_agent",
                            signer_kinds_allowed=["lead_agent", "superuser"])   # a read-only agent's key puts nothing
        # the call again, with `lead_agent` in `Grange-Signer-Kind`: as it was signed, and signed anew
        as_a_lead = (self.frolic.signer, self.frolic.caller._replace(kind=LEAD))
        self.assert_refused(self.send("alice", "PUT", "/v1/statement", {**signed, KIND: "lead_agent"}, statement),
                            401, "no_key_entry")
        self.assert_refused(self.call("alice", "PUT", "/v1/statement", as_a_lead, statement), 401, "no_key_entry")
        self.assertEqual(self.m.snapshot(), before)                                 # and no board has changed
        # "Had there been one with that serial": Don signs a lead agent of that name a key, which is another
        namesake = Lead(self.don, "alice-frolic")
        self.assertEqual(namesake.key_serial, self.frolic.key_serial)
        self.assertNotEqual(namesake.signer.public, self.frolic.signer.public)
        self.assertEqual(self.call("alice", "PUT", "/v1/key", self.of_default, wire(namesake.entry))[0], 204)
        self.assert_refused(self.send("alice", "PUT", "/v1/statement", {**signed, KIND: "lead_agent"}, statement),
                            401, "signature_invalid")
        self.assert_refused(self.call("alice", "PUT", "/v1/statement", as_a_lead, statement), 401,
                            "signature_invalid")
        self.assertEqual(board(alice), {})

    # ------------------------------------------------------------------------------------------ step 5
    def test_step_5_another_group(self):
        """5.7, example, step 5: frolic, whose key is signed into `default`,
        asks Alice's grange for `/v1/mesh?group=staging`: 403,
        `not_the_signers_group`. It sends `staging` in `Grange-Group`
        instead: 401, `no_key_entry`."""
        self.a_key_for_frolic()
        alice = self.store("alice")
        self.assertTrue(alice.cfg.carries(STAGING))                                 # her grange carries `staging`
        self.assertEqual(self.ask(target="/v1/mesh")[1]["group"], "default")
        self.assert_refused(self.ask(target="/v1/mesh?group=staging"), 403, "not_the_signers_group", group="default")
        # `staging` in `Grange-Group` instead: in the call as it was signed, and in one signed for `staging`
        signed = self.frolic.call_headers(alice.now_ms(), "GET", "/v1/mesh")
        self.assert_refused(self.send("alice", "GET", "/v1/mesh", {**signed, GROUP: "staging"}), 401, "no_key_entry")
        in_staging = (self.frolic.signer, self.frolic.caller._replace(group=STAGING))
        self.assert_refused(self.call("alice", "GET", "/v1/mesh", in_staging), 401, "no_key_entry")
        self.assertIsNone(alice.key_entry(STAGING, "alice-frolic", READ))       # `staging` has no such read-only agent

    # ------------------------------------------------------------------------------------------ step 6
    def test_step_6_another_grange(self):
        """5.7, example, step 6. Frolic on Alice's second laptop, with the
        same key, calls the grange there and is answered as before: every
        grange of `default` remembers the entry, so the key is good at each
        of them. Here each grange of the mesh stands for `alice-desk` in
        turn. A script with no key is answered 401 whatever it sends, and a
        grange's answer carries no signature of its own (R9.22). That a
        grange's port is published on its own machine alone is the compose
        file's doing (R8.18), which the plain driver checks."""
        self.a_key_for_frolic()
        for grange in GRANGES:
            for target in ("/v1/agents", "/v1/agents?after=0&wait=30", "/v1/mesh", "/health", "/version"):
                signed = self.frolic.call_headers(self.store(grange).now_ms(), "GET", target)
                self.assertEqual(self.send(grange, "GET", target, signed)[0], 200, (grange, target))
        # the same call is answered alike on the listener the published port leads to and on loopback
        published, loopback = self.ports["alice"], self.listen("alice", health_unsigned=True)
        for target in ("/v1/agents", "/v1/mesh/gossip?lead_agent=alice-web"):
            signed = self.frolic.call_headers(self.store("alice").now_ms(), "GET", target)
            answered = self.send("alice", "GET", target, signed, port=published)
            self.assertEqual(answered[0], 200, target)
            self.assertEqual(self.send("alice", "GET", target, signed, port=loopback)[:2], answered[:2], target)
        # a script with no key
        for method, target, body in (("GET", "/v1/agents", None), ("GET", "/health", None), ("GET", "/version", None),
                                     ("GET", "/v1/mesh", None), ("GET", "/v1/tailnet", None), ("GET", "/", None),
                                     ("GET", "/v1/nothing", None), ("POST", "/v1/tailnet/ping?peer=bob", None),
                                     ("PUT", "/v1/statement", b"{}"), ("PUT", "/v1/key", b"{}"),
                                     ("DELETE", "/v1/key", b"{}"), ("POST", "/v1/agents", None)):
            self.assert_refused(self.send("alice", method, target, body=body, port=published), 401, "call_not_signed")
        # or with a key that nobody signed, under frolic's name
        forged = (Signer(), self.frolic.caller)
        self.assert_refused(self.call("alice", "GET", "/v1/agents", forged, port=published), 401, "signature_invalid")
        # R9.22: the answer is as it is, with no signature of the grange's
        status, picture, headers = self.ask(port=published)
        self.assertEqual((status, header(headers, "Content-Type")), (200, "application/json"))
        self.assertEqual([name for name in headers if name.lower().startswith("grange-")], [])

    # ------------------------------------------------------------------------------------------ step 7
    def test_step_7_a_clock_that_is_wrong(self):
        """5.7, example, step 7: the clock the grange goes by has run five
        minutes ahead of the one frolic goes by. Frolic's calls are refused
        with 401, `signed_too_long_ago`, and the refusal gives `signed_at`
        and `grange_clock`, 300,000 apart."""
        self.a_key_for_frolic()
        slow = NINE_O_CLOCK - 300_000                                               # 08:55:00 by frolic's clock
        for target in ("/v1/agents", EXAMPLE_TARGET, "/v1/mesh", "/health"):
            body = self.assert_refused(self.ask(target=target, signed_at=slow), 401, "signed_too_long_ago",
                                       signed_at=slow, grange_clock=NINE_O_CLOCK)
            self.assertEqual(body["grange_clock"] - body["signed_at"], 300_000)     # by how much the clock is off
        self.assertEqual(self.ask()[0], 200)                                        # a call signed by the grange's own time is answered

    # ------------------------------------------------------------------------------------------ step 8
    def test_step_8_a_grange_that_has_just_started(self):
        """5.7, example, step 8: Alice runs `make update`. For a moment her
        grange remembers no entry, and frolic's call is answered 401,
        `no_key_entry`. Its first repair brings every entry (R5.40), and
        frolic's next call is answered."""
        self.a_key_for_frolic()
        self.assertEqual(self.ask()[0], 200)
        self.stop("alice")                                                          # `make update`: her grange stops,
        alice = self.start("alice", repairs=False)                                  # and starts, not yet repaired
        self.assertIsNone(alice.key_entry(DEFAULT, "alice-frolic", READ))           # it remembers no entry
        self.assert_refused(self.ask(), 401, "no_key_entry")
        request = alice.repair_request(DEFAULT)                                 # its first repair, with Bob's grange
        self.assertEqual((request.digest, request.read_only_digest), ({}, {}))
        answer = self.store("bob").answer_repair(request, source="alice")
        self.assertEqual(sorted((entry.kind, entry.agent_id) for entry in answer.key_entries),
                         [("lead_agent", "alice-web"), ("read_only_agent", "alice-frolic")])     # every entry
        alice.take_repair_response(answer, source="bob")
        self.assertEqual(alice.key_entry(DEFAULT, "alice-frolic", READ), self.frolic.entry)
        status, picture, _ = self.ask()                                             # and frolic's next call is answered
        self.assertEqual((status, [group["name"] for group in picture["groups"]]), (200, ["default"]))

    # ------------------------------------------------------------------------------------------ step 9
    def test_step_9_a_key_taken_away(self):
        """5.7, example, step 9: Don removes the key, and within the 5
        seconds every grange remembers the removal, serial 2. A call signed
        with that key is answered 401, `key_removed`, by every grange. Don
        makes Alice's frolic a new key, which the tool signs with serial 3."""
        self.a_key_for_frolic()
        for gid in GRANGES:
            self.assertEqual(self.ask(gid)[0], 200)                                 # any grange of the group answers it
        lost = (self.frolic.signer, self.frolic.caller)                             # the key on the lost laptop
        removal = self.frolic.removal()                             # `make remove-key ID=alice-frolic READ_ONLY=1`
        self.assertEqual((removal.key_serial, removal.public_key, removal.kind), (2, None, "read_only_agent"))
        self.assertEqual(self.call("djp3", "DELETE", "/v1/key", self.of_default, wire(removal))[:2], (204, None))
        self.within(5, lambda: self.remembered(removal))
        for gid in GRANGES:
            self.assert_refused(self.call(gid, "GET", "/v1/agents", lost), 401, "key_removed",
                                key_serial_remembered=2)
            self.assert_refused(self.call(gid, "GET", EXAMPLE_TARGET, lost), 401, "key_removed",
                                key_serial_remembered=2)
        third = self.frolic.new_key()                                               # a new key for Alice's frolic,
        self.assertEqual((third.key_serial, third.kind), (3, "read_only_agent"))    # which the tool signs with serial 3
        self.assertEqual(self.call("djp3", "PUT", "/v1/key", self.of_default, wire(third))[:2], (204, None))
        self.within(5, lambda: self.remembered(third))
        for gid in GRANGES:
            self.assertEqual(self.ask(gid)[0], 200)                                 # frolic reads again, under it,
            self.assertEqual(self.call(gid, "GET", "/v1/agents", lost)[0], 401)     # and the lost key stays out


if __name__ == "__main__":
    unittest.main()
