"""A signed call to the local API (5.7), as the first item of R10.9 asks for it.

The keys are real ML-DSA-44 keys made for the run, and the grange is `alice`,
on a clock the test moves. Nearly every call goes over an in-process server on
loopback, since the header of a 401, the 503, the 413, and the 404 and 405 are
the handler's own. The signed text needs no key, and is looked at by itself.

  the signed text     R5.45: for each kind of key, with a body and with none; the example of 5.7 byte for byte
  a call taken        R5.44, R5.46: for each kind of key; the headers' names in any case; other headers; no session
  the headers         R5.44: a header missing, a header given twice, and each header malformed: `call_not_signed`
  the refusals        R5.46, R5.42: each by its status, its code, and its fields, in their order; the 401's header
  the clock           R5.46: 59 seconds back and 59 ahead taken, 61 either way refused with both times
  sent again          R5.45: with another body, path, query, method, or group, and under another name or time
  what a key may ask  R5.47: every route and method against every kind of key, as its table has it
  the group           R5.47, R5.19: `group=`; a statement, an entry, and a removal for another group; another
                      lead agent's statement, put with a lead agent's key and with the super user's
  the board           R5.5: `/v1/agents` holds the call's group alone on a grange that carries two
  unsigned            R5.48: no route on the bridge address, and `GET /health` alone on loopback
  before and after    R5.46: the 503 and the 413 before the signature is looked at, 404 and 405 after it
  the count           R5.46: `local_api.signature_refusals` in `/v1/mesh` counts each 401, and nothing else
  nothing changes     R5.46: a refusal leaves what the grange holds as it was
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import threading
import time
import unittest
from pathlib import Path

import freshness
from grange import calls, keys
from grange.api_local import NO_CORE, LocalApp, make_handler
from grange.calls import Caller
from grange.clock import FakeClock
from grange.freshness_watch import FreshnessState
from grange.httpbase import Server
from grange.model import encode_json
from grange.state import Refusal
from grange.stats import Stats
from grange.tailnet import NoSidecar

from helpers import agent, board, make_store, signed_call
from keysupport import EXAMPLE as STATEMENT_EXAMPLE
from keysupport import Lead, Reader, Signer, needs_openssl

REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
TLS_HASH = "sha256:" + "5be1" * 16      # the hash of a TLS key, as a running grange gives it (R5.50)
OWN, BOB = "100.64.0.6:7789", "100.64.0.9:7789"
MIB = 1 << 20
NINE_O_CLOCK = 1798362000000            # 09:00:00 UTC on 2026-12-27, in milliseconds: the time of the example of 5.7
NOTHING = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"    # the SHA-256 of nothing
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ZEROS = base64.b64encode(bytes(keys.SIG_BYTES)).decode("ascii")     # well formed, and the signature of nothing
READ, LEAD, BOSS = keys.READ_ONLY_AGENT, keys.LEAD_AGENT, keys.SUPERUSER
KINDS = (READ, LEAD, BOSS)
GROUP, KIND, ID, SERIAL, SIGNED_AT, SIGNATURE = (calls.GROUP_HEADER, calls.KIND_HEADER, calls.ID_HEADER,
                                                 calls.SERIAL_HEADER, calls.SIGNED_AT_HEADER, calls.SIGNATURE_HEADER)

# R5.45 prints the signed text of the call at the head of 5.7. This is it, copied from there.
EXAMPLE_TARGET = "/v1/agents?after=9124&wait=30"
EXAMPLE_TEXT = (b"agent-grange call v1\n"
                b"default\n"
                b"read_only_agent\n"
                b"alice-frolic\n"
                b"1\n"
                b"1798362000000\n"
                b"GET\n"
                b"/v1/agents?after=9124&wait=30\n"
                b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n")

# The first two tables of R5.42 as the requirements write them: of the call's signature, in the
# order of R5.46, and of what the signer's key may do (R5.47). Each row is its status, its code,
# and the fields beside it.
ROWS = (
    (401, "call_not_signed", ()),
    (401, "group_not_carried", ()),
    (401, "group_without_superuser_key", ()),
    (401, "no_key_entry", ()),
    (401, "key_removed", ("key_serial_remembered",)),
    (401, "key_serial_mismatch", ("key_serial_remembered",)),
    (401, "signature_invalid", ()),
    (401, "signed_too_long_ago", ("signed_at", "grange_clock")),
    (401, "signed_too_far_ahead", ("signed_at", "grange_clock")),
    (403, "key_kind_not_allowed", ("signer_kind", "signer_kinds_allowed")),
    (403, "not_the_signers_group", ("group",)),
    (403, "not_the_signers_statement", ()),
)
FIELDS = {(status, code): fields for status, code, fields in ROWS}
OF_THE_SIGNATURE = tuple(code for status, code, _ in ROWS if status == 401)

# The table of R5.47 as the requirements write it: the kinds of key that may make each call.
MAY = {
    ("GET", "/health"): {READ, LEAD, BOSS},
    ("GET", "/version"): {READ, LEAD, BOSS},
    ("GET", "/v1/agents"): {READ, LEAD, BOSS},
    ("GET", "/v1/mesh"): {READ, LEAD, BOSS},
    ("GET", "/v1/mesh/gossip"): {READ, LEAD, BOSS},
    ("GET", "/v1/tailnet"): {READ, LEAD, BOSS},
    ("POST", "/v1/tailnet/ping"): {READ, LEAD, BOSS},
    ("PUT", "/v1/statement"): {LEAD, BOSS},
    ("PUT", "/v1/key"): {BOSS},
    ("DELETE", "/v1/key"): {BOSS},
}
COLUMNS = {"read-only agent's key": READ, "lead agent's key": LEAD, "super user's key": BOSS}

# What no route has: a path there is not, and a method its route does not accept (R5.46).
NO_SUCH_PATH = (("GET", "/"), ("GET", "/v1"), ("GET", "/v1/nothing"), ("PUT", "/v1/farm"), ("GET", "/v1/keys"),
                ("POST", "/v1/gossip"), ("GET", "/health/"), ("GET", "/Health"), ("GET", "/v1/agents/"))
NO_SUCH_METHOD = (("POST", "/v1/agents"), ("PUT", "/v1/agents"), ("DELETE", "/v1/agents"), ("GET", "/v1/statement"),
                  ("POST", "/v1/statement"), ("DELETE", "/v1/statement"), ("GET", "/v1/key"), ("POST", "/v1/key"),
                  ("PATCH", "/v1/key"), ("PUT", "/health"), ("POST", "/health"), ("DELETE", "/version"),
                  ("PUT", "/v1/mesh"), ("POST", "/v1/mesh/gossip"), ("PUT", "/v1/tailnet"),
                  ("GET", "/v1/tailnet/ping"), ("BREW", "/v1/tailnet"))


def wire(value) -> bytes:
    """A statement, an entry, or a removal as the bytes that are sent."""
    return encode_json(value.to_json())


def header(headers: dict, name: str):
    """The value of an answer's header, its name read without regard to case; None when it is not there."""
    return {key.lower(): value for key, value in headers.items()}.get(name.lower())


def another_spelling(sig: str) -> str:
    """The same 2420 bytes in base64 that is not the one spelling (R4.11).
    The last character before the padding carries two bits that no byte
    takes; they are zero in the one spelling, and one of them is set here."""
    return sig[:-2] + ALPHABET[ALPHABET.index(sig[-2]) | 1] + sig[-1]


class OneNeighbour:
    """In the place of gossip.Core, for the two routes that ask it: this
    grange has discovered one address, that of Bob's grange."""

    def mesh_view(self, group: str) -> dict:
        return dict(NO_CORE, address=OWN)

    def find_address(self, peer: str):
        return BOB if peer in ("bob", BOB) else None

    def bound_id(self, address: str):
        return "bob" if address == BOB else None


class Sidecar(NoSidecar):
    """In the place of the Tailscale sidecar: it keeps the pings it is asked for (R5.27)."""

    def __init__(self):
        self.pings: list = []

    def ping(self, address: str, peer_id) -> tuple:
        self.pings.append((address, peer_id))
        return 200, {"ok": True, "latency_ms": 1.5, "path": "direct", "endpoint": "203.0.113.9:41641",
                     "derp_region_id": None, "derp_region_code": "", "error": ""}


# --------------------------------------------------------------------------- the signed text (R5.45)

class TheSignedTextTest(unittest.TestCase):
    """R5.45: what the signature of a call covers. No key is needed to build it."""

    def text(self, **change) -> bytes:
        """The text of the example of 5.7, with what is given here in the place of its own."""
        call = {"group": "default", "kind": READ, "agent_id": "alice-frolic", "key_serial": 1,
                "signed_at": NINE_O_CLOCK, "method": "GET", "target": EXAMPLE_TARGET, "body": b""}
        call.update(change)
        return keys.call_text(**call)

    def test_the_example_of_5_7_byte_for_byte(self):
        """R5.45: for the call at the head of 5.7 the text is 173 bytes, in nine lines, each ended by a line feed."""
        text = self.text()
        self.assertEqual(text, EXAMPLE_TEXT)
        self.assertEqual((len(text), text.count(b"\n"), text[-1:]), (173, 9, b"\n"))
        self.assertEqual(text.decode("utf-8").encode("utf-8"), text)

    def test_the_lines_for_each_kind_of_key_with_a_body_and_with_none(self):
        """R5.45: the call's own first line; the group; the kind of key; for a
        lead agent's key or a read-only agent's the id and then the key
        serial, and for a super user's neither line; the time of signing; the
        method; the request target; and the SHA-256 of the body."""
        for body in (b"", b'{"signed":{"group":"staging"},"sig":"AAAA"}', b"\x00\xff\n"):
            digest = hashlib.sha256(body).hexdigest()
            for kind, who in ((LEAD, ["alice-web", "2"]), (READ, ["alice-frolic", "2"]), (BOSS, [])):
                with self.subTest(kind=kind, body=body):
                    text = self.text(group="staging", kind=kind, agent_id=who[0] if who else None,
                                     key_serial=2 if who else None, signed_at=NINE_O_CLOCK + 1, method="PUT",
                                     target="/v1/statement", body=body)
                    self.assertEqual(text.decode("utf-8").split("\n"),
                                     ["agent-grange call v1", "staging", kind, *who, "1798362000001", "PUT",
                                      "/v1/statement", digest, ""])
                    self.assertEqual(text.count(b"\n"), 9 if who else 7)

    def test_a_super_users_call_that_puts_a_key_entry_has_seven_lines(self):
        """R5.45: the first two, then `superuser`, the time, `PUT`, `/v1/key`,
        and the hash of the entry's bytes as they are sent."""
        sent = encode_json(STATEMENT_EXAMPLE["key_entry"])
        text = keys.call_text("default", BOSS, None, None, NINE_O_CLOCK, "PUT", "/v1/key", sent)
        self.assertEqual(text, b"agent-grange call v1\ndefault\nsuperuser\n1798362000000\nPUT\n/v1/key\n"
                         + hashlib.sha256(sent).hexdigest().encode("ascii") + b"\n")
        self.assertEqual(text.count(b"\n"), 7)
        # the entry's bytes as they are sent: the same entry written another way is another body
        spaced = json.dumps(STATEMENT_EXAMPLE["key_entry"], indent=1).encode("utf-8")
        self.assertNotEqual(keys.call_text("default", BOSS, None, None, NINE_O_CLOCK, "PUT", "/v1/key", spaced), text)

    def test_a_super_users_call_has_no_line_for_an_id_or_a_key_serial(self):
        """R5.45: for a super user's neither line, whatever is handed in."""
        self.assertEqual(self.text(kind=BOSS, agent_id="alice-web", key_serial=4),
                         self.text(kind=BOSS, agent_id=None, key_serial=None))
        self.assertEqual(self.text(kind=BOSS).count(b"\n"), 7)

    def test_a_call_with_no_body_has_the_sha_256_of_nothing(self):
        """R5.45: 64 hexadecimal digits in lowercase, and for a call with no body the SHA-256 of nothing."""
        self.assertEqual(hashlib.sha256(b"").hexdigest(), NOTHING)
        for kind in KINDS:
            last = self.text(kind=kind).split(b"\n")[-2].decode("ascii")
            self.assertEqual(last, NOTHING)
        last = self.text(body=b"\xff" * 4096).split(b"\n")[-2].decode("ascii")
        self.assertRegex(last, r"\A[0-9a-f]{64}\Z")
        self.assertEqual(last, hashlib.sha256(b"\xff" * 4096).hexdigest())

    def test_the_text_stays_short_however_long_the_body_is(self):
        """R5.45: the body is hashed so that the text stays short."""
        self.assertEqual(len(self.text(method="PUT", body=b"x" * MIB)), len(self.text(method="PUT", body=b"x")))

    def test_the_target_is_the_path_and_the_query_exactly_as_the_request_line_has_them(self):
        """R5.45: nothing in it is decoded, put in order, or dropped."""
        for target in ("/v1/agents", "/v1/agents?", "/v1/agents?wait=30&after=9124", "/v1/mesh?group=%64efault",
                       "/v1/mesh/gossip?lead_agent=alice-web&group=default", "/v1/tailnet/ping?peer=100.64.0.9%3A7789",
                       "/v1/agents?after=9124&wait=30#top", "/v1/agents?after=9124&&wait=30"):
            with self.subTest(target=target):
                self.assertEqual(self.text(target=target).split(b"\n")[-3], target.encode("ascii"))
        # a grange builds it from the bytes of the request line, a caller from text: the same text
        self.assertEqual(self.text(target=EXAMPLE_TARGET.encode("ascii")), EXAMPLE_TEXT)
        self.assertEqual(self.text(target="/v1/mesh?note=caf\u00e9"), self.text(target=b"/v1/mesh?note=caf\xc3\xa9"))

    def test_the_method_is_in_capitals(self):
        """R5.45: the method, in capitals, as the request line has it."""
        for method in ("GET", "PUT", "POST", "DELETE"):
            self.assertEqual(self.text(method=method).split(b"\n")[-4], method.encode("ascii"))
        self.assertNotEqual(self.text(method="get"), self.text(method="GET"))

    def test_each_line_is_there_so_that_the_text_of_one_call_is_that_of_no_other(self):
        """R5.45: not for another group, under another key, at another time,
        with another method, on another path or with other parameters, or
        with another body."""
        others = [self.text(group="staging"), self.text(kind=LEAD), self.text(agent_id="alice-grange-viz"),
                  self.text(key_serial=2), self.text(signed_at=NINE_O_CLOCK + 1), self.text(method="POST"),
                  self.text(target="/v1/mesh"), self.text(target="/v1/agents?after=9125&wait=30"),
                  self.text(body=b"{}"), self.text(kind=BOSS)]
        self.assertEqual(len({EXAMPLE_TEXT, *others}), len(others) + 1)

    def test_the_first_line_is_the_calls_own(self):
        """R5.45: so the signature of a call is the signature of no statement
        and of no key entry, and the other way round."""
        key = STATEMENT_EXAMPLE["key_entry"]["signed"]["public_key"]
        first = [text.split(b"\n", 1)[0] for text in (
            keys.signed_text(1, "default", "alice-web", 1, key),
            keys.signed_text(1, "default", "alice-frolic", 1, key, READ),
            keys.removal_text(1, "default", "alice-web", 2),
            keys.removal_text(1, "default", "alice-frolic", 2, READ),
            keys.statement_text(1, "default", "alice-web", 1, 12, NINE_O_CLOCK, ()))]
        self.assertEqual(EXAMPLE_TEXT.split(b"\n", 1)[0], b"agent-grange call v1")
        self.assertNotIn(b"agent-grange call v1", first)
        self.assertEqual(len(set(first)), 5)


@unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
class TheRequirementsTest(unittest.TestCase):
    """The example and the tables these tests hold the code to are the ones section 5 prints."""

    @classmethod
    def setUpClass(cls):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        start = text.index("### 5.7 A signed call")
        cls.section = text[start:text.index("\n## 6. ", start)]
        start = text.index("- **R5.42**")
        cls.refusals = text[start:text.index("Of what was put", start)]

    def rule(self, number: str, following: str) -> str:
        start = self.section.index(f"- **{number}**")
        return self.section[start:self.section.index(following, start)]

    @staticmethod
    def cells(line: str) -> list:
        return [cell.strip() for cell in line.strip().strip("|").split("|")] if line.lstrip().startswith("|") else []

    def test_the_signed_text_of_the_example(self):
        """R5.45 prints the text, and says it is 173 bytes."""
        rule = self.rule("R5.45", "- **R5.46**")
        printed = re.search(r"```\n(.*?)```", rule, re.S).group(1)
        lines = [line.strip() for line in printed.splitlines() if line.strip()]
        self.assertEqual("".join(line + "\n" for line in lines).encode("utf-8"), EXAMPLE_TEXT)
        self.assertIn("173 bytes", rule)
        self.assertIn("seven lines", rule)

    def test_the_call_at_the_head_of_the_section_is_the_one_that_text_is_of(self):
        """5.7: the request line and the six headers printed there give the text R5.45 prints."""
        printed = re.search(r"```\n(.*?)```", self.section, re.S).group(1).splitlines()
        method, target, _ = printed[0].split(" ")
        sent = dict(line.split(": ", 1) for line in printed[1:])
        self.assertEqual(list(sent), ["Host", GROUP, KIND, ID, SERIAL, SIGNED_AT, SIGNATURE])
        self.assertEqual((method, target), ("GET", EXAMPLE_TARGET))
        self.assertEqual(keys.call_text(sent[GROUP], sent[KIND], sent[ID], int(sent[SERIAL]), int(sent[SIGNED_AT]),
                                        method, target, b""), EXAMPLE_TEXT)
        self.assertEqual(int(sent[SIGNED_AT]), NINE_O_CLOCK)

    def test_the_refusals_of_a_calls_signature_and_of_what_its_key_may_do(self):
        """R5.42: the first two tables, row for row and in their order."""
        rows = [(int(cells[0]), cells[1].strip("`"), tuple(re.findall(r"`([a-z_]+)`", cells[3])))
                for cells in map(self.cells, self.refusals.splitlines()) if len(cells) == 4 and cells[0].isdigit()]
        self.assertEqual(tuple(rows), ROWS)

    def test_what_a_key_may_ask(self):
        """R5.47: the table, cell for cell. A cell that is not `no` says the key may."""
        columns, table = None, {}
        for cells in map(self.cells, self.rule("R5.47", "- **R5.48**").splitlines()):
            if len(cells) != 4:
                continue
            if cells[0] == "call":
                columns = [COLUMNS[cell] for cell in cells[1:]]
            for method, path in re.findall(r"`([A-Z]+) (/[a-z0-9/]+)`", cells[0]):
                self.assertNotIn((method, path), table)
                table[(method, path)] = {kind for kind, cell in zip(columns, cells[1:]) if cell != "no"}
        self.assertEqual(table, MAY)


class WhatTheCodeHoldsTest(unittest.TestCase):
    """The names and the table the code has are those of 5.7. No key is needed."""

    def test_the_six_headers(self):
        """5.7: the names of the headers, and the three words for a kind of key."""
        self.assertEqual((GROUP, KIND, ID, SERIAL, SIGNED_AT, SIGNATURE),
                         ("Grange-Group", "Grange-Signer-Kind", "Grange-Signer-Id", "Grange-Key-Serial",
                          "Grange-Signed-At", "Grange-Signature"))
        self.assertEqual(sorted(KINDS), ["lead_agent", "read_only_agent", "superuser"])

    def test_what_a_key_may_ask_is_the_table_of_r5_47(self):
        """R5.47: every route and method, and the kinds of key that may ask for each."""
        self.assertEqual({call: set(kinds) for call, kinds in calls.MAY.items()}, MAY)
        self.assertEqual({(method, path) for path, methods in calls.ROUTES.items() for method in methods}, set(MAY))

    def test_a_key_that_may_not_is_told_the_kinds_that_may(self):
        """R5.47, R5.42: 403, `key_kind_not_allowed`, with the signer's kind and the kinds that may."""
        callers = {LEAD: Caller("default", LEAD, "alice-web", 1), READ: Caller("default", READ, "alice-frolic", 1),
                   BOSS: Caller("default", BOSS)}
        for (method, path), allowed in MAY.items():
            for kind in KINDS:
                with self.subTest(call=f"{method} {path}", kind=kind):
                    if kind in allowed:
                        self.assertIsNone(calls.may(callers[kind], method, path))
                        continue
                    with self.assertRaises(Refusal) as caught:
                        calls.may(callers[kind], method, path)
                    refusal = caught.exception
                    self.assertEqual((refusal.status, refusal.reason), (403, "key_kind_not_allowed"))
                    self.assertEqual(sorted(refusal.detail), ["signer_kind", "signer_kinds_allowed"])
                    self.assertEqual(refusal.detail["signer_kind"], kind)
                    self.assertEqual(set(refusal.detail["signer_kinds_allowed"]), allowed)


# --------------------------------------------------------------------------- the grange the calls are made to

@needs_openssl
class Grange(unittest.TestCase):
    """The grange `alice`, on a clock the test moves, with its local API on
    an in-process server on loopback. It carries `default`, whose super user
    is `boss`; `staging`, whose super user is `second`; and `scratch`, for
    which it has no super user key. In `default` it remembers the lead agent
    `alice-web` and the read-only agent `alice-frolic`, each with serial 1.
    Its clock stands at the time of the example of 5.7."""
    health_unsigned = False

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()

    def groups(self) -> tuple:
        return (("default", self.boss.public), ("staging", self.second.public), ("scratch", ""))

    def setUp(self):
        self.clock = FakeClock(wall=NINE_O_CLOCK // 1000)
        self.store = make_store("alice", self.clock, groups=self.groups())
        self.stats = Stats(self.clock)
        self.fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                                    "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        self.sidecar = Sidecar()
        self.app = LocalApp(self.store, self.stats, BUILD, self.fresh_cfg, self.fresh_state, core=OneNeighbour(),
                            sidecar=self.sidecar, tls_public_key_hash=TLS_HASH)
        self.lead, self.reader = Lead(self.boss, "alice-web"), Reader(self.boss, "alice-frolic")
        for entry in (self.lead.entry, self.reader.entry):
            self.store.put_key(entry)
        self.extra = None
        self.port = self.serve(self.health_unsigned)

    def serve(self, health_unsigned: bool = False) -> int:
        """One listener of the local API, on loopback and a port the system picks. Returns the port."""
        server = Server(("127.0.0.1", 0), make_handler(self.app, health_unsigned))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    # ------------------------------------------------------------------------------------- who calls
    def now(self) -> int:
        """This grange's clock, as a call's time of signing is written (R5.44)."""
        return self.store.now_ms()

    def later(self, seconds: float = 300) -> int:
        return self.now() + int(seconds * 1000)

    def who(self, by) -> tuple:
        """(the key that signs, the caller it signs as). `by` is a kind of
        key, for the three of `default` that this grange can check; a lead
        agent or a read-only agent; or the two themselves."""
        if isinstance(by, Lead):
            return by.signer, by.caller
        if isinstance(by, tuple):
            return by
        return {LEAD: (self.lead.signer, self.lead.caller), READ: (self.reader.signer, self.reader.caller),
                BOSS: (self.boss, self.boss.superuser("default"))}[by]

    def signed(self, by=READ, method: str = "GET", target: str = "/v1/agents", body: bytes = b"",
               signed_at: int = None) -> dict:
        """The headers of a call signed with the key of `by` (R5.44), at this grange's clock unless a time is given."""
        signer, caller = self.who(by)
        return signer.call_headers(caller, self.now() if signed_at is None else signed_at, method, target, body)

    def call(self, method: str, target: str, by=READ, body: bytes = None, headers=None, signed_at: int = None,
             port: int = None) -> tuple:
        """One call signed with the key of `by`: (status, the JSON answered or
        None, the answer's headers). `headers` change, take away, or repeat
        what is sent, as `helpers.signed_call` has it."""
        signer, caller = self.who(by)
        return signed_call(port or self.port, method, target, signer=signer, caller=caller,
                           signed_at=self.now() if signed_at is None else signed_at, body=body, headers=headers)

    def send(self, method: str, target: str, headers=None, body: bytes = None, port: int = None) -> tuple:
        """One call with these headers and no others of the six: unsigned
        when there are none, and otherwise signed as whoever made them signed
        it, for whatever call they signed."""
        return signed_call(port or self.port, method, target, body=body, headers=headers or {})

    def declared(self, method: str, target: str, length: int, headers: dict = None) -> tuple:
        """The answer to a call that declares `length` bytes of body and
        sends none of them: what is refused for its size is refused before it
        is read."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, target)
            for name, value in (headers or {}).items():
                conn.putheader(name, value)
            conn.putheader("Content-Length", str(length))
            conn.endheaders()
            answer = conn.getresponse()
            data = answer.read()
            return answer.status, (json.loads(data) if data else None), dict(answer.getheaders())
        finally:
            conn.close()

    def as_it_is_written(self, request: bytes) -> tuple:
        """The answer to a request sent as these bytes, for a request line that `http.client` will not write."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.sendall(request)
            answer = http.client.HTTPResponse(sock, method=request.split(b" ", 1)[0].decode("ascii"))
            answer.begin()
            data = answer.read()
            return answer.status, (json.loads(data) if data else None), dict(answer.getheaders())

    def check(self, headers: dict, method: str = "GET", target="/v1/agents", body: bytes = b"") -> Caller:
        """What `calls.check` makes of a call with these headers, with no server between."""
        message = http.client.HTTPMessage()
        for name, value in headers.items():
            message[name] = value
        return calls.check(self.store, message, method, target, body)

    # ------------------------------------------------------------------------------------ what is put
    def statement(self, lead: Lead = None, agents=None, serial: int = None, seconds: float = 300):
        """The next statement of a lead agent, `alice-web` unless another is given."""
        agents = agents if agents is not None else [agent("acme-web-pr-98 fix tests", account="alice")]
        return (lead or self.lead).statement(self.later(seconds), agents, serial=serial)

    def well_formed(self) -> dict:
        """For each call of the table of R5.47, a target and a body that its
        route takes, made anew at each asking: the next statement of
        `alice-web`, an entry for `carol-api` with serial 1, and its removal
        with serial 2."""
        carol = Lead(self.boss, "carol-api")
        return {
            ("GET", "/health"): ("/health", None),
            ("GET", "/version"): ("/version", None),
            ("GET", "/v1/agents"): ("/v1/agents", None),
            ("GET", "/v1/mesh"): ("/v1/mesh", None),
            ("GET", "/v1/mesh/gossip"): ("/v1/mesh/gossip?lead_agent=alice-web", None),
            ("GET", "/v1/tailnet"): ("/v1/tailnet", None),
            ("POST", "/v1/tailnet/ping"): ("/v1/tailnet/ping?peer=bob", None),
            ("PUT", "/v1/statement"): ("/v1/statement", wire(self.statement())),
            ("PUT", "/v1/key"): ("/v1/key", wire(carol.entry)),
            ("DELETE", "/v1/key"): ("/v1/key", wire(carol.removal())),
        }

    # ------------------------------------------------------------------------------- what is answered
    def assert_refused(self, answer: tuple, status: int, code: str, **fields) -> dict:
        """`answer` is the refusal R5.42 gives for `code` under `status`: the
        words, the code, and beside them the fields given here and no others,
        each with its value and a number where it is one. For a row of the
        first two tables the fields are those of the row. A 401 has the
        header HTTP asks of one (R5.46). Returns the body."""
        got, body, headers = answer
        self.assertIsInstance(body, dict, answer)
        self.assertEqual((got, body.get("refusal_reason")), (status, code), body)
        self.assertIsInstance(body.get("error"), str, body)
        self.assertGreater(len(body["error"].split()), 2, body)                 # words, for a person
        if (status, code) in FIELDS:
            self.assertEqual(sorted(fields), sorted(FIELDS[(status, code)]), "a value for every field of the row")
        self.assertEqual(sorted(body), sorted(["error", "refusal_reason", *fields]), body)
        for name, value in fields.items():
            self.assertIs(type(body[name]), type(value), name)                  # a number is no string, and no true
            if isinstance(value, list):
                self.assertEqual(sorted(body[name]), sorted(value), name)
            else:
                self.assertEqual(body[name], value, name)
        if status == 401:
            self.assertEqual(header(headers, "WWW-Authenticate"), "Grange-Signature", headers)
        return body

    def assert_error_alone(self, answer: tuple, status: int) -> None:
        """Every other refusal of the local API has `error` alone (R5.42)."""
        got, body, _ = answer
        self.assertEqual(got, status, answer)
        self.assertEqual(sorted(body), ["error"], body)

    def one_of_each(self, method: str = "GET", target: str = "/v1/agents", body: bytes = None) -> list:
        """One call for each row of the first table of R5.42, in the order of
        R5.46, each of them `method target` with `body`: (the code, the
        fields beside it, what sends the call and returns its answer). Each
        fails the one check and passes those before it. Where a key of any
        kind can fail the check the super user's does, the key that may make
        every call; the three checks of an entry are a lead agent's.
        `carol-api` has no entry here, the key of `dave-ops` was removed with
        serial 2, and `bob-docs` has a newer key, serial 2, than the one that
        signs."""
        if self.extra is None:
            removed, renewed = Lead(self.boss, "dave-ops"), Lead(self.boss, "bob-docs")
            older = (renewed.signer, renewed.caller)
            for entry in (removed.entry, renewed.entry, renewed.new_key()):
                self.store.put_key(entry)
            self.store.remove_key(removed.removal())
            self.extra = (Lead(self.boss, "carol-api"), removed, older)
        unknown, removed, older = self.extra
        now = self.now()

        def by(who, signed_at: int = None):
            return lambda: self.call(method, target, who, body, signed_at=signed_at)

        return [
            ("call_not_signed", {}, lambda: self.send(method, target, body=body)),
            ("group_not_carried", {}, by((self.boss, Caller("elsewhere", BOSS)))),
            ("group_without_superuser_key", {}, by((self.boss, Caller("scratch", BOSS)))),
            ("no_key_entry", {}, by(unknown)),
            ("key_removed", {"key_serial_remembered": 2}, by(removed)),
            ("key_serial_mismatch", {"key_serial_remembered": 2}, by(older)),
            ("signature_invalid", {}, by((self.outsider, Caller("default", BOSS)))),
            ("signed_too_long_ago", {"signed_at": now - 61_000, "grange_clock": now}, by(BOSS, now - 61_000)),
            ("signed_too_far_ahead", {"signed_at": now + 61_000, "grange_clock": now}, by(BOSS, now + 61_000)),
        ]

    # ------------------------------------------------------------------------------ what a grange holds
    def held(self) -> tuple:
        """All that a refusal must leave as it was (R5.46): the board of
        every group, what `/v1/mesh` takes from the Store for each, what was
        handed on to be pushed, and the pings the sidecar was asked for."""
        names = self.store.cfg.group_names
        return (self.store.picture(), [self.store.mesh_view(name) for name in names], list(self.store.events),
                self.store.cursor, self.store.statements_put, list(self.sidecar.pings))

    def make_stale(self) -> None:
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, changed=True)

    def make_fresh(self) -> None:
        self.fresh_state.update(freshness.Result(freshness.Verdict.FRESH, "image is current", [], "a" * 40),
                                changed=True)

    def wait_until(self, condition, seconds: float = 5) -> None:
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "not within the time allowed")
            time.sleep(0.005)


# --------------------------------------------------------------------------- a call taken (R5.44, R5.46)

class ACallTakenTest(Grange):

    def test_a_call_is_taken_for_each_kind_of_key(self):
        """R5.44, R5.46: a lead agent's key and a read-only agent's by the
        entry remembered, the super user's by the key of the group."""
        for kind in KINDS:
            with self.subTest(kind=kind):
                status, picture, headers = self.call("GET", "/v1/agents", kind)
                self.assertEqual((status, [group["name"] for group in picture["groups"]]), (200, ["default"]))
                self.assertIsNone(header(headers, "WWW-Authenticate"))
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_the_caller_a_grange_holds_once_the_signature_has_checked(self):
        """R5.46: the group, the kind of key, and for a lead agent's key or a
        read-only agent's the id and the key serial; a super user's has
        neither. The target is text, or the bytes of the request line."""
        self.assertEqual(self.check(self.signed(LEAD)), Caller("default", LEAD, "alice-web", 1))
        self.assertEqual(self.check(self.signed(READ)), Caller("default", READ, "alice-frolic", 1))
        self.assertEqual(self.check(self.signed(BOSS)), Caller("default", BOSS, None, None))
        self.assertEqual(self.check(self.signed((self.second, Caller("staging", BOSS)))), Caller("staging", BOSS))
        asked = self.signed(READ, "GET", EXAMPLE_TARGET)
        self.assertEqual(self.check(asked, "GET", EXAMPLE_TARGET), self.reader.caller)
        self.assertEqual(self.check(asked, "GET", EXAMPLE_TARGET.encode("ascii")), self.reader.caller)

    def test_a_call_with_a_body_is_taken_for_each_kind_of_key(self):
        """R5.45: the signature covers the body, as it is sent."""
        entry = Lead(self.boss, "bob-docs").entry
        self.assertEqual(self.call("PUT", "/v1/key", BOSS, wire(entry))[:2], (204, None))
        self.assertEqual(self.store.key_entry("default", "bob-docs"), entry)
        statement = self.statement()
        self.assertEqual(self.call("PUT", "/v1/statement", LEAD, wire(statement))[:2], (204, None))
        self.assertEqual(self.store.statement("default", "alice-web"), statement)
        # a read-only agent's key puts nothing (R5.47); a body sent with a read is covered all the same
        self.assertEqual(self.call("GET", "/v1/agents", READ, b'{"after": 9124}')[0], 200)
        self.assertEqual(self.call("POST", "/v1/tailnet/ping?peer=bob", READ, b"")[0], 200)

    def test_the_headers_of_a_call(self):
        """R5.44: six for a lead agent's key or a read-only agent's, four
        for a super user's; the signature is 3228 characters. 5.7: with their
        line ends the six of the example are 3395 bytes, of which the
        signature's is 3248."""
        headers = self.signed(READ, "GET", EXAMPLE_TARGET, signed_at=NINE_O_CLOCK)
        self.assertEqual({name: value for name, value in headers.items() if name != SIGNATURE},
                         {"Grange-Group": "default", "Grange-Signer-Kind": "read_only_agent",
                          "Grange-Signer-Id": "alice-frolic", "Grange-Key-Serial": "1",
                          "Grange-Signed-At": "1798362000000"})
        self.assertEqual(len(headers[SIGNATURE]), 3228)
        self.assertEqual(len(base64.b64decode(headers[SIGNATURE], validate=True)), 2420)
        lines = {name: f"{name}: {value}\r\n" for name, value in headers.items()}
        self.assertEqual((len(lines), sum(map(len, lines.values())), len(lines[SIGNATURE])), (6, 3395, 3248))
        self.assertEqual(self.send("GET", EXAMPLE_TARGET, headers)[0], 200)         # and the grange takes them
        by_the_super_user = self.signed(BOSS)
        self.assertEqual(sorted(by_the_super_user), sorted([GROUP, KIND, SIGNED_AT, SIGNATURE]))
        self.assertEqual(self.send("GET", "/v1/agents", by_the_super_user)[0], 200)

    def test_the_names_of_the_headers_are_read_without_regard_to_case(self):
        """R5.44: as HTTP has it."""
        for kind in KINDS:
            for spelt in (str.lower, str.upper, str.swapcase):
                headers = {spelt(name): value for name, value in self.signed(kind).items()}
                self.assertEqual(self.send("GET", "/v1/agents", headers)[0], 200, (kind, spelt.__name__))

    def test_a_call_is_not_refused_for_any_other_header_it_has(self):
        """R5.44."""
        others = {"Authorization": "Bearer c2VjcmV0", "Cookie": "session=1", "X-Forwarded-For": "203.0.113.9",
                  "Grange-Other": "1", "Grange-Signer": "alice-web", "Accept": "application/json",
                  "User-Agent": "frolic/1.4.0"}
        for kind in KINDS:
            self.assertEqual(self.call("GET", "/v1/agents", kind, headers=others)[0], 200, kind)

    def test_nothing_is_remembered_from_one_call_to_the_next(self):
        """R5.46: a signature is checked for every call; there is no session,
        and no token, which a grange would have to make (R3.11). R9.22: a
        call that someone has seen can be sent again, as it is, for as long
        as its time is within the 60 seconds, and a grange keeps no list of
        the calls it has seen."""
        headers = self.signed(READ)
        first = self.send("GET", "/v1/agents", headers)
        self.assertEqual(first[0], 200)
        given = {name.lower() for name in first[2]}
        self.assertEqual({name for name in given if name.startswith("grange-") or "cookie" in name}, set())
        self.assertEqual(self.send("GET", "/v1/agents", headers)[:2], first[:2])    # sent again as it is
        self.assert_refused(self.send("GET", "/v1/agents"), 401, "call_not_signed")     # and the next has to be signed
        self.clock.advance(61)
        self.assert_refused(self.send("GET", "/v1/agents", headers), 401, "signed_too_long_ago",
                            signed_at=self.now() - 61_000, grange_clock=self.now())

    def test_a_long_poll_is_checked_when_it_arrives_and_answered_when_it_is_due(self):
        """R5.46: the call is not checked again when its answer is due, however long it was held."""
        cursor, answers = self.store.cursor, []
        poll = threading.Thread(target=lambda: answers.append(
            self.call("GET", f"/v1/agents?after={cursor}&wait=20", READ)), daemon=True)
        poll.start()
        self.wait_until(lambda: self.store.long_polls == 1)
        self.clock.advance(90)                                      # its time of signing is now 90 seconds back
        statement = self.statement()
        self.store.put_statement(statement)                         # a change, which ends the wait
        poll.join(10)
        self.assertFalse(poll.is_alive())
        status, picture, _ = answers[0]
        self.assertEqual(status, 200)
        self.assertEqual([lead["lead_agent"] for lead in picture["groups"][0]["lead_agents"]], ["alice-web"])

    def test_a_target_is_signed_as_it_is_sent_and_not_as_it_is_read(self):
        """R5.45: the path and the query exactly as the request line has
        them. A call that writes `%64` for `d` signs `%64`, and is taken; one
        that signs the plain letter and sends the other is not."""
        status, mesh, _ = self.call("GET", "/v1/mesh?group=%64efault", READ)
        self.assertEqual((status, mesh["group"]), (200, "default"))
        plain = self.signed(READ, "GET", "/v1/mesh?group=default")
        self.assert_refused(self.send("GET", "/v1/mesh?group=%64efault", plain), 401, "signature_invalid")
        # a target that is not ASCII goes into the text as the bytes the request line has
        target = "/v1/mesh?note=caf\u00e9"
        lines = "".join(f"{name}: {value}\r\n" for name, value in self.signed(READ, "GET", target).items())
        answer = self.as_it_is_written(f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{lines}\r\n".encode("utf-8"))
        self.assertEqual(answer[0], 200)

    def test_a_target_that_begins_with_two_slashes_is_signed_as_the_request_line_has_it(self):
        """R5.45: the request target is the path and the query exactly as the
        request line has them, so a call signed over `//v1/nothing` and sent
        so has a signature that checks, and is then answered for its path;
        and one signed for `/v1/agents` is no call for `//v1/agents`. Python's
        http.server makes one slash of the slashes a target begins with, and
        it is not that reading of the line the text is built from."""
        def sent(target: str, headers: dict) -> tuple:
            lines = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
            return self.as_it_is_written(f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{lines}\r\n".encode("ascii"))

        self.assertEqual(sent("//v1/nothing", self.signed(READ, "GET", "//v1/nothing"))[0], 404)
        self.assert_refused(sent("//v1/agents", self.signed(READ, "GET", "/v1/agents")), 401, "signature_invalid")
        # signed as it is sent, `//v1/agents` is a path of its own, and no route has it (R5.46)
        self.assert_error_alone(sent("//v1/agents", self.signed(READ, "GET", "//v1/agents")), 404)
        self.assertEqual(self.call("GET", "//v1/agents", READ)[0], 404)


# --------------------------------------------------------------------------- the headers (R5.44)

class TheHeadersTest(Grange):
    """R5.44, and the first check of R5.46: the headers are there and well
    formed, or 401, `call_not_signed`."""

    def test_a_call_with_none_of_the_headers(self):
        """R5.46, R5.42: `call_not_signed`, with the words and the code and nothing beside them."""
        self.assert_refused(self.send("GET", "/v1/agents"), 401, "call_not_signed")
        self.assert_refused(self.send("PUT", "/v1/statement", body=wire(self.statement())), 401, "call_not_signed")

    def test_a_header_missing(self):
        """R5.44: a call has each of the six headers once, or, for a super user's key, each of the four."""
        for kind in KINDS:
            whole = self.signed(kind)
            self.assertEqual(len(whole), 4 if kind == BOSS else 6)
            for missing in whole:
                with self.subTest(kind=kind, missing=missing):
                    rest = {name: value for name, value in whole.items() if name != missing}
                    self.assert_refused(self.send("GET", "/v1/agents", rest), 401, "call_not_signed")
            self.assertEqual(self.send("GET", "/v1/agents", whole)[0], 200)          # whole, it is taken

    def test_a_header_given_twice(self):
        """R5.44: each of them once. Twice with one value is twice."""
        for kind in KINDS:
            whole = self.signed(kind)
            for twice, value in whole.items():
                for second in (value, "x", ""):
                    with self.subTest(kind=kind, twice=twice, second=second[:8]):
                        self.assert_refused(self.send("GET", "/v1/agents", [*whole.items(), (twice, second)]),
                                            401, "call_not_signed")
                        self.assert_refused(self.send("GET", "/v1/agents", [(twice.lower(), second), *whole.items()]),
                                            401, "call_not_signed")

    def test_a_super_users_call_has_neither_an_id_nor_a_key_serial(self):
        """R5.44: both are there for a lead agent's key and for a read-only agent's, and neither for a super user's."""
        whole = self.signed(BOSS)
        for more in ({ID: "alice-web"}, {SERIAL: "1"}, {ID: "alice-web", SERIAL: "1"}, {ID: ""}, {SERIAL: ""}):
            with self.subTest(more=more):
                self.assert_refused(self.send("GET", "/v1/agents", {**whole, **more}), 401, "call_not_signed")
        # and a lead agent's call does not become a super user's by a change of the word
        self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(LEAD), KIND: BOSS}), 401, "call_not_signed")

    def test_each_header_malformed(self):
        """R5.44: the group follows the rule for a group's name; the kind is
        one of the three words, in lowercase; the id follows the rule for a
        lead agent id; the key serial and the time of signing are integers
        from 1 to 9007199254740991 in decimal digits, with no sign and no
        leading zero; and the signature is the 3228 characters of base64 that
        2420 bytes make, in the one spelling (R4.11). The values are read
        exactly."""
        whole = self.signed(LEAD)
        now, sig = whole[SIGNED_AT], whole[SIGNATURE]
        integers = ["", "0", "-1", "+1", "1.0", "1e3", "0x1", "one", "1 1", "1,1", "1_0", "\u00b2", "9007199254740992",
                    "99999999999999999", "100000000000000000000"]
        malformed = {
            GROUP: ["", "Default", "DEFAULT", "-default", "default-", "de fault", "default,staging", "default_1",
                    "default.1", "a" * 57, "d\u00e9fault", "*"],
            KIND: ["", "Lead_Agent", "LEAD_AGENT", "lead-agent", "lead agent", "leadagent", "agent", "lead",
                   "farm", "lead_agent,lead_agent", "lead_agent;q=1"],
            ID: ["", "Alice-Web", "alice web", "-alice", "alice-", "alice_web", "alice.web", "a" * 57,
                 "alice-web,alice-web", "\u00e0lice"],
            SERIAL: integers + ["01", "1.", "1;"],
            SIGNED_AT: integers + ["0" + now, "+" + now, "-" + now, now + ".0", now[:-3] + "." + now[-3:],
                                   "2026-12-27T09:00:00Z", now + "ms"],
            SIGNATURE: ["", "AAAA", sig[:-4], sig + "AAAA", sig.rstrip("="), sig[:-1], "=" + sig[:-1],
                        "-" + sig[1:], "_" + sig[1:], sig[:100] + " " + sig[101:], sig[:100] + "=" + sig[101:],
                        another_spelling(sig), base64.b16encode(base64.b64decode(sig)).decode("ascii"),
                        "ml-dsa-44:" + sig],
        }
        self.assertEqual(sorted(malformed), sorted(whole))             # each of the six
        self.assertEqual(ALPHABET.index(sig[-2]) % 4, 0)               # the one spelling leaves those two bits zero
        self.assertNotEqual(another_spelling(sig), sig)
        for name, values in malformed.items():
            for value in values:
                with self.subTest(header=name, value=value[:40]):
                    self.assert_refused(self.send("GET", "/v1/agents", {**whole, name: value}), 401,
                                        "call_not_signed")
        self.assertEqual(self.send("GET", "/v1/agents", whole)[0], 200)              # as it was signed, it is taken

    def test_a_malformed_header_of_a_super_users_call(self):
        """R5.44: the four that such a call has are held to the same rules."""
        whole = self.signed(BOSS)
        for name, value in ((GROUP, "Default"), (KIND, "SuperUser"), (KIND, "super_user"), (KIND, "super user"),
                            (SIGNED_AT, "0" + whole[SIGNED_AT]), (SIGNATURE, whole[SIGNATURE][:-4])):
            with self.subTest(header=name, value=value[:40]):
                self.assert_refused(self.send("GET", "/v1/agents", {**whole, name: value}), 401, "call_not_signed")

    def test_a_value_at_the_end_of_its_rule_is_well_formed(self):
        """R5.44: the rules are these and no tighter. Such a call is past the
        first check of R5.46, and it is a later one that refuses it."""
        whole = self.signed(LEAD)
        send = lambda name, value: self.send("GET", "/v1/agents", {**whole, name: value})
        for group in ("a" * 56, "0", "a-b", "9default"):
            self.assert_refused(send(GROUP, group), 401, "group_not_carried")
        for agent_id in ("a" * 56, "7", "alice-web-2"):
            self.assert_refused(send(ID, agent_id), 401, "no_key_entry")
        for serial in ("9007199254740991", "2", "10"):
            self.assert_refused(send(SERIAL, serial), 401, "key_serial_mismatch", key_serial_remembered=1)
        for signed_at in ("9007199254740991", "1"):
            self.assert_refused(send(SIGNED_AT, signed_at), 401, "signature_invalid")
        self.assert_refused(send(SIGNATURE, ZEROS), 401, "signature_invalid")

    def test_a_refusal_for_a_header_says_what_it_says_whatever_was_asked(self):
        """R5.46, R9.24: a caller with no key that this grange can check is
        answered 401 whatever it sends, and learns nothing of what the port
        has: the answer to an unsigned call is the same for a route there is
        and for one there is not."""
        there = self.send("GET", "/v1/agents")
        self.assert_refused(there, 401, "call_not_signed")
        for method, target in (*NO_SUCH_PATH, *NO_SUCH_METHOD, ("GET", "/v1/mesh"), ("DELETE", "/v1/key")):
            self.assertEqual(self.send(method, target)[:2], there[:2], (method, target))


# --------------------------------------------------------------------------- the refusals (R5.46, R5.42)

class TheRefusalsTest(Grange):
    """The checks of R5.46 after the first, each by its status, its code, and its fields (R5.42)."""

    def test_a_group_this_grange_does_not_carry(self):
        """R5.46, check 2: `group_not_carried`. R5.42: the refusal names no
        group but the call's own, and tells nothing of the groups carried."""
        for by in ((self.boss, Caller("elsewhere", BOSS)),
                   (self.lead.signer, Caller("elsewhere", LEAD, "alice-web", 1)),
                   (self.reader.signer, Caller("elsewhere", READ, "alice-frolic", 1))):
            body = self.assert_refused(self.call("GET", "/v1/agents", by), 401, "group_not_carried")
            for carried in ("default", "staging", "scratch"):
                self.assertNotIn(carried, json.dumps(body))

    def test_a_group_carried_with_no_super_user_key(self):
        """R5.46, check 2: `group_without_superuser_key`, since this grange can check no call for it."""
        for by in ((self.boss, Caller("scratch", BOSS)), (self.lead.signer, Caller("scratch", LEAD, "alice-web", 1)),
                   (self.reader.signer, Caller("scratch", READ, "alice-frolic", 1))):
            self.assert_refused(self.call("GET", "/v1/agents", by), 401, "group_without_superuser_key")

    def test_a_signer_with_no_entry_here(self):
        """R5.46, check 3: this grange remembers, in that group and for that
        kind, an entry for the id, or `no_key_entry`."""
        for unknown in (Lead(self.boss, "bob-docs"), Reader(self.boss, "alice-grange-viz")):
            self.assert_refused(self.call("GET", "/v1/agents", unknown), 401, "no_key_entry")
        # in that group: `alice-web` and `alice-frolic` have their entries in `default`, and none in `staging`
        for known in (self.lead, self.reader):
            there = (known.signer, known.caller._replace(group="staging"))
            self.assert_refused(self.call("GET", "/v1/agents", there), 401, "no_key_entry")
        # for that kind: an id means one thing among lead agents and another among read-only agents (R4.24)
        as_a_lead = (self.reader.signer, self.reader.caller._replace(kind=LEAD))
        as_a_reader = (self.lead.signer, self.lead.caller._replace(kind=READ))
        self.assert_refused(self.call("GET", "/v1/agents", as_a_lead), 401, "no_key_entry")
        self.assert_refused(self.call("GET", "/v1/agents", as_a_reader), 401, "no_key_entry")

    def test_a_signer_whose_key_was_removed(self):
        """R5.46, check 3: the entry is not a removal (R4.23), or
        `key_removed`, with the removal's serial, whatever serial the call
        names. A key signed after the removal is taken."""
        for gone in (Lead(self.boss, "bob-docs"), Reader(self.boss, "alice-grange-viz")):
            with self.subTest(kind=gone.kind):
                self.store.put_key(gone.entry)
                self.assertEqual(self.call("GET", "/v1/agents", gone)[0], 200)
                self.store.remove_key(gone.removal())
                for serial in (1, 2, 3):
                    named = (gone.signer, gone.caller._replace(key_serial=serial))
                    self.assert_refused(self.call("GET", "/v1/agents", named), 401, "key_removed",
                                        key_serial_remembered=2)
                self.store.put_key(gone.new_key())
                self.assertEqual((gone.key_serial, self.call("GET", "/v1/agents", gone)[0]), (3, 200))

    def test_a_signer_remembered_with_another_serial(self):
        """R5.46, check 3: the entry's serial is the call's, or
        `key_serial_mismatch`, with the serial remembered: the caller's entry
        has yet to reach this grange, or it has to sign under a newer key."""
        for agent_type, agent_id in ((Lead, "bob-docs"), (Reader, "alice-grange-viz")):
            with self.subTest(kind=agent_type.kind):
                ahead = agent_type(self.boss, agent_id, key_serial=2)       # its entry has yet to reach this grange,
                behind = agent_type(self.boss, agent_id)                    # which remembers serial 1
                self.store.put_key(behind.entry)
                self.assert_refused(self.call("GET", "/v1/agents", ahead), 401, "key_serial_mismatch",
                                    key_serial_remembered=1)
                self.assertEqual(self.call("GET", "/v1/agents", behind)[0], 200)
                self.store.put_key(ahead.entry)                             # the newer entry arrives
                self.assert_refused(self.call("GET", "/v1/agents", behind), 401, "key_serial_mismatch",
                                    key_serial_remembered=2)                # under the older key: refused,
                self.assertEqual(self.call("GET", "/v1/agents", ahead)[0], 200)     # and under the newer: taken

    def test_a_signature_that_does_not_check(self):
        """R5.46, check 4: against the entry's key, or against the group's
        super user key when the kind is `superuser`, or `signature_invalid`."""
        stranger = Signer()
        for by in ((stranger, self.lead.caller), (stranger, self.reader.caller), (stranger, Caller("default", BOSS)),
                   (self.second, Caller("default", BOSS)),                  # the super user of another group
                   (self.boss, Caller("staging", BOSS)),
                   (self.boss, self.lead.caller),                           # the super user's key is no lead agent's
                   (self.lead.signer, Caller("default", BOSS)),             # and the other way round
                   (self.reader.signer, self.lead.caller)):
            self.assert_refused(self.call("GET", "/v1/agents", by), 401, "signature_invalid")
        for kind in KINDS:
            self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(kind), SIGNATURE: ZEROS}), 401,
                                "signature_invalid")

    def test_the_signature_of_a_key_entry_or_of_a_statement_is_no_calls(self):
        """R5.45: the first line is the call's own, so nothing the same key
        signed for another purpose passes as the signature of a call."""
        statement = self.statement()
        for by, signature in ((BOSS, self.lead.entry.sig), (BOSS, self.reader.entry.sig),
                              (BOSS, self.reader.removal().sig), (LEAD, statement.sig)):
            self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(by), SIGNATURE: signature}), 401,
                                "signature_invalid")

    def test_each_refusal_by_its_status_its_code_and_its_fields(self):
        """R5.46, R5.42: the nine rows of the first table, in their order.
        Every one is a 401 and has `WWW-Authenticate: Grange-Signature`."""
        made = self.one_of_each()
        self.assertEqual(tuple(code for code, _, _ in made), OF_THE_SIGNATURE)
        for code, fields, answer in made:
            with self.subTest(code=code):
                status, body, headers = answered = answer()
                self.assert_refused(answered, 401, code, **fields)
                self.assertEqual(header(headers, "WWW-Authenticate"), "Grange-Signature")
                self.assertEqual(header(headers, "Content-Type"), "application/json")
                self.assertEqual(json.loads(encode_json(body)), body)

    def test_the_refusals_come_in_the_order_r5_46_gives(self):
        """R5.46: a call that fails several checks is refused for the first
        of them. Each call here fails its own check and every one after it:
        the last is five minutes old and is signed by nobody."""
        old = str(self.now() - 300_000)
        removed, renewed = Reader(self.boss, "alice-grange-viz"), Lead(self.boss, "bob-docs")
        for entry in (removed.entry, renewed.entry, renewed.new_key()):
            self.store.put_key(entry)
        self.store.remove_key(removed.removal())

        def sent(group: str, kind: str, agent_id: str, serial: str, signed_at: str = old) -> tuple:
            return self.send("GET", "/v1/nothing", {GROUP: group, KIND: kind, ID: agent_id, SERIAL: serial,
                                                    SIGNED_AT: signed_at, SIGNATURE: ZEROS})

        self.assert_refused(sent("elsewhere", LEAD, "carol-api", "7", "yesterday"), 401, "call_not_signed")
        self.assert_refused(sent("elsewhere", LEAD, "carol-api", "7"), 401, "group_not_carried")
        self.assert_refused(sent("scratch", LEAD, "carol-api", "7"), 401, "group_without_superuser_key")
        self.assert_refused(sent("default", LEAD, "carol-api", "7"), 401, "no_key_entry")
        self.assert_refused(sent("default", READ, "alice-grange-viz", "7"), 401, "key_removed", key_serial_remembered=2)
        self.assert_refused(sent("default", LEAD, "bob-docs", "7"), 401, "key_serial_mismatch", key_serial_remembered=2)
        self.assert_refused(sent("default", LEAD, "bob-docs", "2"), 401, "signature_invalid")
        # and the time is last: a signature that checks, on a call five minutes old
        self.assert_refused(self.call("GET", "/v1/nothing", renewed, signed_at=int(old)), 401, "signed_too_long_ago",
                            signed_at=int(old), grange_clock=self.now())

    def test_a_removal_is_told_before_a_serial_that_differs(self):
        """R5.46, check 3, in its order: the entry is not a removal, and then its serial is the call's."""
        gone = Reader(self.boss, "alice-grange-viz")
        self.store.put_key(gone.entry)
        self.store.remove_key(gone.removal())
        self.assert_refused(self.call("GET", "/v1/agents", gone), 401, "key_removed", key_serial_remembered=2)

    def test_the_time_is_checked_after_the_signature(self):
        """R5.46: so that only a caller with a key is told this grange's clock."""
        old, now = self.now() - 300_000, self.now()
        for by in ((self.outsider, self.lead.caller), (self.outsider, Caller("default", BOSS)),
                   Lead(self.boss, "bob-docs"), (self.boss, Caller("elsewhere", BOSS)),
                   (self.boss, Caller("scratch", BOSS))):
            status, body, _ = self.call("GET", "/v1/agents", by, signed_at=old)
            self.assertEqual(status, 401)
            self.assertNotIn(body["refusal_reason"], ("signed_too_long_ago", "signed_too_far_ahead"))
            self.assertEqual({"grange_clock", "signed_at"} & set(body), set())
            self.assertNotIn(str(now), json.dumps(body))
        self.assert_refused(self.send("GET", "/v1/agents", {SIGNED_AT: str(old)}), 401, "call_not_signed")


# --------------------------------------------------------------------------- the clock (R5.46, check 5)

class TheClockTest(Grange):
    """R5.46, check 5: the time of signing is within 60 seconds of this
    grange's clock, behind it or ahead of it. The clock is a fake one."""

    def test_59_seconds_back_and_59_ahead_are_taken_and_61_either_way_refused(self):
        """R5.46, R5.42: the refusal gives both times, `signed_at`, the
        call's own, and `grange_clock`, in the same milliseconds."""
        now = self.now()
        self.assertEqual(now, NINE_O_CLOCK)
        for kind in KINDS:
            with self.subTest(kind=kind):
                for seconds in (-59, 59, 0):
                    self.assertEqual(self.call("GET", "/v1/agents", kind, signed_at=now + seconds * 1000)[0], 200)
                self.assert_refused(self.call("GET", "/v1/agents", kind, signed_at=now - 61_000), 401,
                                    "signed_too_long_ago", signed_at=now - 61_000, grange_clock=now)
                self.assert_refused(self.call("GET", "/v1/agents", kind, signed_at=now + 61_000), 401,
                                    "signed_too_far_ahead", signed_at=now + 61_000, grange_clock=now)

    def test_the_60_seconds_to_the_millisecond(self):
        """R5.46: within 60 seconds is taken. R5.42: more than 60 seconds, before or ahead, is refused."""
        now = self.now()
        for off in (-60_000, 60_000, -59_999, 59_999):
            self.assertEqual(self.call("GET", "/v1/agents", READ, signed_at=now + off)[0], 200, off)
        self.assert_refused(self.call("GET", "/v1/agents", READ, signed_at=now - 60_001), 401,
                            "signed_too_long_ago", signed_at=now - 60_001, grange_clock=now)
        self.assert_refused(self.call("GET", "/v1/agents", READ, signed_at=now + 60_001), 401,
                            "signed_too_far_ahead", signed_at=now + 60_001, grange_clock=now)

    def test_it_is_the_granges_clock_a_call_is_held_to(self):
        """R5.46: this grange's clock, when it refused. The same call is
        taken while the clock is within 60 seconds of it and refused once it
        is not, whichever way the clock went."""
        headers, signed_at = self.signed(READ), self.now()
        self.clock.advance(59)
        self.assertEqual(self.send("GET", "/v1/agents", headers)[0], 200)
        self.clock.advance(2)
        self.assert_refused(self.send("GET", "/v1/agents", headers), 401, "signed_too_long_ago",
                            signed_at=signed_at, grange_clock=signed_at + 61_000)
        self.clock.set_wall(signed_at / 1000 - 61)                  # the clock is set back, as NTP may
        self.assert_refused(self.send("GET", "/v1/agents", headers), 401, "signed_too_far_ahead",
                            signed_at=signed_at, grange_clock=signed_at - 61_000)
        self.clock.set_wall(signed_at / 1000 - 59)
        self.assertEqual(self.send("GET", "/v1/agents", headers)[0], 200)

    def test_a_caller_can_say_by_how_much_its_clock_is_off(self):
        """R5.46, and step 7 of the example of 5.7: a clock five minutes slow, and the two times 300,000 apart."""
        body = self.assert_refused(self.call("GET", "/v1/agents", READ, signed_at=self.now() - 300_000), 401,
                                   "signed_too_long_ago", signed_at=NINE_O_CLOCK - 300_000, grange_clock=NINE_O_CLOCK)
        self.assertEqual(body["grange_clock"] - body["signed_at"], 300_000)

    def test_the_earliest_and_the_latest_time_a_header_can_hold(self):
        """R5.44, R5.46: 1 and 9007199254740991 are well formed, and are refused for the time they are."""
        latest = 9007199254740991
        self.assert_refused(self.call("GET", "/v1/agents", BOSS, signed_at=1), 401, "signed_too_long_ago",
                            signed_at=1, grange_clock=self.now())
        self.assert_refused(self.call("GET", "/v1/agents", BOSS, signed_at=latest), 401, "signed_too_far_ahead",
                            signed_at=latest, grange_clock=self.now())

    def test_a_put_is_held_to_the_clock_as_a_read_is(self):
        """R5.46: every call. A statement in a call signed 61 seconds back is not taken."""
        statement = self.statement()
        back = self.now() - 61_000
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(statement), signed_at=back), 401,
                            "signed_too_long_ago", signed_at=back, grange_clock=self.now())
        self.assertEqual(board(self.store), {})
        self.assertEqual(self.call("PUT", "/v1/statement", LEAD, wire(statement), signed_at=back + 2000)[0], 204)


# --------------------------------------------------------------------------- a call sent again (R5.45)

class SentAgainTest(Grange):
    """R5.45: a signature made for one call serves no other. Each call here
    is one that was signed, sent again with one thing in it changed."""

    def test_with_another_body(self):
        """R5.45: not with another body."""
        first = self.statement(serial=1)
        second = self.statement(serial=2, agents=[agent("acme-web-pr-102 review", "waiting", "alice")])
        headers = self.signed(LEAD, "PUT", "/v1/statement", wire(first))
        for body in (wire(second), wire(first) + b" ", wire(first)[:-1], b"{}", b"", None):
            with self.subTest(body=None if body is None else body[:20]):
                self.assert_refused(self.send("PUT", "/v1/statement", headers, body), 401, "signature_invalid")
        self.assertEqual(board(self.store), {})
        self.assertEqual(self.send("PUT", "/v1/statement", headers, wire(first))[0], 204)       # as it was signed
        # a call signed with no body, sent with one
        self.assert_refused(self.send("GET", "/v1/agents", self.signed(READ), b"{}"), 401, "signature_invalid")
        # and a key entry: the super user's call for one entry carries no other
        entry, other = Lead(self.boss, "bob-docs").entry, Lead(self.boss, "carol-api").entry
        headers = self.signed(BOSS, "PUT", "/v1/key", wire(entry))
        self.assert_refused(self.send("PUT", "/v1/key", headers, wire(other)), 401, "signature_invalid")
        self.assertIsNone(self.store.key_entry("default", "carol-api"))

    def test_with_another_path(self):
        """R5.45: not on another path, one there is or one there is not."""
        headers = self.signed(READ, "GET", "/v1/agents")
        for target in ("/v1/mesh", "/v1/tailnet", "/health", "/version", "/v1/agents/", "/v1/Agents", "/v1/nothing",
                       "/v1/agents/../agents", "/v1/%61gents", "http://127.0.0.1/v1/agents"):
            with self.subTest(target=target):
                self.assert_refused(self.send("GET", target, headers), 401, "signature_invalid")
        self.assertEqual(self.send("GET", "/v1/agents", headers)[0], 200)

    def test_with_another_query(self):
        """R5.45: not with other parameters, or the same ones written another way."""
        headers = self.signed(READ, "GET", EXAMPLE_TARGET)
        for target in ("/v1/agents?after=9125&wait=30", "/v1/agents?after=9124&wait=0", "/v1/agents?wait=30&after=9124",
                       "/v1/agents", "/v1/agents?", "/v1/agents?after=9124", "/v1/agents?after=9124&wait=30&",
                       "/v1/agents?after=9124&wait=30&group=staging", "/v1/agents?after=%39124&wait=30",
                       "/v1/agents?after=9124&wait=30#top", "/v1/agents?after=9124;wait=30"):
            with self.subTest(target=target):
                self.assert_refused(self.send("GET", target, headers), 401, "signature_invalid")
        self.assertEqual(self.send("GET", EXAMPLE_TARGET, headers)[0], 200)
        headers = self.signed(READ, "GET", "/v1/mesh/gossip?lead_agent=alice-web")
        for target in ("/v1/mesh/gossip?lead_agent=bob-docs", "/v1/mesh/gossip?read_only_agent=alice-web",
                       "/v1/mesh/gossip?lead_agent=alice-web&group=staging"):
            self.assert_refused(self.send("GET", target, headers), 401, "signature_invalid")
        headers = self.signed(READ, "POST", "/v1/tailnet/ping?peer=bob")
        self.assert_refused(self.send("POST", "/v1/tailnet/ping?peer=carol", headers), 401, "signature_invalid")
        self.assertEqual(self.sidecar.pings, [])

    def test_with_another_method(self):
        """R5.45: not with another method."""
        headers = self.signed(BOSS, "GET", "/v1/agents")
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get", "BREW"):
            with self.subTest(method=method):
                self.assert_refused(self.send(method, "/v1/agents", headers), 401, "signature_invalid")
        status, _, answered = self.send("HEAD", "/v1/agents", headers)              # whose answer has no body
        self.assertEqual((status, header(answered, "WWW-Authenticate")), (401, "Grange-Signature"))
        # a put is no removal: an entry signed for `PUT /v1/key` is not sent with `DELETE`, nor the other way
        carol = Lead(self.boss, "carol-api")
        entry, removal = wire(carol.entry), wire(carol.removal())
        self.assert_refused(self.send("DELETE", "/v1/key", self.signed(BOSS, "PUT", "/v1/key", entry), entry), 401,
                            "signature_invalid")
        self.assert_refused(self.send("PUT", "/v1/key", self.signed(BOSS, "DELETE", "/v1/key", removal), removal),
                            401, "signature_invalid")
        self.assertIsNone(self.store.key_entry("default", "carol-api"))

    def test_with_another_group(self):
        """R5.45: not for another group. `alice-web` has one key, signed
        into `default` and into `staging` with the same serial, so the
        group's line in the text is all that tells its two calls apart."""
        twin = self.second.entry("alice-web", "staging", self.lead.signer.public)
        self.store.put_key(twin)
        in_staging = (self.lead.signer, self.lead.caller._replace(group="staging"))
        self.assertEqual(self.call("GET", "/v1/agents", in_staging)[0], 200)        # the key is good there
        for_default, for_staging = self.signed(LEAD), self.signed(in_staging)
        self.assert_refused(self.send("GET", "/v1/agents", {**for_default, GROUP: "staging"}), 401,
                            "signature_invalid")
        self.assert_refused(self.send("GET", "/v1/agents", {**for_staging, GROUP: "default"}), 401,
                            "signature_invalid")
        # and to a group where the signer has no entry, or that this grange cannot check: refused before that
        self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(READ), GROUP: "staging"}), 401,
                            "no_key_entry")
        self.assert_refused(self.send("GET", "/v1/agents", {**for_default, GROUP: "scratch"}), 401,
                            "group_without_superuser_key")
        self.assert_refused(self.send("GET", "/v1/agents", {**for_default, GROUP: "elsewhere"}), 401,
                            "group_not_carried")
        self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(BOSS), GROUP: "staging"}), 401,
                            "signature_invalid")

    def test_under_another_kind_of_key(self):
        """R5.45: not under another key. One key pair is signed in as the
        read-only agent `alice-frolic` and, by a second entry, as a lead
        agent of the same name and serial. A call it signed as the one is no
        call of the other, so a signature made for reading puts nothing."""
        as_a_lead = self.boss.entry("alice-frolic", "default", self.reader.signer.public)
        self.store.put_key(as_a_lead)
        statement = wire(self.reader.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")]))
        headers = self.signed(READ, "PUT", "/v1/statement", statement)
        self.assert_refused(self.send("PUT", "/v1/statement", headers, statement), 403, "key_kind_not_allowed",
                            signer_kind=READ, signer_kinds_allowed=[LEAD, BOSS])
        self.assert_refused(self.send("PUT", "/v1/statement", {**headers, KIND: LEAD}, statement), 401,
                            "signature_invalid")
        self.assertEqual(board(self.store), {})
        lead = (self.reader.signer, self.reader.caller._replace(kind=LEAD))
        self.assert_refused(self.send("GET", "/v1/agents", {**self.signed(lead), KIND: READ}), 401,
                            "signature_invalid")

    def test_under_another_name_serial_or_time(self):
        """R5.45: not under another key, and not at another time."""
        self.store.put_key(self.boss.entry("bob-docs", "default", self.lead.signer.public))    # the same key pair
        headers = self.signed(LEAD)
        self.assertEqual(self.send("GET", "/v1/agents", headers)[0], 200)
        self.assert_refused(self.send("GET", "/v1/agents", {**headers, ID: "bob-docs"}), 401, "signature_invalid")
        self.assert_refused(self.send("GET", "/v1/agents", {**headers, SERIAL: "2"}), 401, "key_serial_mismatch",
                            key_serial_remembered=1)
        for moved in (1, -1, 1000, 59_000):
            later = str(int(headers[SIGNED_AT]) + moved)
            self.assert_refused(self.send("GET", "/v1/agents", {**headers, SIGNED_AT: later}), 401,
                                "signature_invalid")


class OneSuperUserOfTwoGroupsTest(Grange):
    """A grange on which one key is the super user's of `default` and of
    `staging`, so that the group a call names is all that tells apart what
    that key signs for the one and for the other."""

    def groups(self) -> tuple:
        return (("default", self.boss.public), ("staging", self.boss.public))

    def test_a_super_users_call_sent_again_for_the_other_group(self):
        """R5.45: not for another group."""
        for group, other in (("default", "staging"), ("staging", "default")):
            headers = self.signed((self.boss, Caller(group, BOSS)))
            status, picture, _ = self.send("GET", "/v1/agents", headers)
            self.assertEqual((status, [g["name"] for g in picture["groups"]]), (200, [group]))
            self.assert_refused(self.send("GET", "/v1/agents", {**headers, GROUP: other}), 401, "signature_invalid")

    def test_what_is_put_is_for_the_group_the_call_is_signed_for(self):
        """R5.47: an entry and a removal that name another group than the
        call's are refused with 403, `not_the_signers_group`, here where the
        super user's signature over them checks in either group."""
        carol = Lead(self.boss, "carol-api", "staging")
        for_default, for_staging = (self.boss, Caller("default", BOSS)), (self.boss, Caller("staging", BOSS))
        self.assert_refused(self.call("PUT", "/v1/key", for_default, wire(carol.entry)), 403,
                            "not_the_signers_group", group="default")
        self.assertIsNone(self.store.key_entry("staging", "carol-api"))
        self.assertEqual(self.call("PUT", "/v1/key", for_staging, wire(carol.entry))[0], 204)
        removal = carol.removal()
        self.assert_refused(self.call("DELETE", "/v1/key", for_default, wire(removal)), 403,
                            "not_the_signers_group", group="default")
        self.assertEqual(self.store.key_entry("staging", "carol-api"), carol.entry)
        self.assertEqual(self.call("DELETE", "/v1/key", for_staging, wire(removal))[0], 204)
        self.assertEqual(self.store.key_entry("staging", "carol-api"), removal)
        self.assertIsNone(self.store.key_entry("default", "carol-api"))


# --------------------------------------------------------------------------- what a key may ask (R5.47)

class WhatAKeyMayAskTest(Grange):

    def test_every_route_and_method_against_every_kind_of_key(self):
        """R5.47: the table. A call its key may make is answered, and one it
        may not is refused with 403, `key_kind_not_allowed`, and the refusal
        names the kinds that may (R5.42)."""
        for kind in KINDS:
            for (method, path), allowed in MAY.items():
                with self.subTest(kind=kind, call=f"{method} {path}"):
                    target, body = self.well_formed()[(method, path)]
                    answer = self.call(method, target, kind, body)
                    if kind in allowed:
                        self.assertEqual(answer[:2] if body else answer[0], (204, None) if body else 200, answer[1])
                    else:
                        self.assert_refused(answer, 403, "key_kind_not_allowed", signer_kind=kind,
                                            signer_kinds_allowed=sorted(allowed))
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_a_read_only_agents_key_reads_and_pings_and_writes_nothing(self):
        """R5.47 (Don, 2026-12-27): every read and the ping, and nothing that writes."""
        before = self.held()
        calls_made = self.well_formed()
        for (method, path), (target, body) in calls_made.items():
            answer = self.call(method, target, READ, body)
            if method in ("PUT", "DELETE"):
                self.assert_refused(answer, 403, "key_kind_not_allowed", signer_kind=READ,
                                    signer_kinds_allowed=sorted(MAY[(method, path)]))
            else:
                self.assertEqual(answer[0], 200, (method, path))
        self.assertEqual(self.sidecar.pings, [(BOB, "bob")])                # the one ping, sent
        self.assertEqual(self.held()[:-1], before[:-1])                     # and nothing a grange holds changed

    def test_a_lead_agents_key_puts_its_statement_and_no_key(self):
        """R5.47: `PUT /v1/statement` yes, `PUT /v1/key` and `DELETE /v1/key` no."""
        bob = Lead(self.boss, "bob-docs")
        self.assert_refused(self.call("PUT", "/v1/key", LEAD, wire(bob.entry)), 403, "key_kind_not_allowed",
                            signer_kind=LEAD, signer_kinds_allowed=[BOSS])
        self.assert_refused(self.call("DELETE", "/v1/key", LEAD, wire(self.reader.removal())), 403,
                            "key_kind_not_allowed", signer_kind=LEAD, signer_kinds_allowed=[BOSS])
        # not even its own: a lead agent signs itself no newer key and removes none
        own = Signer().entry("alice-web", key_serial=2)
        self.assert_refused(self.call("PUT", "/v1/key", LEAD, wire(own)), 403, "key_kind_not_allowed",
                            signer_kind=LEAD, signer_kinds_allowed=[BOSS])
        self.assertIsNone(self.store.key_entry("default", "bob-docs"))
        self.assertEqual(self.store.key_entry("default", "alice-web"), self.lead.entry)
        self.assertEqual(self.store.key_entry("default", "alice-frolic", READ), self.reader.entry)
        self.assertEqual(self.call("PUT", "/v1/statement", LEAD, wire(self.statement()))[0], 204)

    def test_the_super_users_key_may_make_every_call(self):
        """R5.47: the last column of the table."""
        for (method, path), (target, body) in self.well_formed().items():
            self.assertIn(self.call(method, target, BOSS, body)[0], (200, 204), (method, path))

    def test_what_a_key_may_do_comes_before_what_was_put(self):
        """R5.42: the checks come in the order of the three tables, so a key
        that may not make the call is told so whatever it carried."""
        for kind, method, target in ((READ, "PUT", "/v1/statement"), (READ, "PUT", "/v1/key"),
                                     (READ, "DELETE", "/v1/key"), (LEAD, "PUT", "/v1/key"),
                                     (LEAD, "DELETE", "/v1/key")):
            for body in (b"{", b"[]", b"", b'{"signed": {"group": "staging"}, "sig": ""}', b" " * 9000):
                with self.subTest(kind=kind, call=f"{method} {target}", body=body[:12]):
                    self.assert_refused(self.call(method, target, kind, body), 403, "key_kind_not_allowed",
                                        signer_kind=kind, signer_kinds_allowed=sorted(MAY[(method, target)]))
        self.assert_refused(self.call("PUT", "/v1/statement", READ), 403, "key_kind_not_allowed",     # no length
                            signer_kind=READ, signer_kinds_allowed=[LEAD, BOSS])

    def test_a_method_a_route_does_not_accept_comes_before_what_a_key_may_do(self):
        """R5.46: grange looks at the path and the method, and answers 404
        or 405, and then at what the signer's key may do."""
        for method, target, status in (("POST", "/v1/statement", 405), ("GET", "/v1/key", 405),
                                       ("POST", "/v1/key", 405), ("PUT", "/v1/keys", 404), ("PUT", "/v1/farm", 404)):
            self.assert_error_alone(self.call(method, target, READ, b"{}" if method != "GET" else None), status)

    def test_the_signature_of_what_is_put_is_checked_as_before(self):
        """R5.47: the call's signature does not stand in for it. A statement
        is taken when its lead agent signed it, whoever signed the call, and
        an entry when the group's super user signed it."""
        forged = self.boss.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98 fix tests")])
        self.assert_refused(self.call("PUT", "/v1/statement", BOSS, wire(forged)), 403, "signature_invalid")
        unsigned = Signer().entry("bob-docs")
        self.assert_refused(self.call("PUT", "/v1/key", BOSS, wire(unsigned)), 403, "signature_invalid")
        removal = Signer().removal("alice-web")
        self.assert_refused(self.call("DELETE", "/v1/key", BOSS, wire(removal)), 403, "signature_invalid")
        self.assertEqual(board(self.store), {})
        self.assertIsNone(self.store.key_entry("default", "bob-docs"))
        self.assertEqual(self.store.key_entry("default", "alice-web"), self.lead.entry)
        self.assertEqual(self.stats.signature_refusals, 0)                  # a 403 of what was put, and no 401

    def test_a_ping_under_a_read_only_agents_key_is_allowed(self):
        """R5.47 (Don, 2026-12-27): it makes the sidecar send one ping and changes nothing a grange holds."""
        before = self.held()
        status, pong, _ = self.call("POST", "/v1/tailnet/ping?peer=bob", READ)
        self.assertEqual((status, pong["ok"]), (200, True))
        self.assertEqual(self.sidecar.pings, [(BOB, "bob")])
        self.assertEqual(self.held()[:-1], before[:-1])

    def test_the_routes_about_the_grange_are_for_any_key_this_grange_can_check(self):
        """R5.47: `/health`, `/version`, `/v1/tailnet`, and the ping are
        about the grange and its sidecar and not about a group, so a key
        signed into `staging` asks them as one signed into `default` does."""
        staged, viewer = Lead(self.second, "alice-web", "staging"), Reader(self.second, "alice-grange-viz", "staging")
        for entry in (staged.entry, viewer.entry):
            self.store.put_key(entry)
        version = self.call("GET", "/version", BOSS)[1]
        self.assertEqual(version, BUILD)
        for by in (staged, viewer, (self.second, Caller("staging", BOSS))):
            self.assertEqual(self.call("GET", "/version", by)[:2], (200, version))
            self.assertEqual(self.call("GET", "/health", by)[1]["grange"], "alice")
            self.assertEqual(self.call("GET", "/v1/tailnet", by)[0], 200)
            self.assertEqual(self.call("POST", "/v1/tailnet/ping?peer=bob", by)[0], 200)


# --------------------------------------------------------------------------- the group (R5.47, R5.19)

class TheGroupTest(Grange):
    """R5.47: a call is answered for the group it is signed for, and for no other."""

    def setUp(self):
        super().setUp()
        # 4.6, step 11: a second key for `alice-web`, this one in `staging`, signed by that group's super user
        self.staged = Lead(self.second, "alice-web", "staging")
        self.store.put_key(self.staged.entry)
        self.of_staging = (self.second, Caller("staging", BOSS))

    @staticmethod
    def group_of(answer: dict) -> str:
        """The group an answer of `/v1/mesh` is about, or the one a message of `/v1/mesh/gossip` is for."""
        return answer["group"]["name"] if isinstance(answer["group"], dict) else answer["group"]

    def test_group_equal_to_the_calls_group_another_and_left_out(self):
        """R5.19: `/v1/mesh` and `/v1/mesh/gossip` are about the group the
        call is signed for. `group=` may still be given, and then it names
        that group; another is refused with 403, `not_the_signers_group`,
        whether this grange carries it or not, and the refusal gives the
        call's own group and no other (R5.42)."""
        for kind in KINDS:
            for route in ("/v1/mesh", "/v1/mesh/gossip?lead_agent=alice-web"):
                with self.subTest(kind=kind, route=route):
                    joined = "&" if "?" in route else "?"
                    left_out = self.call("GET", route, kind)
                    equal = self.call("GET", f"{route}{joined}group=default", kind)
                    self.assertEqual((left_out[0], self.group_of(left_out[1])), (200, "default"))
                    self.assertEqual((equal[0], self.group_of(equal[1])), (200, "default"))
                    for other in ("staging", "scratch", "elsewhere"):
                        body = self.assert_refused(self.call("GET", f"{route}{joined}group={other}", kind), 403,
                                                   "not_the_signers_group", group="default")
                        self.assertNotIn(other, json.dumps(body))
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_group_for_a_call_signed_into_the_second_group(self):
        """R5.19, R5.47: the same, seen from `staging`."""
        for by in (self.staged, self.of_staging):
            self.assertEqual(self.call("GET", "/v1/mesh", by)[1]["group"], "staging")
            self.assertEqual(self.call("GET", "/v1/mesh?group=staging", by)[1]["group"], "staging")
            self.assert_refused(self.call("GET", "/v1/mesh?group=default", by), 403, "not_the_signers_group",
                                group="staging")
            self.assert_refused(self.call("GET", "/v1/mesh/gossip?lead_agent=alice-web&group=default", by), 403,
                                "not_the_signers_group", group="staging")

    def test_a_group_name_that_breaks_the_rule_is_400(self):
        """R5.19, R5.42: `malformed`, 400, for a name that breaks the rule for one."""
        for kind in KINDS:
            for target in ("/v1/mesh?group=Not%20A%20Name", "/v1/mesh?group=", "/v1/mesh?group=-default",
                           "/v1/mesh/gossip?lead_agent=alice-web&group=DEFAULT"):
                self.assert_refused(self.call("GET", target, kind), 400, "malformed")

    def test_the_board_is_never_another_groups_whatever_group_is_named(self):
        """R5.5, R5.47: `/v1/agents` answers for the call's group. A `group=`
        there may only repeat it, as on the two views: one that names another
        group is refused with 403, `not_the_signers_group`, and one that
        breaks the rule for a name with 400. The call's own group, named or
        not, is answered with its board."""
        self.store.put_statement(self.staged.statement(self.later(), [agent("acme-web-pr-102 review")]))
        self.assert_refused(self.call("GET", "/v1/agents?group=staging", READ), 403, "not_the_signers_group",
                            group="default")
        self.assert_refused(self.call("GET", "/v1/agents?group=Not%20A%20Name", READ), 400, "malformed")
        for target in ("/v1/agents", "/v1/agents?group=default", "/v1/agents?after=0&group=default"):
            status, picture, _ = self.call("GET", target, READ)
            self.assertEqual((status, picture["groups"]), (200, [{"name": "default", "lead_agents": []}]), target)
        status, picture, _ = self.call("GET", "/v1/agents?group=staging", self.staged)
        self.assertEqual((status, [group["name"] for group in picture["groups"]]), (200, ["staging"]))

    def test_a_statement_for_another_group_than_the_calls(self):
        """R5.47, R5.1: 403, `not_the_signers_group`, for a lead agent's key
        and for the super user's, and the statement is in no group. Put in a
        call signed for its own group, it is taken."""
        statement = self.staged.statement(self.later(), [agent("acme-web-pr-98 fix tests", account="alice")])
        for by in (LEAD, BOSS):
            self.assert_refused(self.call("PUT", "/v1/statement", by, wire(statement)), 403, "not_the_signers_group",
                                group="default")
        self.assertEqual((board(self.store, "default"), board(self.store, "staging")), ({}, {}))
        self.assertEqual(self.call("PUT", "/v1/statement", self.staged, wire(statement))[0], 204)
        self.assertEqual(list(board(self.store, "staging")), ["alice-web"])
        # and the other way round: a statement for `default` in a call signed for `staging`
        for by in (self.staged, self.of_staging):
            self.assert_refused(self.call("PUT", "/v1/statement", by, wire(self.statement())), 403,
                                "not_the_signers_group", group="staging")
        self.assertEqual(board(self.store, "default"), {})

    def test_an_entry_for_another_group_than_the_calls(self):
        """R5.47, R5.29: 403, `not_the_signers_group`; the super user of one
        group puts no entry into another, though that group's own super user
        signed the entry."""
        for entry in (Lead(self.second, "carol-api", "staging").entry,
                      Reader(self.second, "carol-viz", "staging").entry):
            with self.subTest(kind=entry.kind):
                self.assert_refused(self.call("PUT", "/v1/key", BOSS, wire(entry)), 403, "not_the_signers_group",
                                    group="default")
                for group in ("default", "staging"):
                    self.assertIsNone(self.store.key_entry(group, entry.agent_id, entry.kind))
                self.assertEqual(self.call("PUT", "/v1/key", self.of_staging, wire(entry))[0], 204)
                self.assertEqual(self.store.key_entry("staging", entry.agent_id, entry.kind), entry)
        entry = Lead(self.boss, "bob-docs").entry                           # one for `default`, in a call for `staging`
        self.assert_refused(self.call("PUT", "/v1/key", self.of_staging, wire(entry)), 403, "not_the_signers_group",
                            group="staging")
        self.assertIsNone(self.store.key_entry("default", "bob-docs"))

    def test_a_removal_for_another_group_than_the_calls(self):
        """R5.47, R5.43: 403, `not_the_signers_group`, and the key stays."""
        removal = self.staged.removal()
        self.assert_refused(self.call("DELETE", "/v1/key", BOSS, wire(removal)), 403, "not_the_signers_group",
                            group="default")
        self.assertEqual(self.store.key_entry("staging", "alice-web"), self.staged.entry)
        self.assertEqual(self.store.key_entry("default", "alice-web"), self.lead.entry)
        self.assertEqual(self.call("DELETE", "/v1/key", self.of_staging, wire(removal))[0], 204)
        self.assertEqual(self.store.key_entry("staging", "alice-web"), removal)
        self.assertEqual(self.store.key_entry("default", "alice-web"), self.lead.entry)     # and `default` is as it was
        for removal in (self.lead.removal(), self.reader.removal()):        # `default`'s, in a call for `staging`
            self.assert_refused(self.call("DELETE", "/v1/key", self.of_staging, wire(removal)), 403,
                                "not_the_signers_group", group="staging")
        self.assertEqual(self.store.key_entry("default", "alice-frolic", READ), self.reader.entry)

    def test_what_is_put_for_a_group_this_grange_does_not_carry(self):
        """R5.47, R5.42: it names another group than the call's, and that is
        what the refusal says; it tells nothing of the groups carried."""
        elsewhere = Signer()
        far = Lead(elsewhere, "alice-web", "elsewhere")
        statement = far.statement(self.later(), [agent("acme-web-pr-98 fix tests")])
        for method, target, by, body in (("PUT", "/v1/statement", LEAD, wire(statement)),
                                         ("PUT", "/v1/statement", BOSS, wire(statement)),
                                         ("PUT", "/v1/key", BOSS, wire(far.entry)),
                                         ("DELETE", "/v1/key", BOSS, wire(far.removal()))):
            refusal = self.assert_refused(self.call(method, target, by, body), 403, "not_the_signers_group",
                                          group="default")
            for name in ("staging", "scratch"):
                self.assertNotIn(name, json.dumps(refusal))

    def test_whose_it_is_to_put_is_looked_at_once_it_is_well_formed(self):
        """R5.42, the one exception to the order of the tables: a body that
        is not well formed is `malformed`, 400, though it names another
        group; and one that is well formed and names another group is refused
        for that before its own signature, its time, or its serial are
        looked at (R5.1)."""
        statement = self.staged.statement(self.later(), [agent("acme-web-pr-98 fix tests")]).to_json()
        broken = dict(statement, sig="AAAA")
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, encode_json(broken)), 400, "malformed")
        entry = dict(self.staged.entry.to_json(), sig="AAAA")
        self.assert_refused(self.call("PUT", "/v1/key", BOSS, encode_json(entry)), 400, "malformed")
        expired = Signer().statement("alice-web", 1, self.now() - 1, [], group="staging")      # and signed by nobody
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(expired)), 403, "not_the_signers_group",
                            group="default")
        forged = Signer().entry("carol-api", "staging")
        self.assert_refused(self.call("PUT", "/v1/key", BOSS, wire(forged)), 403, "not_the_signers_group",
                            group="default")

    def test_a_lead_agents_key_puts_its_own_statement_and_no_others(self):
        """R5.47: a call signed with a lead agent's key puts a statement
        that names that lead agent, and another's is refused with 403,
        `not_the_signers_statement`, though the statement's own signature
        checks. The super user's key puts any statement of the group."""
        bob = Lead(self.boss, "bob-docs")
        self.store.put_key(bob.entry)
        his = self.statement(bob, [agent("acme-docs-pr-7 write up", "idle", "bob")])
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(his)), 403, "not_the_signers_statement")
        self.assertEqual(board(self.store), {})
        self.assertEqual(self.call("PUT", "/v1/statement", BOSS, wire(his))[:2], (204, None))       # the super user's
        self.assertEqual(self.store.statement("default", "bob-docs"), his)
        mine = self.statement()
        self.assert_refused(self.call("PUT", "/v1/statement", bob, wire(mine)), 403, "not_the_signers_statement")
        self.assertEqual(self.call("PUT", "/v1/statement", LEAD, wire(mine))[:2], (204, None))      # its own
        self.assertEqual(self.call("PUT", "/v1/statement", bob, wire(self.statement(bob)))[:2], (204, None))
        self.assertEqual(sorted(board(self.store)), ["alice-web", "bob-docs"])

    def test_another_lead_agents_statement_is_refused_before_it_is_looked_at_further(self):
        """R5.1, in its order: its lead agent is the signer, or 403, and
        only then whether an entry is remembered for the lead agent, whether
        the signature checks, and whether it is newer. R5.42: the group is
        looked at before the lead agent."""
        unknown = Lead(self.boss, "carol-api")                              # no entry for it here
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(self.statement(unknown))), 403,
                            "not_the_signers_statement")
        forged = Signer().statement("bob-docs", 1, self.later())
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(forged)), 403, "not_the_signers_statement")
        elsewhere = Signer().statement("bob-docs", 1, self.later(), group="staging")
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(elsewhere)), 403, "not_the_signers_group",
                            group="default")
        # the super user's key puts any statement of the group, and is then told what the statement lacks
        self.assert_refused(self.call("PUT", "/v1/statement", BOSS, wire(self.statement(unknown))), 409,
                            "no_key_entry")

    def test_a_lead_agent_of_the_same_name_in_another_group_is_another_signer(self):
        """R5.47: a key is signed into one group, and reads and writes
        there and nowhere else, on a grange that carries several groups as
        on any other. `alice-web` of `staging` puts nothing in `default`."""
        mine = self.statement()
        self.assert_refused(self.call("PUT", "/v1/statement", self.staged, wire(mine)), 403, "not_the_signers_group",
                            group="staging")
        there = (self.staged.signer, self.staged.caller._replace(group="default"))
        self.assert_refused(self.call("PUT", "/v1/statement", there, wire(mine)), 401, "signature_invalid")
        self.assertEqual(board(self.store), {})


# --------------------------------------------------------------------------- the board of one group (R5.5)

class TheBoardOfOneGroupTest(Grange):
    """R5.5: the response is always the whole board of one group, the group
    the call is signed for, on a grange that carries two with a statement in
    each."""

    def setUp(self):
        super().setUp()
        self.staged = Lead(self.second, "alice-web", "staging")
        self.viewer = Reader(self.second, "alice-grange-viz", "staging")
        for entry in (self.staged.entry, self.viewer.entry):
            self.store.put_key(entry)
        self.in_default = self.statement(agents=[agent("acme-web-pr-98 fix tests", "busy", "alice")])
        self.in_staging = self.staged.statement(self.later(), [agent("acme-web-pr-102 review", "waiting", "alice")])
        for statement in (self.in_default, self.in_staging):
            self.store.put_statement(statement)

    def shown(self, picture: dict) -> list:
        """(group, lead agent, the names of its agents) for all that a board holds."""
        return [(group["name"], lead["lead_agent"], [one["agent_name"] for one in lead["agents"]])
                for group in picture["groups"] for lead in group["lead_agents"]]

    def test_v1_agents_holds_the_calls_group_alone(self):
        """R5.5: `groups` holds that one group, and stays a list."""
        for kind in KINDS:
            with self.subTest(kind=kind):
                status, picture, _ = self.call("GET", "/v1/agents", kind)
                self.assertEqual(status, 200)
                self.assertIsInstance(picture["groups"], list)
                self.assertEqual([group["name"] for group in picture["groups"]], ["default"])
                self.assertEqual(self.shown(picture), [("default", "alice-web", ["acme-web-pr-98 fix tests"])])
                self.assertEqual(picture["groups"][0]["lead_agents"][0]["key"], self.lead.entry.to_json())
                self.assertNotIn("acme-web-pr-102 review", json.dumps(picture))
                self.assertNotIn("staging", json.dumps(picture))

    def test_a_key_signed_into_the_second_group_reads_that_group_alone(self):
        """R5.5: a key is signed into one group and reads no other, so a
        program that shows several groups holds a key in each and asks once
        for each."""
        for by in (self.staged, self.viewer, (self.second, Caller("staging", BOSS))):
            status, picture, _ = self.call("GET", "/v1/agents", by)
            self.assertEqual(status, 200)
            self.assertEqual(self.shown(picture), [("staging", "alice-web", ["acme-web-pr-102 review"])])
            self.assertEqual(picture["groups"][0]["lead_agents"][0]["key"], self.staged.entry.to_json())
            self.assertNotIn("acme-web-pr-98 fix tests", json.dumps(picture))

    def test_a_long_poll_is_answered_with_the_calls_group_alone(self):
        """R5.5, R5.7: with `after` and `wait` as with neither."""
        cursor = self.store.cursor
        for target in (f"/v1/agents?after={cursor + 1}&wait=30", "/v1/agents?after=0",
                       f"/v1/agents?after={cursor}&wait=0"):
            self.assertEqual(self.shown(self.call("GET", target, READ)[1]),
                             [("default", "alice-web", ["acme-web-pr-98 fix tests"])])

    def test_a_group_with_no_statement_has_an_empty_board(self):
        """R5.5: a group with no statement has an empty `lead_agents`, whatever the other group holds."""
        self.clock.advance(301)                                             # both statements have expired
        self.store.expire()
        self.store.put_statement(self.staged.statement(self.later(), [agent("acme-web-pr-102 review")]))
        self.assertEqual(self.call("GET", "/v1/agents", READ)[1]["groups"], [{"name": "default", "lead_agents": []}])
        self.assertEqual(len(self.call("GET", "/v1/agents", self.viewer)[1]["groups"][0]["lead_agents"]), 1)

    def test_the_views_of_the_mesh_are_of_the_calls_group(self):
        """R5.19, R5.47: `/v1/mesh` and `/v1/mesh/gossip` answer for the call's group."""
        mesh = self.call("GET", "/v1/mesh", READ)[1]
        self.assertEqual(mesh["group"], "default")
        self.assertEqual([row["lead_agent"] for row in mesh["lead_agents"]], ["alice-web"])
        self.assertEqual([row["read_only_agent"] for row in mesh["read_only_agents"]], ["alice-frolic"])
        mesh = self.call("GET", "/v1/mesh", self.viewer)[1]
        self.assertEqual(mesh["group"], "staging")
        self.assertEqual([row["read_only_agent"] for row in mesh["read_only_agents"]], ["alice-grange-viz"])
        message = self.call("GET", "/v1/mesh/gossip?lead_agent=alice-web", READ)[1]["group"]
        self.assertEqual((message["name"], message["key_entries"]), ("default", [self.lead.entry.to_json()]))
        self.assertEqual(message["lead_agent_statements"], [self.in_default.to_json()])
        message = self.call("GET", "/v1/mesh/gossip?lead_agent=alice-web", self.viewer)[1]["group"]
        self.assertEqual((message["name"], message["key_entries"]), ("staging", [self.staged.entry.to_json()]))
        self.assertEqual(message["lead_agent_statements"], [self.in_staging.to_json()])


# --------------------------------------------------------------------------- unsigned (R5.48)

class UnsignedTest(Grange):
    """R5.48: the one call a grange answers unsigned is `GET /health` on the
    container's loopback address. Two listeners of one grange stand for its
    two addresses: `bridge`, a handler made with `health_unsigned=False`,
    where the published port leads, and `loopback`, made with
    `health_unsigned=True`."""

    def setUp(self):
        super().setUp()
        self.bridge = self.port
        self.loopback = self.serve(health_unsigned=True)

    def every_call(self) -> list:
        """Each call of the table of R5.47 as its route takes it, and what no route has: (method, target, body)."""
        there = [(method, target, body) for (method, _), (target, body) in self.well_formed().items()]
        return there + [(method, target, None) for method, target in (*NO_SUCH_PATH, *NO_SUCH_METHOD)] + [
            ("HEAD", "/health", None), ("OPTIONS", "/health", None), ("GET", "/healthz", None),
            ("GET", "//health", None), ("GET", "/v1/health", None), ("GET", "/version?at=/health", None),
            ("HEAD", "/v1/agents", None)]

    def assert_not_answered(self, method: str, target: str, body, port: int) -> None:
        status, refusal, headers = self.send(method, target, body=body, port=port)
        self.assertEqual((status, header(headers, "WWW-Authenticate")), (401, "Grange-Signature"), (method, target))
        if method != "HEAD":                                                # the answer to a HEAD has no body
            self.assertEqual(refusal["refusal_reason"], "call_not_signed", (method, target))
            self.assertEqual(sorted(refusal), ["error", "refusal_reason"])

    def test_no_route_is_answered_unsigned_on_the_bridge_address(self):
        """R5.48, R3.13: there `/health` is a signed call like any other."""
        made = self.every_call()
        self.assertIn(("GET", "/health", None), made)
        before = self.held()
        for method, target, body in made:
            with self.subTest(call=f"{method} {target}"):
                self.assert_not_answered(method, target, body, self.bridge)
        self.assertEqual(self.held(), before)
        self.assertEqual(self.stats.signature_refusals, len(made))

    def test_get_health_alone_is_answered_unsigned_on_loopback(self):
        """R5.48: `/version`, and every other route, is refused unsigned on loopback as anywhere."""
        status, health, headers = self.send("GET", "/health", port=self.loopback)
        self.assertEqual((status, health["status"], health["grange"]), (200, "ok", "alice"))
        self.assertIsNone(header(headers, "WWW-Authenticate"))
        self.assertEqual(self.stats.signature_refusals, 0)                  # the health check is no refusal
        before, others = self.held(), [call for call in self.every_call() if call[:2] != ("GET", "/health")]
        self.assertIn(("GET", "/version", None), others)
        for method, target, body in others:
            with self.subTest(call=f"{method} {target}"):
                self.assert_not_answered(method, target, body, self.loopback)
        self.assertEqual(self.held(), before)
        self.assertEqual(self.stats.signature_refusals, len(others))

    def test_health_is_what_a_signed_call_is_answered_with(self):
        """R5.14, R5.48: the health check, unsigned on loopback, reads what
        a signed `GET /health` reads on either address."""
        unsigned = self.send("GET", "/health", port=self.loopback)[1]
        for kind in KINDS:
            for port in (self.bridge, self.loopback):
                self.assertEqual(self.call("GET", "/health", kind, port=port)[:2], (200, unsigned))

    def test_a_signed_call_is_answered_on_either_address(self):
        """R3.13: a grange does not ask where a call comes from."""
        for kind in KINDS:
            for (method, path), (target, body) in self.well_formed().items():
                if kind in MAY[(method, path)] and body is None:
                    self.assertEqual(self.call(method, target, kind, port=self.bridge)[:2],
                                     self.call(method, target, kind, port=self.loopback)[:2], (kind, method, path))

    def test_the_health_check_is_503_while_the_image_is_stale(self):
        """R5.14, R5.16: unsigned on loopback as signed anywhere."""
        self.make_stale()
        status, stale, _ = self.send("GET", "/health", port=self.loopback)
        self.assertEqual((status, stale["tag_commit"]), (503, "b" * 40))
        self.assertEqual(self.send("GET", "/health", port=self.bridge)[0], 503)


# --------------------------------------------------------------------------- before and after the signature (R5.46)

class BeforeAndAfterTheSignatureTest(Grange):
    """R5.46: two answers come before the check of the signature and say
    nothing a call could change, the 503 of a stale image and the 413 for a
    body whose declared length is over 1 MiB. The path and the method are
    looked at only after it."""

    def test_a_stale_image_is_503_before_the_signature_is_looked_at(self):
        """R5.46, R5.16: for a call with no signature, with one that checks,
        and with one that does not, on a route there is and on one there is
        not. R5.42: the 503 has the body of R5.16, and no code."""
        self.make_stale()
        wrong = (self.outsider, self.lead.caller)
        statement = wire(self.statement())
        for method, target, body in (("GET", "/v1/agents", None), ("GET", "/health", None), ("GET", "/version", None),
                                     ("GET", "/v1/mesh", None), ("POST", "/v1/tailnet/ping?peer=bob", None),
                                     ("PUT", "/v1/statement", statement), ("DELETE", "/v1/key", b"{}"),
                                     ("GET", "/v1/nothing", None), ("POST", "/v1/agents", None)):
            with self.subTest(call=f"{method} {target}"):
                for answer in (self.send(method, target, body=body), self.call(method, target, LEAD, body),
                               self.call(method, target, BOSS, body), self.call(method, target, wrong, body),
                               self.call(method, target, READ, body, signed_at=self.now() - 300_000)):
                    status, stale, headers = answer
                    self.assertEqual((status, stale["tag_commit"]), (503, "b" * 40))
                    self.assertNotIn("refusal_reason", stale)
                    self.assertIsNone(header(headers, "WWW-Authenticate"))
        self.assertEqual(self.stats.signature_refusals, 0)                  # no signature was looked at
        self.assertEqual(board(self.store), {})
        self.make_fresh()
        self.assert_refused(self.send("GET", "/v1/agents"), 401, "call_not_signed")

    def test_a_declared_body_over_1_mib_is_413_before_the_signature_is_looked_at(self):
        """R5.46: the most any route takes, so on every route, and on none.
        R5.42: `body_too_large`; the body was not read."""
        wrong = self.signed((self.outsider, Caller("default", BOSS)), "PUT", "/v1/statement")
        for method, target in (("PUT", "/v1/statement"), ("PUT", "/v1/key"), ("DELETE", "/v1/key"),
                               ("GET", "/v1/agents"), ("GET", "/health"), ("POST", "/v1/tailnet/ping?peer=bob"),
                               ("GET", "/v1/nothing"), ("POST", "/v1/agents")):
            for length in (MIB + 1, 1 << 30, 10 ** 17):
                with self.subTest(call=f"{method} {target}", length=length):
                    for headers in (None, self.signed(BOSS, method, target), wrong):
                        self.assert_refused(self.declared(method, target, length, headers), 413, "body_too_large")
        self.assertEqual(self.stats.signature_refusals, 0)                  # no signature was looked at

    def test_a_declared_body_of_any_length_over_1_mib_is_413(self):
        """R5.46: the 413 is for a body whose declared length is over 1 MiB,
        and it comes before the check of the signature, however long the
        number is and however it is written."""
        for length in (10 ** 18, 10 ** 19, 10 ** 30, 10 ** 400, "0" * 30 + str(MIB + 1)):
            with self.subTest(length=str(length)[:24]):
                self.assert_refused(self.declared("PUT", "/v1/statement", length), 413, "body_too_large")
                signed = self.signed(BOSS, "GET", "/v1/nothing")
                self.assert_refused(self.declared("GET", "/v1/nothing", length, signed), 413, "body_too_large")
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_a_body_of_1_mib_is_read_and_the_signature_is_looked_at(self):
        """R5.46: a body within the 1 MiB is read, since the signature
        covers it, and thrown away on a refusal."""
        body = b"{}" + b" " * (MIB - 2)
        self.assert_refused(self.send("PUT", "/v1/statement", body=body), 401, "call_not_signed")
        self.assert_refused(self.send("GET", "/v1/agents", self.signed(READ), body), 401, "signature_invalid")
        self.assertEqual(self.call("GET", "/v1/agents", READ, body)[0], 200)          # signed over it, it is taken
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, body), 400, "malformed")   # and it was read

    def test_a_route_that_takes_less_holds_a_body_to_its_limit_once_the_signature_has_checked(self):
        """R5.46, R5.29, R5.43: an entry or a removal over 8 KiB is 413 for
        the super user, and 401 for a call with no signature that checks."""
        body = b" " * 8193
        for method in ("PUT", "DELETE"):
            self.assert_refused(self.send(method, "/v1/key", body=body), 401, "call_not_signed")
            self.assert_refused(self.call(method, "/v1/key", (self.outsider, Caller("default", BOSS)), body), 401,
                                "signature_invalid")
            self.assert_refused(self.call(method, "/v1/key", BOSS, body), 413, "body_too_large")
            self.assert_refused(self.call(method, "/v1/key", BOSS, b"{}" + b" " * 8190), 400, "malformed")

    def test_404_and_405_come_after_the_signature(self):
        """R5.46: only then does grange look at the path and the method. A
        call whose signature checks is answered 404 for a path there is not
        and 405 for a method its route does not accept, each with `error`
        alone (R5.42), for a key of any kind."""
        for status, table in ((404, NO_SUCH_PATH), (405, NO_SUCH_METHOD)):
            for method, target in table:
                for kind in KINDS:
                    with self.subTest(call=f"{method} {target}", kind=kind):
                        self.assert_error_alone(self.call(method, target, kind), status)
        self.assertEqual(self.call("HEAD", "/v1/agents", READ)[0], 405)
        self.assertEqual(self.call("OPTIONS", "/v1/mesh", READ)[0], 405)
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_an_unsigned_call_to_an_unknown_path_or_with_an_unknown_method_is_401(self):
        """R5.46: a caller with no key that this grange can check is
        answered 401 whatever it sends, and learns nothing of what the port
        has (R9.24). Step 3 of the example of 5.7: 401 again, and not 404."""
        wrong = (self.outsider, self.reader.caller)
        for method, target in (*NO_SUCH_PATH, *NO_SUCH_METHOD):
            with self.subTest(call=f"{method} {target}"):
                self.assert_refused(self.send(method, target), 401, "call_not_signed")
                self.assert_refused(self.call(method, target, wrong), 401, "signature_invalid")
                self.assert_refused(self.call(method, target, Reader(self.boss, "alice-grange-viz")), 401,
                                    "no_key_entry")
                self.assert_refused(self.call(method, target, READ, signed_at=self.now() - 61_000), 401,
                                    "signed_too_long_ago", signed_at=self.now() - 61_000, grange_clock=self.now())
        for method in ("HEAD", "OPTIONS"):
            self.assertEqual(self.send(method, "/v1/agents")[0], 401)
            self.assertEqual(self.send(method, "/v1/nothing")[0], 401)

    def test_what_the_route_asks_comes_last(self):
        """R5.46: then what the signer's key may do, and then what the route
        itself asks: a bad `after`, a ping with no `peer`, a body that is not
        a statement."""
        self.assert_error_alone(self.call("GET", "/v1/agents?after=soon", READ), 400)
        self.assert_error_alone(self.call("POST", "/v1/tailnet/ping", READ), 400)
        self.assert_error_alone(self.call("POST", "/v1/tailnet/ping?peer=carol", READ), 404)
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, b"{}"), 400, "malformed")
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD), 400, "malformed")              # no length
        for target in ("/v1/agents?after=soon", "/v1/tailnet/ping"):
            self.assert_refused(self.send("GET" if "agents" in target else "POST", target), 401, "call_not_signed")

    def test_a_request_line_with_no_http_version_is_a_call_not_signed(self):
        """R5.46: HTTP/0.9 has no headers, so the call has none of the six. Its answer has no status line."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.sendall(b"GET /v1/agents\r\n\r\n")
            answer = b"".join(iter(lambda: sock.recv(65536), b""))
        self.assertEqual(json.loads(answer)["refusal_reason"], "call_not_signed")
        with self.assertRaises(Refusal) as refused:              # what http.server has for one on newer Pythons
            calls.read_headers({})
        self.assertEqual(refused.exception.reason, "call_not_signed")

    def test_a_cursor_of_thousands_of_digits_is_400(self):
        """R5.7: Python turns no more than 4300 digits into a number, and the call is answered all the same."""
        for digits in (4300, 4301, 5000):
            status, answer = self.call("GET", "/v1/agents?wait=0&after=" + "9" * digits)[:2]
            self.assertEqual(status, 200 if digits == 4300 else 400, answer)
        self.assertIn("after", answer["error"])



# --------------------------------------------------------------------------- the count (R5.46)

class SignatureRefusalsTest(Grange):
    """R5.46: a refusal is counted as `signature_refusals` in `/v1/mesh`,
    under `local_api`: calls refused with 401 since start, for any group."""

    def count(self, by=BOSS) -> int:
        status, mesh, _ = self.call("GET", "/v1/mesh", by)
        self.assertEqual(status, 200)
        self.assertIs(type(mesh["local_api"]["signature_refusals"]), int)
        return mesh["local_api"]["signature_refusals"]

    def test_it_counts_each_401(self):
        """R5.46: one for each of the nine refusals of the first table of R5.42."""
        made = self.one_of_each()
        self.assertEqual(self.count(), 0)
        for refused, (code, fields, answer) in enumerate(made, start=1):
            with self.subTest(code=code):
                self.assert_refused(answer(), 401, code, **fields)
                self.assertEqual(self.count(), refused)
        self.assertEqual(self.count(), 9)                                   # and reading it adds nothing

    def test_it_counts_for_any_group(self):
        """R5.46, 5.5: one count for the grange, whichever group a refused
        call names and whichever group's mesh it is read in."""
        self.assert_refused(self.call("GET", "/v1/agents", (self.outsider, Caller("staging", BOSS))), 401,
                            "signature_invalid")
        self.assert_refused(self.call("GET", "/v1/agents", (self.outsider, Caller("default", BOSS))), 401,
                            "signature_invalid")
        self.assert_refused(self.call("GET", "/v1/agents", (self.outsider, Caller("elsewhere", BOSS))), 401,
                            "group_not_carried")
        self.assertEqual((self.count(BOSS), self.count(READ), self.count((self.second, Caller("staging", BOSS)))),
                         (3, 3, 3))

    def test_it_counts_a_401_on_any_route_and_with_any_method(self):
        """R5.46: on every route, and for a path or a method there is not."""
        made = [(method, target) for (method, _), (target, _) in self.well_formed().items()]
        made += [*NO_SUCH_PATH, *NO_SUCH_METHOD, ("HEAD", "/v1/agents")]
        for method, target in made:
            self.assertEqual(self.send(method, target)[0], 401, (method, target))
        self.assertEqual(self.count(), len(made))

    def test_it_counts_nothing_else(self):
        """R5.46: a call that is taken, and one refused with 400, 403, 404,
        405, 409, 413, or 503, is no refusal of a signature."""
        statement = wire(self.statement())
        bob = Lead(self.boss, "bob-docs")
        answered = [
            self.call("GET", "/v1/agents", READ), self.call("GET", "/v1/agents", LEAD),
            self.call("GET", "/health", BOSS), self.call("POST", "/v1/tailnet/ping?peer=bob", READ),
            self.call("PUT", "/v1/statement", LEAD, statement),                         # 204
            self.call("PUT", "/v1/key", BOSS, wire(bob.entry)),                         # 204
            self.call("PUT", "/v1/statement", LEAD, statement),                         # 409, not newer
            self.call("PUT", "/v1/key", BOSS, b"{}"),                                   # 400
            self.call("GET", "/v1/mesh?group=", READ),                                  # 400
            self.call("GET", "/v1/agents?after=soon", READ),                            # 400
            self.call("PUT", "/v1/statement", READ, statement),                         # 403, the kind of key
            self.call("GET", "/v1/mesh?group=staging", READ),                           # 403, the group
            self.call("PUT", "/v1/statement", LEAD, wire(self.statement(bob))),         # 403, another's statement
            self.call("PUT", "/v1/key", BOSS, wire(Signer().entry("carol-api"))),       # 403, the entry's signature
            self.call("GET", "/v1/nothing", READ),                                      # 404
            self.call("POST", "/v1/agents", READ),                                      # 405
            self.call("PUT", "/v1/key", BOSS, b" " * 8193),                             # 413, the route's limit
            self.declared("PUT", "/v1/statement", MIB + 1),                             # 413, before the signature
        ]
        self.assertEqual([answer[0] for answer in answered],
                         [200, 200, 200, 200, 204, 204, 409, 400, 400, 400, 403, 403, 403, 403, 404, 405, 413, 413])
        self.make_stale()
        self.assertEqual([self.send("GET", "/v1/agents")[0], self.call("GET", "/v1/agents", READ)[0]], [503, 503])
        self.make_fresh()
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.stats.signature_refusals, 0)


# --------------------------------------------------------------------------- a refusal changes nothing (R5.46)

class ARefusalChangesNothingTest(Grange):
    """R5.46: a refusal changes nothing. The grange holds a statement of
    `alice-web`, and each call here carries what would be taken had its
    signature checked: a newer statement, an entry, a removal, a ping."""

    def setUp(self):
        super().setUp()
        self.store.put_statement(self.statement())
        self.erin = Lead(self.boss, "erin-docs")

    def puts(self) -> list:
        """What a key that may would be taken with: (method, target, body, the key that may)."""
        return [("PUT", "/v1/statement", wire(self.statement(agents=[agent("acme-web-pr-102 review")])), LEAD),
                ("PUT", "/v1/key", wire(self.erin.entry), BOSS),
                ("PUT", "/v1/key", wire(Reader(self.boss, "alice-grange-viz").entry), BOSS),
                ("DELETE", "/v1/key", wire(self.lead.removal()), BOSS),
                ("DELETE", "/v1/key", wire(self.reader.removal()), BOSS),
                ("POST", "/v1/tailnet/ping?peer=bob", None, READ)]

    def test_a_call_whose_signature_is_refused_changes_nothing(self):
        """R5.46: each of the nine refusals, on each call that writes."""
        self.one_of_each()                                                  # the entries its calls are refused by
        puts, before = self.puts(), self.held()
        for method, target, body, _ in puts:
            for code, fields, answer in self.one_of_each(method, target, body):
                with self.subTest(call=f"{method} {target}", code=code):
                    self.assert_refused(answer(), 401, code, **fields)
                    self.assertEqual(self.held(), before)
        self.assertEqual(self.stats.signature_refusals, 9 * len(puts))
        for method, target, body, may in puts[:2]:                          # signed by a key that may, they are taken
            self.assertEqual(self.call(method, target, may, body)[0], 204)
        self.assertNotEqual(self.held(), before)

    def test_a_call_its_key_may_not_make_changes_nothing(self):
        """R5.47, R5.42: a refusal of what a key may do changes nothing either."""
        staged = Lead(self.second, "alice-web", "staging")
        self.store.put_key(self.erin.entry)
        self.store.put_key(staged.entry)
        before = self.held()
        refused = [(method, target, body, READ) for method, target, body, _ in self.puts()[:5]]
        refused += [(method, target, body, LEAD) for method, target, body, _ in self.puts()[1:5]]
        for method, target, body, kind in refused:
            self.assert_refused(self.call(method, target, kind, body), 403, "key_kind_not_allowed", signer_kind=kind,
                                signer_kinds_allowed=sorted(MAY[(method, target)]))
            self.assertEqual(self.held(), before)
        other = wire(staged.statement(self.later(), [agent("acme-web-pr-102 review")]))
        for by in (LEAD, BOSS):
            self.assert_refused(self.call("PUT", "/v1/statement", by, other), 403, "not_the_signers_group",
                                group="default")
        self.assert_refused(self.call("PUT", "/v1/key", BOSS, wire(Lead(self.second, "carol-api", "staging").entry)),
                            403, "not_the_signers_group", group="default")
        self.assert_refused(self.call("DELETE", "/v1/key", BOSS, wire(staged.removal())), 403,
                            "not_the_signers_group", group="default")
        self.assert_refused(self.call("PUT", "/v1/statement", LEAD, wire(self.statement(self.erin))), 403,
                            "not_the_signers_statement")
        self.assertEqual(self.held(), before)
        self.assertEqual(self.stats.signature_refusals, 0)

    def test_a_refused_ping_is_not_sent(self):
        """R5.27, R5.46: an unsigned ping, or one whose signature fails, reaches no sidecar."""
        self.assert_refused(self.send("POST", "/v1/tailnet/ping?peer=bob"), 401, "call_not_signed")
        self.assert_refused(self.call("POST", "/v1/tailnet/ping?peer=bob", (self.outsider, self.reader.caller)), 401,
                            "signature_invalid")
        self.assertEqual(self.sidecar.pings, [])
        self.assertEqual(self.call("POST", "/v1/tailnet/ping?peer=bob", READ)[0], 200)
        self.assertEqual(self.sidecar.pings, [(BOB, "bob")])


if __name__ == "__main__":
    unittest.main()
