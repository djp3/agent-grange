"""Keys and signatures (4.4, 4.5, R5.34, R8.2): how a key, a signature, and the
hash of a key are written; the text a signature covers, for a key entry of a
lead agent (R4.10), for one of a read-only agent (R4.24), and for a statement
(R4.15); the check of an ML-DSA-44 signature; and the example of the
requirements, `statement_example.json`, checked exactly as it is written
(R4.12, R4.17)."""
import base64
import copy
import datetime
import hashlib
import json
import unittest
from pathlib import Path
from unittest import mock

from grange import keys, known
from grange.model import parse_key_entry, parse_statement

from keysupport import EXAMPLE, Signer, needs_openssl

REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image
SUPERUSER = EXAMPLE["group_superuser_public_key"]
SUPERUSER_HASH = EXAMPLE["group_superuser_public_key_hash"]
ENTRY = EXAMPLE["key_entry"]
STATEMENT = EXAMPLE["statement"]
TEN_AGENTS = EXAMPLE["statement_with_ten_agents"]
NO_AGENTS = EXAMPLE["statement_with_no_agents"]
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# R4.15 prints the signed text of the statement of 4.5. This is it, copied from there.
STATEMENT_TEXT = ("agent-grange statement v1\n"
                  "default\n"
                  "alice-web\n"
                  "1\n"
                  "12\n"
                  "1798034700000\n"
                  "YWxpY2U= YWNtZS13ZWItcHItOTggZml4IHRlc3Rz YnVzeQ==\n"
                  "YWxpY2U= YWNtZS13ZWItcHItMTAyIHJldmlldw== d2FpdGluZw==\n")


def compact(obj) -> bytes:
    """Compact JSON, which is what the sizes in 4.4 and 4.5 are of."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_text(entry: dict) -> bytes:
    """The signed text of a key entry given as JSON, built from its fields (R4.10)."""
    s = entry["signed"]
    return keys.signed_text(s["format_version"], s["group"], s["lead_agent"], s["key_serial"], s["public_key"])


def statement_text(statement: dict) -> bytes:
    """The signed text of a statement given as JSON, built from its fields (R4.15)."""
    s = statement["signed"]
    agents = [(a["github_account"], a["agent_name"], a["state"]) for a in s["agents"]]
    return keys.statement_text(s["format_version"], s["group"], s["lead_agent"], s["key_serial"],
                               s["statement_serial"], s["expires_at"], agents)


def changed(original: dict, **fields) -> dict:
    """An entry or a statement with fields of its `signed` part replaced."""
    out = copy.deepcopy(original)
    out["signed"].update(fields)
    return out


def with_agent(statement: dict, index: int, **fields) -> dict:
    out = copy.deepcopy(statement)
    out["signed"]["agents"][index].update(fields)
    return out


def other_character(text: str, at: int) -> str:
    """`text` with the one character at `at` replaced by another of the base64 alphabet."""
    return text[:at] + ALPHABET[(ALPHABET.index(text[at]) + 1) % 64] + text[at + 1:]


class FormatTest(unittest.TestCase):
    """How a key, a signature, and the hash of a key are written (R4.11, R4.16, R5.34)."""

    def test_the_lengths_the_requirements_give(self):
        """R4.11, R4.16, and section 7: 1312 bytes in 1752 characters after the
        prefix, 1762 in all, and 2420 bytes in 3228 characters."""
        self.assertEqual((keys.KEY_BYTES, keys.SIG_BYTES, keys.KEY_PREFIX), (1312, 2420, "ml-dsa-44:"))
        for key in (SUPERUSER, ENTRY["signed"]["public_key"]):
            self.assertEqual((len(key), len(key) - len("ml-dsa-44:"), len(keys.key_bytes(key))), (1762, 1752, 1312))
        for sig in (ENTRY["sig"], STATEMENT["sig"], TEN_AGENTS["sig"], NO_AGENTS["sig"]):
            self.assertEqual((len(sig), len(keys.sig_bytes(sig))), (3228, 2420))

    def test_a_key_is_the_prefix_and_standard_base64_of_its_bytes(self):
        key = ENTRY["signed"]["public_key"]
        raw = keys.key_bytes(key)
        self.assertEqual(key, "ml-dsa-44:" + base64.b64encode(raw).decode("ascii"))
        self.assertEqual(ENTRY["sig"], base64.b64encode(keys.sig_bytes(ENTRY["sig"])).decode("ascii"))

    def test_a_key_or_a_signature_has_one_spelling(self):
        """R4.11: the standard alphabet with padding, in the one spelling that
        decoding and encoding again gives back."""
        key, sig = ENTRY["signed"]["public_key"], ENTRY["sig"]
        self.assertTrue(key.endswith("==") and sig.endswith("="))
        loose_key = other_character(key, len(key) - 3)           # the same bytes, spelled otherwise
        loose_sig = other_character(sig, len(sig) - 2)
        self.assertEqual(base64.b64decode(loose_key[10:]), base64.b64decode(key[10:]))
        self.assertEqual(base64.b64decode(loose_sig), base64.b64decode(sig))
        url_safe = "ml-dsa-44:" + key[10:].replace("+", "-").replace("/", "_")
        self.assertNotEqual(url_safe, key)
        for bad in (loose_key, url_safe, key[:-1], key[:-2], key + "=", key + "AAAA", key[:-4],
                    key.replace("ml-dsa-44:", "ed25519:"), key.replace("ml-dsa-44:", "ML-DSA-44:"), key.upper(),
                    key[len("ml-dsa-44:"):], "ml-dsa-44:", " " + key, key + "\n", key[:-2] + "\n\n",
                    key[:50] + "\n" + key[50:], key[:50] + " " + key[51:], "", None, 7, key.encode(), [key]):
            self.assertIsNone(keys.key_bytes(bad), repr(bad)[:40])
        for bad in (loose_sig, sig[:-1], sig + "A", sig + "AAAA", sig[:-4], sig[:-1] + "\n", " " + sig[1:],
                    sig.replace("+", "-"), "", None, 7, [sig], sig.encode(), "é" * 3228, key):
            self.assertIsNone(keys.sig_bytes(bad), repr(bad)[:40])

    def test_the_hash_of_a_key(self):
        """R5.34: `sha256:` and the SHA-256 of the key's 1312 bytes in 64
        hexadecimal digits. The example is the one the requirements give."""
        self.assertEqual(SUPERUSER_HASH, "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478")
        self.assertEqual(keys.key_hash(SUPERUSER), SUPERUSER_HASH)
        raw = base64.b64decode(SUPERUSER[len("ml-dsa-44:"):])
        self.assertEqual(keys.key_hash(SUPERUSER), "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(keys.key_hash(ENTRY["signed"]["public_key"]), SUPERUSER_HASH)

    def test_what_is_written_as_a_hash(self):
        self.assertTrue(keys.is_key_hash(SUPERUSER_HASH))
        self.assertTrue(keys.is_key_hash("sha256:" + "0" * 64))
        for bad in ("sha256:" + "a" * 63, "sha256:" + "a" * 65, "sha256:" + "A" * 64, "sha256:" + "g" * 64,
                    "sha256:" + "a" * 64 + "\n", " sha256:" + "a" * 64, "a" * 64, "sha512:" + "a" * 64,
                    "SHA256:" + "a" * 64, "", None, 5, [SUPERUSER_HASH]):
            self.assertFalse(keys.is_key_hash(bad), repr(bad))

    def test_a_serial_is_an_integer_every_json_reader_keeps_exact(self):
        """R4.11: 1 to 9007199254740991."""
        self.assertEqual(keys.SERIAL_LIMIT - 1, 9007199254740991)
        self.assertEqual(keys.FORMAT_VERSION, 1)


class KeyEntryTextTest(unittest.TestCase):
    """R4.10: five lines of UTF-8, each ended by a line feed."""

    def test_five_lines_in_their_order(self):
        text = keys.signed_text(1, "default", "alice-web", 1, "ml-dsa-44:AAAA")
        self.assertEqual(text, b"agent-grange key v1\ndefault\nalice-web\n1\nml-dsa-44:AAAA\n")
        self.assertEqual(text.count(b"\n"), 5)

    def test_the_serial_is_written_in_decimal_digits(self):
        """No sign and no leading zero, whatever its size."""
        for serial in (1, 2, 10, 20261223, 9007199254740991):
            lines = keys.signed_text(1, "default", "djp3", serial, "k").decode().split("\n")
            self.assertEqual(lines, ["agent-grange key v1", "default", "djp3", str(serial), "k", ""])
            self.assertRegex(lines[3], r"^[1-9][0-9]*$")

    def test_the_key_is_written_exactly_as_the_entry_writes_it(self):
        key = ENTRY["signed"]["public_key"]
        self.assertTrue(keys.signed_text(1, "default", "alice-web", 1, key).endswith(b"\n" + key.encode() + b"\n"))

    def test_each_field_changes_the_text(self):
        """The group and the id are in the text so that an entry cannot be
        moved, and the serial so that an older one cannot be given a higher."""
        base = keys.signed_text(1, "default", "alice-web", 1, "k")
        for other in (keys.signed_text(1, "staging", "alice-web", 1, "k"),
                      keys.signed_text(1, "default", "bob-docs", 1, "k"),
                      keys.signed_text(1, "default", "alice-web", 2, "k"),
                      keys.signed_text(1, "default", "alice-web", 11, "k"),
                      keys.signed_text(1, "default", "alice-web", 1, "j")):
            self.assertNotEqual(other, base)

    def test_no_two_sets_of_ids_and_serials_give_one_text(self):
        """An id holds no line feed (section 7), so the lines cannot run together."""
        texts = {keys.signed_text(1, group, lead, serial, "k")
                 for group in ("a", "a-1", "1", "default") for lead in ("b", "1", "a") for serial in (1, 11)}
        self.assertEqual(len(texts), 24)

    def test_the_text_is_the_one_release_1_1_0_signed(self):
        """R4.10: an entry signed then is, as it stands, the entry of the lead
        agent of that name. The one in the image was signed for release 1.1.0."""
        text = keys.signed_text(1, known.GROUP, known.ID, known.KEY_SERIAL, known.PUBLIC_KEY)
        self.assertEqual(text, f"agent-grange key v1\ndefault\ndjp3\n1\n{known.PUBLIC_KEY}\n".encode())

    @needs_openssl
    def test_an_entry_signed_for_release_1_1_0_verifies_as_a_lead_agents(self):
        entry = parse_key_entry({"signed": {"format_version": 1, "group": known.GROUP, "lead_agent": known.ID,
                                            "key_serial": known.KEY_SERIAL, "public_key": known.PUBLIC_KEY},
                                 "sig": known.SIG})
        self.assertTrue(entry.verified_by(known.SUPERUSER_PUBLIC_KEY))
        self.assertEqual(entry.lead_agent, "djp3")


class ReadOnlyKeyEntryTextTest(unittest.TestCase):
    """R4.24: the five lines of R4.10 with a first line of its own."""
    READ_ONLY = keys.READ_ONLY_AGENT

    def test_the_two_kinds_of_agent_a_key_entry_is_signed_for(self):
        """R4.11, R4.24: each is written as the name its id has in an entry."""
        self.assertEqual((keys.LEAD_AGENT, keys.READ_ONLY_AGENT), ("lead_agent", "read_only_agent"))
        self.assertEqual(keys.AGENT_KINDS, ("lead_agent", "read_only_agent"))

    def test_five_lines_with_a_first_line_of_its_own(self):
        text = keys.signed_text(1, "default", "alice-frolic", 1, "ml-dsa-44:AAAA", self.READ_ONLY)
        self.assertEqual(text, b"agent-grange read-only key v1\ndefault\nalice-frolic\n1\nml-dsa-44:AAAA\n")
        self.assertEqual(text.count(b"\n"), 5)

    def test_after_the_first_line_it_is_the_text_of_r4_10(self):
        """The group, the id, the serial, and the key, each written as R4.10
        writes it; and with no kind given the text is a lead agent's."""
        key = ENTRY["signed"]["public_key"]
        for group, agent, serial in (("default", "alice-frolic", 1), ("staging", "alice-grange-viz", 20261227),
                                     ("a", "7", 9007199254740991)):
            reader = keys.signed_text(1, group, agent, serial, key, self.READ_ONLY).split(b"\n")
            lead = keys.signed_text(1, group, agent, serial, key, keys.LEAD_AGENT).split(b"\n")
            self.assertEqual((reader[0], lead[0]), (b"agent-grange read-only key v1", b"agent-grange key v1"))
            self.assertEqual(reader[1:], lead[1:])
            self.assertEqual(reader[1:], [group.encode(), agent.encode(), str(serial).encode(), key.encode(), b""])
            self.assertEqual(keys.signed_text(1, group, agent, serial, key), b"\n".join(lead))

    def test_the_text_r4_24_prints_is_1816_bytes(self):
        """R4.24: the entry of 4.4 for `alice-frolic`, serial 1, with the
        same key: 13 bytes more than the 1803 of a lead agent's (R4.10)."""
        key = ENTRY["signed"]["public_key"]
        text = keys.signed_text(1, "default", "alice-frolic", 1, key, self.READ_ONLY)
        self.assertEqual(text.decode(), "agent-grange read-only key v1\ndefault\nalice-frolic\n1\n" + key + "\n")
        self.assertEqual(len(text), 1816)
        self.assertEqual(len(text) - len(entry_text(ENTRY)), 13)

    def test_each_field_changes_the_text(self):
        base = keys.signed_text(1, "default", "alice-frolic", 1, "k", self.READ_ONLY)
        for other in (keys.signed_text(1, "staging", "alice-frolic", 1, "k", self.READ_ONLY),
                      keys.signed_text(1, "default", "alice-grange-viz", 1, "k", self.READ_ONLY),
                      keys.signed_text(1, "default", "alice-frolic", 2, "k", self.READ_ONLY),
                      keys.signed_text(1, "default", "alice-frolic", 1, "j", self.READ_ONLY),
                      keys.signed_text(1, "default", "alice-frolic", 1, "k", keys.LEAD_AGENT),
                      keys.signed_text(1, "default", "alice-frolic", 1, "k")):
            self.assertNotEqual(other, base)

    def test_no_text_of_one_kind_is_a_text_of_another(self):
        """R4.24, R4.23: an entry and a removal, of a lead agent and of a
        read-only agent, have four first lines, and a statement a fifth. So
        the signature of one is the signature of none of the others, whatever
        the group, the id, and the serial are."""
        first = [text.split(b"\n")[0] for text in (
            keys.signed_text(1, "g", "a", 1, "k"), keys.signed_text(1, "g", "a", 1, "k", self.READ_ONLY),
            keys.removal_text(1, "g", "a", 1), keys.removal_text(1, "g", "a", 1, self.READ_ONLY),
            keys.statement_text(1, "g", "a", 1, 1, 1, []))]
        self.assertEqual(first, [b"agent-grange key v1", b"agent-grange read-only key v1",
                                 b"agent-grange key removal v1", b"agent-grange read-only key removal v1",
                                 b"agent-grange statement v1"])
        self.assertEqual(len(set(first)), 5)
        self.assertFalse(any(line.endswith(b" ") or b"\n" in line for line in first))

    @needs_openssl
    def test_a_signature_over_the_text_of_one_kind_checks_over_no_other(self):
        """R4.24: nobody can turn a key that was signed for reading into one
        that puts agents on a board."""
        boss, key = Signer(), ENTRY["signed"]["public_key"]
        public = keys.key_bytes(boss.public)
        as_reader = keys.signed_text(1, "default", "alice-frolic", 1, key, self.READ_ONLY)
        as_lead = keys.signed_text(1, "default", "alice-frolic", 1, key)
        for signed, other in ((as_reader, as_lead), (as_lead, as_reader)):
            sig = keys.sig_bytes(boss.sign(signed))
            self.assertTrue(keys.verify(public, sig, signed))
            self.assertFalse(keys.verify(public, sig, other))


class StatementTextTest(unittest.TestCase):
    """R4.15: six lines, then one for each agent, each ended by a line feed."""

    def test_the_first_six_lines(self):
        text = keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [])
        self.assertEqual(text, b"agent-grange statement v1\ndefault\nalice-web\n1\n12\n1798034700000\n")

    def test_one_line_for_each_agent_in_the_order_of_the_list(self):
        one, two = ("alice", "acme-web-pr-98 fix tests", "busy"), ("alice", "acme-web-pr-102 review", "waiting")
        lines = keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [one, two]).decode().split("\n")
        self.assertEqual(lines[6:], ["YWxpY2U= YWNtZS13ZWItcHItOTggZml4IHRlc3Rz YnVzeQ==",
                                     "YWxpY2U= YWNtZS13ZWItcHItMTAyIHJldmlldw== d2FpdGluZw==", ""])
        swapped = keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [two, one]).decode().split("\n")
        self.assertEqual(swapped[6:8], [lines[7], lines[6]])

    def test_the_three_fields_are_in_base64_with_one_space_between_them(self):
        """Base64 as R4.11 writes it: the standard alphabet, with padding."""
        agent = (">>>", "acme-web-pr-98 \u00e9t\u00e9 \U0001F600", "???")
        line = keys.statement_text(1, "g", "l", 1, 1, 1, [agent]).decode().split("\n")[6]
        parts = line.split(" ")
        self.assertEqual(len(parts), 3)
        self.assertEqual(tuple(base64.b64decode(p, validate=True).decode("utf-8") for p in parts), agent)
        self.assertEqual(parts, [base64.b64encode(field.encode("utf-8")).decode("ascii") for field in agent])
        self.assertEqual((parts[0], parts[2]), ("Pj4+", "Pz8/"))          # the standard alphabet, not the URL one
        padded = keys.statement_text(1, "g", "l", 1, 1, 1, [("a", "ab", "abc")]).decode().split("\n")[6]
        self.assertEqual(padded, "YQ== YWI= YWJj")

    def test_the_numbers_are_written_in_decimal_digits(self):
        for n in (1, 10, 1798034700000, 9007199254740991):
            lines = keys.statement_text(1, "g", "l", n, n, n, []).decode().split("\n")
            self.assertEqual(lines[3:], [str(n), str(n), str(n), ""])

    def test_one_agent_cannot_pass_for_two(self):
        """The three may hold any character, a line feed included."""
        two = keys.statement_text(1, "g", "l", 1, 1, 1, [("alice", "a", "busy"), ("alice", "b", "idle")])
        for name in ("a busy\nalice b", "a\nb", "YQ== YnVzeQ==\nYWxpY2U= Yg=="):
            one = keys.statement_text(1, "g", "l", 1, 1, 1, [("alice", name, "idle")])
            self.assertEqual(one.count(b"\n"), 7, name)
            self.assertEqual(two.count(b"\n"), 8)
            self.assertNotEqual(one, two)

    def test_no_two_lists_give_one_text(self):
        lists = ([], [("", "", "")], [("", "", ""), ("", "", "")], [("a", "", "")], [("", "a", "")], [("", "", "a")],
                 [("a", "b", "c")], [("a b", "c", "")], [("a", "b c", "")], [("ab", "c", "")], [("a", "bc", "")],
                 [("a", "b", "c"), ("a", "b", "c")], [("a", "b", "c"), ("c", "b", "a")],
                 [("c", "b", "a"), ("a", "b", "c")], [("a", "b", "c\n")], [("a", "b", "C")], [("a", "b", "c ")])
        texts = {keys.statement_text(1, "g", "l", 1, 1, 1, agents) for agents in lists}
        self.assertEqual(len(texts), len(lists))

    def test_each_field_changes_the_text(self):
        base = keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [("alice", "a", "busy")])
        for other in (keys.statement_text(1, "staging", "alice-web", 1, 12, 1798034700000, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "bob-docs", 1, 12, 1798034700000, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 2, 12, 1798034700000, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 1, 13, 1798034700000, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700001, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 12, 1, 1798034700000, [("alice", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [("bob", "a", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [("alice", "b", "busy")]),
                      keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [("alice", "a", "idle")]),
                      keys.statement_text(1, "default", "alice-web", 1, 12, 1798034700000, [])):
            self.assertNotEqual(other, base)

    def test_a_statement_and_a_key_entry_never_share_a_text(self):
        """Their first lines differ, so a signature over one is none over the other."""
        self.assertNotEqual(keys.statement_text(1, "g", "l", 1, 1, 1, []).split(b"\n")[0],
                            keys.signed_text(1, "g", "l", 1, "k").split(b"\n")[0])


class TheExampleTest(unittest.TestCase):
    """`statement_example.json`: the key entry of 4.4 and the statement of 4.5,
    whole, exactly as written."""

    def test_the_fields_are_the_ones_the_requirements_show(self):
        self.assertEqual({k: v for k, v in ENTRY["signed"].items() if k != "public_key"},
                         {"format_version": 1, "group": "default", "lead_agent": "alice-web", "key_serial": 1})
        self.assertEqual(list(ENTRY["signed"]), ["format_version", "group", "lead_agent", "key_serial", "public_key"])
        self.assertEqual(list(ENTRY), ["signed", "sig"])
        self.assertEqual(STATEMENT["signed"], {
            "format_version": 1, "group": "default", "lead_agent": "alice-web", "key_serial": 1,
            "statement_serial": 12, "expires_at": 1798034700000,
            "agents": [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"},
                       {"github_account": "alice", "agent_name": "acme-web-pr-102 review", "state": "waiting"}]})
        self.assertEqual(list(STATEMENT["signed"]), ["format_version", "group", "lead_agent", "key_serial",
                                                     "statement_serial", "expires_at", "agents"])
        self.assertEqual(list(STATEMENT), ["signed", "sig"])

    def test_the_time_the_statement_expires_at(self):
        """4.5: 1798034700000 is 14:05:00 UTC on 2026-12-23."""
        when = datetime.datetime.fromtimestamp(STATEMENT["signed"]["expires_at"] / 1000, tz=datetime.timezone.utc)
        self.assertEqual(when, datetime.datetime(2026, 12, 23, 14, 5, 0, tzinfo=datetime.timezone.utc))

    def test_the_sizes_4_4_gives_for_the_entry(self):
        """As compact JSON it is 5104 bytes, and its signed text 1803."""
        self.assertEqual(len(compact(ENTRY)), 5104)
        self.assertEqual(len(entry_text(ENTRY)), 1803)

    def test_the_sizes_4_5_gives_for_the_statement(self):
        """As compact JSON 3551 bytes, of which the signature is 3228; with ten
        agents 4214, and with none 3387; its signed text is 169 bytes."""
        self.assertEqual((len(compact(STATEMENT)), len(STATEMENT["sig"])), (3551, 3228))
        self.assertEqual((len(TEN_AGENTS["signed"]["agents"]), len(compact(TEN_AGENTS))), (10, 4214))
        self.assertEqual((NO_AGENTS["signed"]["agents"], len(compact(NO_AGENTS))), ([], 3387))
        self.assertEqual(len(statement_text(STATEMENT)), 169)

    def test_the_entrys_signed_text_is_what_the_code_builds_from_the_fields(self):
        """R4.10."""
        want = "agent-grange key v1\ndefault\nalice-web\n1\n" + ENTRY["signed"]["public_key"] + "\n"
        self.assertEqual(EXAMPLE["key_entry_signed_text"], want)
        self.assertEqual(entry_text(ENTRY), want.encode("utf-8"))
        self.assertEqual(parse_key_entry(ENTRY).signed_text(), want.encode("utf-8"))

    def test_the_statements_signed_text_is_what_the_code_builds_from_the_fields(self):
        """R4.15, with the text as the requirements print it."""
        self.assertEqual(EXAMPLE["statement_signed_text"], STATEMENT_TEXT)
        self.assertEqual(statement_text(STATEMENT), STATEMENT_TEXT.encode("utf-8"))
        self.assertEqual(parse_statement(STATEMENT).signed_text(), STATEMENT_TEXT.encode("utf-8"))

    def test_the_text_is_built_from_the_fields_and_not_from_the_json_as_it_arrived(self):
        """R4.10, R4.15: the order of the fields and the spacing do not matter."""
        for original, parse in ((ENTRY, parse_key_entry), (STATEMENT, parse_statement)):
            shuffled = {"sig": original["sig"], "signed": dict(reversed(list(original["signed"].items())))}
            again = parse(json.loads(json.dumps(shuffled, indent=4)))
            self.assertEqual(again, parse(original))
            self.assertEqual(again.signed_text(), parse(original).signed_text())

    def test_the_super_users_key_hash(self):
        self.assertEqual(keys.key_hash(SUPERUSER), SUPERUSER_HASH)

    @unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
    def test_the_requirements_show_this_example(self):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        for shown in (ENTRY["signed"]["public_key"][:34] + "…", ENTRY["sig"][:24] + "…",
                      STATEMENT["sig"][:24] + "…", SUPERUSER_HASH):
            self.assertIn(shown, text)
        indented = "".join("  " + line + "\n" for line in STATEMENT_TEXT.splitlines())
        self.assertIn(indented, text)

    @needs_openssl
    def test_both_signatures_verify(self):
        """R4.12: the entry against the super user key in the file. R4.17: the
        statement against the entry's key."""
        superuser, lead = keys.key_bytes(SUPERUSER), keys.key_bytes(ENTRY["signed"]["public_key"])
        self.assertTrue(keys.verify(superuser, keys.sig_bytes(ENTRY["sig"]), entry_text(ENTRY)))
        self.assertTrue(keys.verify(lead, keys.sig_bytes(STATEMENT["sig"]), statement_text(STATEMENT)))
        entry = parse_key_entry(ENTRY)
        self.assertTrue(entry.verified_by(SUPERUSER))
        self.assertTrue(parse_statement(STATEMENT).verified_by(entry))

    @needs_openssl
    def test_the_statements_with_ten_agents_and_with_none_verify_too(self):
        entry = parse_key_entry(ENTRY)
        for statement in (TEN_AGENTS, NO_AGENTS):
            self.assertTrue(parse_statement(statement).verified_by(entry))
            self.assertTrue(keys.verify(keys.key_bytes(entry.public_key), keys.sig_bytes(statement["sig"]),
                                        statement_text(statement)))

    @needs_openssl
    def test_each_change_to_the_entry_that_r4_12_names_fails(self):
        """Change `alice-web` to `bob-docs`, its serial to 2, or one character of its key."""
        key = ENTRY["signed"]["public_key"]
        one_character = other_character(key, 400)
        self.assertEqual(sum(a != b for a, b in zip(key, one_character)), 1)
        self.assertIsNotNone(keys.key_bytes(one_character))                # still written as a key
        superuser, sig = keys.key_bytes(SUPERUSER), keys.sig_bytes(ENTRY["sig"])
        for other in (changed(ENTRY, lead_agent="bob-docs"), changed(ENTRY, key_serial=2),
                      changed(ENTRY, public_key=one_character),
                      changed(ENTRY, group="staging"), changed(ENTRY, key_serial=11)):
            self.assertFalse(keys.verify(superuser, sig, entry_text(other)), other["signed"])
            self.assertFalse(parse_key_entry(other).verified_by(SUPERUSER), other["signed"])
        self.assertTrue(keys.verify(superuser, sig, entry_text(ENTRY)))

    @needs_openssl
    def test_the_entry_of_4_4_is_a_lead_agents_and_does_not_verify_as_a_read_only_agents(self):
        """R4.24: a lead agent's entry cannot be passed off as a read-only
        agent's. With `read_only_agent` where it has `lead_agent` the entry
        is well formed, and its signature is over another text."""
        renamed = copy.deepcopy(ENTRY)
        renamed["signed"] = {("read_only_agent" if name == "lead_agent" else name): value
                             for name, value in ENTRY["signed"].items()}
        entry = parse_key_entry(renamed)
        self.assertEqual((entry.kind, entry.agent_id), (keys.READ_ONLY_AGENT, "alice-web"))
        self.assertEqual(entry.signed_text().split(b"\n")[0], b"agent-grange read-only key v1")
        self.assertEqual(entry.signed_text().split(b"\n")[1:], entry_text(ENTRY).split(b"\n")[1:])
        self.assertFalse(entry.verified_by(SUPERUSER))
        self.assertTrue(parse_key_entry(ENTRY).verified_by(SUPERUSER))

    @needs_openssl
    def test_each_change_to_the_statement_that_r4_17_names_fails(self):
        """Change `busy` to `idle`, `alice` to `bob`, `alice-web` to `bob-docs`,
        `default` to `staging`, or 12 to 13, or leave out the second agent."""
        first_only = copy.deepcopy(STATEMENT)
        del first_only["signed"]["agents"][1]
        both_bob = with_agent(with_agent(STATEMENT, 0, github_account="bob"), 1, github_account="bob")
        changes = (with_agent(STATEMENT, 0, state="idle"), with_agent(STATEMENT, 0, github_account="bob"),
                   with_agent(STATEMENT, 1, github_account="bob"), both_bob,
                   changed(STATEMENT, lead_agent="bob-docs"), changed(STATEMENT, group="staging"),
                   changed(STATEMENT, statement_serial=13), first_only)
        self.assertEqual(len({statement_text(c) for c in changes}), len(changes))
        lead, sig = keys.key_bytes(ENTRY["signed"]["public_key"]), keys.sig_bytes(STATEMENT["sig"])
        entry = parse_key_entry(ENTRY)
        for other in changes:
            self.assertFalse(keys.verify(lead, sig, statement_text(other)), other["signed"])
            self.assertFalse(parse_statement(other).verified_by(entry), other["signed"])
        self.assertTrue(keys.verify(lead, sig, statement_text(STATEMENT)))

    @needs_openssl
    def test_other_changes_to_the_statement_fail_as_well(self):
        """Everything in `signed` is under the signature (4.5)."""
        swapped = copy.deepcopy(STATEMENT)
        swapped["signed"]["agents"].reverse()
        twice = copy.deepcopy(STATEMENT)
        twice["signed"]["agents"].append(twice["signed"]["agents"][0])
        lead, sig = keys.key_bytes(ENTRY["signed"]["public_key"]), keys.sig_bytes(STATEMENT["sig"])
        for other in (changed(STATEMENT, expires_at=1798034700001), changed(STATEMENT, expires_at=1798121100000),
                      changed(STATEMENT, key_serial=2), with_agent(STATEMENT, 1, agent_name="acme-web-pr-103 review"),
                      with_agent(STATEMENT, 0, state="busy "), swapped, twice):
            self.assertFalse(keys.verify(lead, sig, statement_text(other)), other["signed"])

    @needs_openssl
    def test_one_signature_does_not_serve_for_the_other(self):
        superuser, lead = keys.key_bytes(SUPERUSER), keys.key_bytes(ENTRY["signed"]["public_key"])
        self.assertFalse(keys.verify(lead, keys.sig_bytes(ENTRY["sig"]), entry_text(ENTRY)))
        self.assertFalse(keys.verify(superuser, keys.sig_bytes(STATEMENT["sig"]), statement_text(STATEMENT)))
        self.assertFalse(keys.verify(lead, keys.sig_bytes(NO_AGENTS["sig"]), statement_text(STATEMENT)))
        self.assertFalse(keys.verify(lead, keys.sig_bytes(STATEMENT["sig"]), statement_text(TEN_AGENTS)))


@needs_openssl
class VerifyTest(unittest.TestCase):
    """The check of one ML-DSA-44 signature (R4.10, R4.12, R4.17, R9.18)."""

    def test_a_signature_made_for_a_test_checks_and_a_changed_text_does_not(self):
        """R4.10: ML-DSA-44 over the text itself, with an empty context
        string, which is what OpenSSL does when it is asked for nothing else."""
        signer, other = Signer(), Signer()
        text = keys.signed_text(1, "default", "alice-web", 1, other.public)
        sig = keys.sig_bytes(signer.sign(text))
        self.assertIsNotNone(sig)
        self.assertTrue(keys.verify(keys.key_bytes(signer.public), sig, text))
        self.assertFalse(keys.verify(keys.key_bytes(other.public), sig, text))
        for changed_text in (text + b"\n", text[:-1], text.replace(b"alice-web", b"bob-docs"), b"", text.upper()):
            self.assertFalse(keys.verify(keys.key_bytes(signer.public), sig, changed_text))

    def test_a_changed_signature_does_not_check(self):
        signer = Signer()
        text = b"agent-grange statement v1\ndefault\nalice-web\n1\n1\n1798034700000\n"
        sig = bytearray(keys.sig_bytes(signer.sign(text)))
        self.assertTrue(keys.verify(keys.key_bytes(signer.public), bytes(sig), text))
        sig[100] ^= 1
        self.assertFalse(keys.verify(keys.key_bytes(signer.public), bytes(sig), text))

    def test_a_key_or_signature_of_the_wrong_length_is_false_not_an_error(self):
        key, sig = keys.key_bytes(SUPERUSER), keys.sig_bytes(ENTRY["sig"])
        text = entry_text(ENTRY)
        self.assertTrue(keys.verify(key, sig, text))
        for k, s in ((key[:-1], sig), (key, sig[:-1]), (b"", b""), (key, sig + b"\0"), (key + b"\0", sig), (sig, key)):
            self.assertFalse(keys.verify(k, s, text))
        self.assertFalse(keys.verify(bytes(1312), sig, text))
        self.assertFalse(keys.verify(key, bytes(2420), text))
        self.assertTrue(keys.verify(key, sig, text))                 # and the library carries on

    def test_many_checks_one_after_another(self):
        key, sig, text = keys.key_bytes(SUPERUSER), keys.sig_bytes(ENTRY["sig"]), entry_text(ENTRY)
        for i in range(50):
            self.assertEqual(keys.verify(key, sig, text + (b"" if i % 2 else b"x")), bool(i % 2))


class SelfTest(unittest.TestCase):
    """R8.2: one signature whose answer is known, checked at start."""

    @needs_openssl
    def test_it_passes_where_the_library_checks_ml_dsa_44(self):
        keys.self_test()

    def test_it_fails_when_the_library_says_no_to_the_known_signature(self):
        with mock.patch.object(keys, "verify", return_value=False):
            with self.assertRaises(keys.NoOpenSSL):
                keys.self_test()

    def test_it_fails_when_the_library_says_yes_to_everything(self):
        with mock.patch.object(keys, "verify", return_value=True):
            with self.assertRaises(keys.NoOpenSSL):
                keys.self_test()

    def test_it_fails_when_there_is_no_library(self):
        with mock.patch.object(keys, "openssl", side_effect=keys.NoOpenSSL("no OpenSSL 3 library")):
            with self.assertRaises(keys.NoOpenSSL):
                keys.self_test()

    def test_the_known_signature_is_written_as_a_key_entry_is(self):
        self.assertEqual((len(keys.key_bytes(known.SUPERUSER_PUBLIC_KEY)), len(keys.key_bytes(known.PUBLIC_KEY)),
                          len(keys.sig_bytes(known.SIG))), (1312, 1312, 2420))


if __name__ == "__main__":
    unittest.main()
