"""Keys, key entries, and the check of a signature (4.4, R5.34, R8.2)."""
import copy
import dataclasses
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

import grange
from grange import keys, known
from grange.config import EX_CONFIG, Config, ConfigError, check_signatures
from grange.model import ValidationError, encode_json, parse_gossip, parse_key_entry, parse_record

from keysupport import EXAMPLE, Signer, needs_openssl
from test_model import message_json, record_json

CHECK = Path(grange.__file__).resolve().parent.parent / "check_config.py"
REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image
ENTRY = EXAMPLE["entry"]
SUPERUSER = EXAMPLE["superuser_public_key"]
replace = dataclasses.replace


def changed(path, value):
    """The example entry with one field replaced."""
    entry = copy.deepcopy(ENTRY)
    target = entry
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return entry


class FormatTest(unittest.TestCase):
    def test_the_lengths_the_requirements_give(self):
        """R4.11 and section 7: every number in them, from the example itself."""
        key, sig = ENTRY["signed"]["public_key"], ENTRY["sig"]
        self.assertEqual((len(keys.key_bytes(key)), len(keys.sig_bytes(sig))), (1312, 2420))
        self.assertEqual((len(key) - len("ml-dsa-44:"), len(sig), len(SUPERUSER)), (1752, 3228, 1762))
        self.assertEqual(len(encode_json(ENTRY)), 5095)
        self.assertEqual(len(parse_key_entry(ENTRY).signed_text()), 1798)

    def test_the_names_of_the_signed_fields(self):
        """4.4: these five, in this order as grange writes them, and `sig` beside them."""
        self.assertEqual(list(parse_key_entry(ENTRY).to_json()["signed"]),
                         ["format_version", "group", "grange", "key_serial", "public_key"])
        self.assertEqual(list(parse_key_entry(ENTRY).to_json()), ["signed", "sig"])

    def test_the_signed_text_is_five_lines_built_from_the_fields(self):
        """R4.10."""
        text = parse_key_entry(ENTRY).signed_text().decode()
        self.assertEqual(text, "agent-grange key v1\ndefault\ndjp3\n1\n" + ENTRY["signed"]["public_key"] + "\n")
        shuffled = {"sig": ENTRY["sig"], "signed": dict(reversed(list(ENTRY["signed"].items())))}
        self.assertEqual(parse_key_entry(json.loads(json.dumps(shuffled, indent=4))), parse_key_entry(ENTRY))

    def test_the_serial_is_written_in_decimal_digits(self):
        """R4.10: no sign, no leading zero, whatever its size."""
        for serial in (1, 2, 10, 20261222, 9007199254740991):
            lines = keys.signed_text(1, "default", "djp3", serial, "k").decode().split("\n")
            self.assertEqual(lines, ["agent-grange key v1", "default", "djp3", str(serial), "k", ""])

    def test_no_other_fields_give_the_same_text(self):
        """R4.10: a group may hold a line feed, and the three lines after it may not."""
        texts = {keys.signed_text(1, group, grange, serial, "k")
                 for group in ("a", "a\nb", "a\nb\n1", "") for grange in ("b", "1") for serial in (1, 11)}
        self.assertEqual(len(texts), 16)

    def test_a_key_or_a_signature_has_one_spelling(self):
        key, sig = ENTRY["signed"]["public_key"], ENTRY["sig"]
        self.assertTrue(key.endswith("==") and sig.endswith("="))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        loose = key[:-3] + alphabet[alphabet.index(key[-3]) + 1] + "=="     # the same bytes, spelled otherwise
        for bad in (loose, key[:-1], key + "=", key.replace("ml-dsa-44:", "ed25519:"), key.upper(),
                    key[len("ml-dsa-44:"):], "ml-dsa-44:", "", None, 7, key.encode(), key[:-2] + "\n\n"):
            self.assertIsNone(keys.key_bytes(bad), repr(bad)[:40])
        for bad in (sig[:-1], sig + "A", sig[:-4], "", None, [sig], "é" * 3228):
            self.assertIsNone(keys.sig_bytes(bad), repr(bad)[:40])

    def test_the_hash_of_a_key(self):
        """R5.34: sha256: and 64 hexadecimal digits, of the key's bytes."""
        self.assertEqual(keys.key_hash(SUPERUSER), EXAMPLE["superuser_public_key_hash"])
        self.assertTrue(keys.is_key_hash(EXAMPLE["superuser_public_key_hash"]))
        for bad in ("sha256:" + "a" * 63, "sha256:" + "A" * 64, "sha256:" + "a" * 64 + "\n", "a" * 64, None, 5):
            self.assertFalse(keys.is_key_hash(bad), bad)

    def test_the_known_signature_in_the_image_is_the_example(self):
        self.assertEqual((known.SUPERUSER_PUBLIC_KEY, known.PUBLIC_KEY, known.SIG, known.GROUP, known.GRANGE,
                          known.KEY_SERIAL),
                         (SUPERUSER, ENTRY["signed"]["public_key"], ENTRY["sig"], "default", "djp3", 1))

    @unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
    def test_the_requirements_show_this_example(self):
        text = REQUIREMENTS.read_text()
        for shown in (ENTRY["signed"]["public_key"][:34] + "…", ENTRY["sig"][:24] + "…", SUPERUSER[:34] + "…",
                      EXAMPLE["superuser_public_key_hash"]):
            self.assertIn(shown, text)


class WellFormedTest(unittest.TestCase):
    def test_each_way_of_not_being_an_entry_is_400(self):
        """R4.11. A refusal repeats neither long string."""
        key, sig = ENTRY["signed"]["public_key"], ENTRY["sig"]
        without = {name: {k: v for k, v in ENTRY["signed"].items() if k != name} for name in ENTRY["signed"]}
        self.assertEqual(len(without), 5)
        cases = [None, [], "x", {}, {"sig": sig}, {"signed": ENTRY["signed"]}, changed(["signed"], [])]
        cases += [{"signed": part, "sig": sig} for part in without.values()]
        cases += [changed(["signed", "format_version"], v) for v in (0, 2, "1", True, 1.0, None)]
        cases += [changed(["signed", "group"], g) for g in (None, 7, "g\udc80", "x" * 257)]
        cases += [changed(["signed", "grange"], g) for g in ("Djp3", "", "djp3\n", None, "d" * 57)]
        cases += [changed(["signed", "key_serial"], n) for n in (0, -1, "1", True, 1.0, 1.5, None, [1],
                                                                  9007199254740992, 1 << 63, 10 ** 30)]
        cases += [changed(["signed", "public_key"], k) for k in (key[:-1], key + "A",
                                                                  key.replace("ml-dsa-44", "ed25519"),
                                                                  None, 5, "x" * 1762)]
        # the names this form had before it was released are not this form
        cases += [{"signed": {"v": 1, "group": "default", "grange": "djp3", "serial": 1, "key": key}, "sig": sig}]
        cases += [changed(["sig"], s) for s in (sig[:-1], sig + "=", "", None, key)]
        for case in cases:
            with self.assertRaises(ValidationError) as cm:
                parse_key_entry(case)
            self.assertEqual(cm.exception.status, 400, str(case)[:60])
            self.assertLess(len(cm.exception.message), 200)

    def test_any_other_field_is_dropped(self):
        entry = changed(["signed", "issued"], "2026-12-17")
        entry["signed"]["serial"] = 99
        entry["note"] = "x"
        self.assertEqual(parse_key_entry(entry).to_json(), ENTRY)

    def test_the_serials_an_entry_may_have(self):
        """R4.11: 1 to 9007199254740991."""
        for serial in (1, 2, 20261222, 9007199254740991):
            self.assertEqual(parse_key_entry(changed(["signed", "key_serial"], serial)).key_serial, serial)

    def test_an_entry_in_a_record_is_for_that_record(self):
        """R4.13."""
        rec = parse_record(record_json(grange="djp3", key=ENTRY))
        self.assertEqual(rec.key, parse_key_entry(ENTRY))
        self.assertEqual(parse_record(rec.to_json()), rec)
        self.assertIsNone(parse_record(record_json(key=None)).key)
        for record in (record_json(grange="alice", key=ENTRY), record_json(grange="djp3", group="other", key=ENTRY),
                       record_json(grange="djp3", key={}), {k: v for k, v in record_json().items() if k != "key"}):
            with self.assertRaises(ValidationError) as cm:
                parse_record(record)
            self.assertEqual(cm.exception.status, 400)

    def test_the_hash_in_a_message(self):
        """R5.34: null or a hash, and it must be there."""
        same = EXAMPLE["superuser_public_key_hash"]
        self.assertIsNone(parse_gossip(message_json("djp3", records=[])).superuser_hash)
        with_one = parse_gossip({**message_json("djp3", records=[]), "superuser_public_key_hash": same})
        self.assertEqual(with_one.to_json()["superuser_public_key_hash"], same)
        missing = {k: v for k, v in message_json("djp3", records=[]).items() if k != "superuser_public_key_hash"}
        for body in (missing, {**missing, "superuser_public_key_hash": same.upper()},
                     {**missing, "superuser_public_key_hash": ""}, {**missing, "superuser_public_key_hash": 0}):
            with self.assertRaises(ValidationError) as cm:
                parse_gossip(body)
            self.assertEqual(cm.exception.status, 400)


@needs_openssl
class VerifiedTest(unittest.TestCase):
    def test_the_example_verifies_and_a_changed_one_does_not(self):
        """R4.12, with the example of 4.4 as it is written."""
        self.assertTrue(parse_key_entry(ENTRY).verified_by(SUPERUSER))
        for other in (changed(["signed", "grange"], "bob"), changed(["signed", "group"], "other"),
                      changed(["signed", "key_serial"], 2), changed(["signed", "key_serial"], 11),
                      changed(["signed", "public_key"], Signer().public), changed(["sig"], Signer().sign(b"x"))):
            self.assertFalse(parse_key_entry(other).verified_by(SUPERUSER))
        self.assertFalse(parse_key_entry(ENTRY).verified_by(Signer().public))

    def test_with_no_super_user_key_nothing_is_verified(self):
        self.assertFalse(parse_key_entry(ENTRY).verified_by(""))

    def test_a_signer_made_for_a_test(self):
        boss = Signer()
        entry = boss.entry("alice")
        self.assertEqual(parse_key_entry(entry.to_json()), entry)
        self.assertTrue(entry.verified_by(boss.public))
        self.assertEqual((entry.key_serial, boss.entry("alice", key_serial=7).key_serial), (1, 7))
        for moved in (replace(entry, grange="bob"), replace(entry, key_serial=2), replace(entry, group="other")):
            self.assertFalse(moved.verified_by(boss.public))

    def test_a_key_or_signature_of_the_wrong_length_is_false_not_an_error(self):
        key, sig = keys.key_bytes(SUPERUSER), keys.sig_bytes(ENTRY["sig"])
        text = parse_key_entry(ENTRY).signed_text()
        self.assertTrue(keys.verify(key, sig, text))
        for k, s in ((key[:-1], sig), (key, sig[:-1]), (b"", b""), (key, sig + b"\0")):
            self.assertFalse(keys.verify(k, s, text))
        self.assertFalse(keys.verify(bytes(1312), sig, text))
        self.assertTrue(keys.verify(key, sig, text))                 # and the library carries on


class ConfigTest(unittest.TestCase):
    def test_the_key_from_the_environment(self):
        cfg = Config.from_env({"GRANGE_ID": "djp3", "GRANGE_SUPERUSER_PUBLIC_KEY": f"  {SUPERUSER}\n"})
        self.assertEqual((cfg.superuser_key, cfg.superuser_hash), (SUPERUSER, EXAMPLE["superuser_public_key_hash"]))
        none = Config.from_env({"GRANGE_ID": "djp3", "GRANGE_SUPERUSER_PUBLIC_KEY": ""})
        self.assertEqual((none.superuser_key, none.superuser_hash), ("", None))
        self.assertIsNone(Config(grange_id="djp3").superuser_hash)

    def test_a_value_that_is_not_a_key_is_refused_without_being_repeated(self):
        for value in (SUPERUSER[:-1], SUPERUSER.replace("ml-dsa-44", "ed25519"), "yes", ENTRY["sig"]):
            with self.assertRaises(ConfigError) as cm:
                Config.from_env({"GRANGE_ID": "djp3", "GRANGE_SUPERUSER_PUBLIC_KEY": value})
            self.assertIn("GRANGE_SUPERUSER_PUBLIC_KEY", str(cm.exception))
            self.assertNotIn(value[:40], str(cm.exception))
            self.assertLess(len(str(cm.exception)), 200)

    @needs_openssl
    def test_a_grange_with_a_key_checks_a_known_signature_at_start(self):
        """R8.2."""
        check_signatures(Config(grange_id="djp3", superuser_key=SUPERUSER))
        check_signatures(Config(grange_id="djp3"))

    def test_the_check_script_refuses_a_bad_key(self):
        """R8.1: before the sidecar starts, as a bad GRANGE_ID is."""
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GRANGE_")}
        done = subprocess.run([sys.executable, str(CHECK)], capture_output=True, text=True, timeout=10,
                              env={**clean, "GRANGE_ID": "carol", "GRANGE_SUPERUSER_PUBLIC_KEY": "ml-dsa-44:AAAA"})
        self.assertEqual(done.returncode, EX_CONFIG)
        self.assertIn("REFUSING TO START: GRANGE_SUPERUSER_PUBLIC_KEY is not a key", done.stderr)


if __name__ == "__main__":
    unittest.main()
