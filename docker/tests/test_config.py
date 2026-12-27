"""Configuration (section 7, startup step 2): every key with its default, the
rule for an id, `GRANGE_GROUPS` and what is read when it is empty (R5.39),
the address the port is published on (R8.18), the check of a known signature
at start (R8.2), and the check compose runs before the sidecar starts (R8.1)."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import grange
from grange import config, keys
from grange.config import (EX_CONFIG, Config, ConfigError, check_signatures, is_grange_id, parse_groups,
                           parse_peers, parse_publish_address)

from keysupport import EXAMPLE, needs_openssl

CHECK = Path(grange.__file__).resolve().parent.parent / "check_config.py"

# Two public keys as section 7 writes one: `ml-dsa-44:` and 1312 bytes in base64. Any key will do
# for a super user's here, since configuration looks at how a key is written and no further.
KEY = EXAMPLE["group_superuser_public_key"]
KEY_HASH = EXAMPLE["group_superuser_public_key_hash"]
OTHER_KEY = EXAMPLE["key_entry"]["signed"]["public_key"]

# The rule for GRANGE_ID (section 7): 1 to 56 characters from lowercase letters, digits, and
# hyphens, neither starting nor ending with a hyphen. A group's name follows it too (R5.39).
GOOD_IDS = ("a", "0", "djp3", "alice-web", "a-b", "a--b", "x" * 56, "a" + "-" * 54 + "b")
BAD_IDS = ("-a", "a-", "-", "Djp3", "a_b", "a.b", "a b", "x" * 57, "é", "a\n", "\na", "a/b")

READ_KEYS = ("GRANGE_ID", "GRANGE_PORT", "GRANGE_PUBLISH_ADDRESS", "GRANGE_GOSSIP_PORT", "GRANGE_GROUPS",
             "GRANGE_GROUP", "GRANGE_SUPERUSER_PUBLIC_KEY", "TS_TAG", "GRANGE_PEERS", "HEARTBEAT_SECONDS",
             "EXPIRE_SECONDS", "FORGET_SECONDS", "REPAIR_SECONDS", "DISCOVERY_SECONDS", "FANOUT",
             "CONNECT_TIMEOUT_SECONDS", "EXCHANGE_TIMEOUT_SECONDS", "PORT")


def from_env(**env) -> Config:
    return Config.from_env({"GRANGE_ID": "djp3", **env})


def groups_of(value) -> tuple:
    """What a grange carries with this GRANGE_GROUPS, given as text or as an object to write as JSON."""
    return from_env(GRANGE_GROUPS=value if isinstance(value, str) else json.dumps(value)).groups


class DefaultsTest(unittest.TestCase):
    """Section 7: every key, and the default an empty value means."""

    def test_every_default_of_section_7(self):
        cfg = from_env()
        self.assertEqual(cfg.grange_id, "djp3")
        self.assertEqual((cfg.port, cfg.gossip_port, cfg.ts_tag), (7788, 7789, "tag:grange"))
        self.assertEqual(cfg.publish_address, "127.0.0.1")
        self.assertEqual(cfg.groups, (("default", ""),))
        self.assertEqual(cfg.peers, ())
        self.assertFalse(cfg.plain_mode)
        self.assertEqual((cfg.heartbeat_s, cfg.expire_s, cfg.forget_s), (10.0, 60.0, 600.0))
        self.assertEqual((cfg.repair_s, cfg.discovery_s, cfg.fanout), (3.0, 30.0, 5))
        self.assertEqual((cfg.connect_timeout_s, cfg.exchange_timeout_s), (1.0, 3.0))

    def test_an_empty_value_means_the_default(self):
        env = {key: "" for key in READ_KEYS if key != "GRANGE_ID"}
        self.assertEqual(from_env(**env), from_env())
        self.assertEqual(from_env(**{key: "   " for key in env}), from_env())

    def test_values_are_read(self):
        cfg = Config.from_env({"GRANGE_ID": "alice", "GRANGE_PORT": "8000", "GRANGE_GOSSIP_PORT": "8001",
                               "FANOUT": "2", "HEARTBEAT_SECONDS": "5", "EXPIRE_SECONDS": "90",
                               "FORGET_SECONDS": "900", "REPAIR_SECONDS": "0.5", "DISCOVERY_SECONDS": "12",
                               "CONNECT_TIMEOUT_SECONDS": "0.25", "EXCHANGE_TIMEOUT_SECONDS": "2",
                               "TS_TAG": "tag:grange-test"})
        self.assertEqual((cfg.grange_id, cfg.port, cfg.gossip_port, cfg.fanout), ("alice", 8000, 8001, 2))
        self.assertEqual((cfg.heartbeat_s, cfg.expire_s, cfg.forget_s), (5.0, 90.0, 900.0))
        self.assertEqual((cfg.repair_s, cfg.discovery_s), (0.5, 12.0))
        self.assertEqual((cfg.connect_timeout_s, cfg.exchange_timeout_s, cfg.ts_tag), (0.25, 2.0, "tag:grange-test"))

    def test_spaces_around_a_value_are_not_part_of_it(self):
        cfg = from_env(GRANGE_PORT=" 8000 ", EXPIRE_SECONDS="90\n", GRANGE_GROUP=" staging ")
        self.assertEqual((cfg.port, cfg.expire_s, cfg.group_names), (8000, 90.0, ("staging",)))

    def test_the_address_the_port_is_published_on(self):
        """Section 7, R8.18: `127.0.0.1` unless it is set; another IPv4 address
        of the machine, or `0.0.0.0` for all of them, opens the grange to other
        machines."""
        self.assertEqual(from_env().publish_address, "127.0.0.1")
        for address in ("127.0.0.1", "0.0.0.0", "192.168.1.26", "100.64.0.5", "10.0.0.7"):
            self.assertEqual(from_env(GRANGE_PUBLISH_ADDRESS=address).publish_address, address)
            self.assertEqual(parse_publish_address(address), address)
        for empty in ("", "   "):
            self.assertEqual(from_env(GRANGE_PUBLISH_ADDRESS=empty).publish_address, "127.0.0.1")
        self.assertEqual(from_env(GRANGE_PUBLISH_ADDRESS="0.0.0.0").port, 7788)     # the port is the same port

    def test_a_publish_address_that_is_not_an_ipv4_address_refuses_with_one_line(self):
        """R8.1, R8.18: a name, an IPv6 address, an address with a port or a
        mask on it, or four numbers that are no address."""
        for bad in ("localhost", "grange.example", "::1", "::", "fd7a:115c:a1e0::5", "[::1]", "127.0.0.1:7788",
                    "10.0.0.0/8", "256.1.1.1", "1.2.3", "1.2.3.4.5", "127.0.0.1,10.0.0.7", "0", "all", "*"):
            with self.assertRaises(ConfigError, msg=bad) as cm:
                from_env(GRANGE_PUBLISH_ADDRESS=bad)
            self.assertIn("GRANGE_PUBLISH_ADDRESS", str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))

    def test_a_publish_address_with_a_leading_zero_refuses_too(self):
        """R8.18 asks for an IPv4 address and does not speak of this one in so
        many words. Four numbers with a leading zero are read as octal by
        some programs and as decimal by others, so they name no one address,
        and the check takes them for none."""
        for bad in ("127.0.0.01", "010.0.0.7", "0127.0.0.1", "192.168.01.26"):
            with self.assertRaises(ConfigError, msg=bad) as cm:
                from_env(GRANGE_PUBLISH_ADDRESS=bad)
            self.assertIn("GRANGE_PUBLISH_ADDRESS", str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))
        self.assertEqual(from_env(GRANGE_PUBLISH_ADDRESS="10.0.0.7").publish_address, "10.0.0.7")

    def test_peers_make_plain_mode(self):
        """R6.9: GRANGE_PEERS set means no tailnet."""
        cfg = Config.from_env({"GRANGE_ID": "grange-a",
                               "GRANGE_PEERS": "grange-b:7789, grange-c:7789\ngrange-d:7789"})
        self.assertEqual(cfg.peers, ("grange-b:7789", "grange-c:7789", "grange-d:7789"))
        self.assertTrue(cfg.plain_mode)

    def test_peer_parsing(self):
        self.assertEqual(parse_peers("a:1 a:1 b:2"), ("a:1", "b:2"))
        self.assertEqual(parse_peers("  a:7789 ,, b:7789\n"), ("a:7789", "b:7789"))
        for bad in ("a", "a:", ":80", "a:x", "a:0", "a:70000", "a:-1"):
            with self.assertRaises(ConfigError, msg=bad):
                parse_peers(bad)

    def test_farm_stale_seconds_is_gone(self):
        """Section 7 has no such key since 1.2.0: a lead agent's statement
        expires at the time signed into it (R4.20, R5.9). A value left in an
        old `.env` is not read, whatever it is."""
        self.assertEqual(from_env(FARM_STALE_SECONDS="soon"), from_env())
        self.assertEqual(from_env(FARM_STALE_SECONDS="5"), from_env())
        self.assertFalse(hasattr(from_env(), "farm_stale_s"))


class GrangeIdTest(unittest.TestCase):
    """Section 7 and startup step 2: the rule for GRANGE_ID."""

    def test_missing_refuses(self):
        for env in ({}, {"GRANGE_ID": ""}, {"GRANGE_ID": "   "}):
            with self.assertRaises(ConfigError) as cm:
                Config.from_env(env)
            self.assertIn("GRANGE_ID", str(cm.exception))

    def test_valid_ids(self):
        for gid in GOOD_IDS:
            self.assertEqual(Config.from_env({"GRANGE_ID": gid}).grange_id, gid)
            self.assertTrue(is_grange_id(gid), gid)

    def test_invalid_ids_refuse_with_one_line(self):
        for gid in BAD_IDS:
            self.assertFalse(is_grange_id(gid), gid)
            if gid.strip() != gid:
                continue                    # the grange strips the value; the check script does not (R8.1)
            with self.assertRaises(ConfigError, msg=gid) as cm:
                Config.from_env({"GRANGE_ID": gid})
            self.assertIn("GRANGE_ID", str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))

    def test_the_whole_text_is_held_to_the_rule(self):
        for gid in ("", "djp3\n", "djp3\x1b[2J", "djp3 ", " djp3", "d" * 57):
            self.assertFalse(is_grange_id(gid), repr(gid))


class BadValuesTest(unittest.TestCase):
    """Section 7 and startup step 2: a value its key cannot have stops the start."""

    def test_bad_numbers_refuse(self):
        for key, value in (("GRANGE_PORT", "x"), ("GRANGE_PORT", "0"), ("GRANGE_GOSSIP_PORT", "65536"),
                           ("GRANGE_PORT", "-1"), ("GRANGE_GOSSIP_PORT", "77.5"),
                           ("FANOUT", "0"), ("FANOUT", "2.5"), ("FANOUT", "-3"), ("EXPIRE_SECONDS", "-1"),
                           ("EXPIRE_SECONDS", "0"), ("REPAIR_SECONDS", "nan"), ("HEARTBEAT_SECONDS", "inf"),
                           ("DISCOVERY_SECONDS", "soon"), ("FORGET_SECONDS", "ten"),
                           ("CONNECT_TIMEOUT_SECONDS", "0"), ("EXCHANGE_TIMEOUT_SECONDS", "-0.5")):
            with self.assertRaises(ConfigError, msg=f"{key}={value}") as cm:
                from_env(**{key: value})
            self.assertIn(key, str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))

    def test_the_ends_of_the_port_range_are_ports(self):
        cfg = from_env(GRANGE_PORT="1", GRANGE_GOSSIP_PORT="65535")
        self.assertEqual((cfg.port, cfg.gossip_port), (1, 65535))


class GroupsTest(unittest.TestCase):
    """GRANGE_GROUPS (R5.39, section 7): one JSON object, each name a group
    and each value that group's super user's public key, or null."""

    def test_one_object_of_group_name_to_key_or_null(self):
        cfg = from_env(GRANGE_GROUPS=json.dumps({"default": KEY, "staging": OTHER_KEY, "scratch": None}))
        self.assertEqual(cfg.groups, (("default", KEY), ("staging", OTHER_KEY), ("scratch", "")))
        self.assertEqual(cfg.group_names, ("default", "staging", "scratch"))
        self.assertEqual((cfg.superuser_key("default"), cfg.superuser_key("staging"), cfg.superuser_key("scratch")),
                         (KEY, OTHER_KEY, ""))

    def test_the_groups_keep_the_order_they_are_given_in(self):
        """5.5: `/v1/mesh` lists them in the order GRANGE_GROUPS gives them."""
        self.assertEqual(from_env(GRANGE_GROUPS='{"staging": null, "default": null, "alpha": null}').group_names,
                         ("staging", "default", "alpha"))

    def test_which_groups_a_grange_carries(self):
        cfg = from_env(GRANGE_GROUPS='{"default": null, "staging": null}')
        self.assertTrue(cfg.carries("default") and cfg.carries("staging"))
        for other in ("other", "", "Default", "default ", None, 7, ["default"]):
            self.assertFalse(cfg.carries(other), repr(other))

    def test_the_hash_of_a_groups_key(self):
        """R5.34: what a grange sends for a group, and null where it has no key. The
        hash is the one the requirements give for the example key."""
        cfg = from_env(GRANGE_GROUPS=json.dumps({"default": KEY, "staging": None}))
        self.assertEqual(KEY_HASH, "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478")
        self.assertEqual((cfg.superuser_hash("default"), cfg.superuser_hash("staging")), (KEY_HASH, None))

    def test_spaces_and_line_breaks_inside_the_object_do_not_matter(self):
        self.assertEqual(groups_of('  {\t"default" :null ,"staging":\n null}  '), (("default", ""), ("staging", "")))

    def test_text_that_is_not_json_stops_the_start(self):
        for raw in ("{", "default", "default=null", '{"default": null', '{"default": null} x', "{'default': null}",
                    "'{\"default\": null}'", '{"default": nil}', '{default: null}', '{"default"}'):
            self.refused(raw)

    def test_json_that_is_not_an_object_stops_the_start(self):
        for raw in ('"default"', "7", "null", "true", "[]", '["default"]', '[["default", null]]',
                    '[{"default": null}]', "3.5"):
            self.refused(raw)

    def test_no_group_at_all_stops_the_start(self):
        self.refused("{}")

    def test_more_than_sixteen_groups_stop_the_start(self):
        sixteen = {f"group-{i}": None for i in range(16)}
        self.assertEqual(len(groups_of(sixteen)), 16)
        self.refused(json.dumps({**sixteen, "group-16": None}))
        self.refused(json.dumps({f"group-{i}": None for i in range(40)}))

    def test_a_name_that_breaks_the_rule_stops_the_start(self):
        """R5.39: a group's name follows the rule for GRANGE_ID."""
        for name in BAD_IDS + ("", "default ", " default", "x" * 300):
            self.refused(json.dumps({name: None}), name)
            self.refused(json.dumps({"default": None, name: KEY}), name)

    def test_every_name_the_rule_allows_is_a_group(self):
        for name in GOOD_IDS:
            self.assertEqual(groups_of({name: None}), ((name, ""),))

    def test_a_name_given_twice_stops_the_start(self):
        for raw in ('{"default": null, "default": null}',
                    '{"default": null, "staging": null, "default": "%s"}' % KEY,
                    '{"default": "%s", "default": "%s"}' % (KEY, KEY),
                    '{"default": null, "\\u0064efault": null}'):          # the same name, spelled otherwise
            self.refused(raw)

    def test_a_value_that_is_neither_a_key_nor_null_stops_the_start(self):
        for value in (7, 0, True, False, [], [KEY], {}, {"key": KEY}, "", "yes", "null", KEY[:-1], KEY + "A",
                      KEY.replace("ml-dsa-44", "ed25519"), KEY[len("ml-dsa-44:"):], " " + KEY, KEY_HASH,
                      EXAMPLE["key_entry"]["sig"]):
            self.refused(json.dumps({"default": value}), value)
            self.refused(json.dumps({"default": KEY, "staging": value}), value)

    def test_a_value_that_is_not_a_key_is_not_repeated_in_the_reason(self):
        """It is 1762 characters long, and the reason is one line."""
        for value in (KEY[:-1], KEY.replace("ml-dsa-44", "ed25519"), EXAMPLE["key_entry"]["sig"]):
            with self.assertRaises(ConfigError) as cm:
                groups_of({"staging": value})
            self.assertIn("GRANGE_GROUPS", str(cm.exception))
            self.assertIn("staging", str(cm.exception))
            self.assertNotIn(value[:40], str(cm.exception))
            self.assertLess(len(str(cm.exception)), 300)

    def test_the_parser_alone(self):
        self.assertEqual(parse_groups('{"default": null}'), (("default", ""),))
        with self.assertRaises(ConfigError):
            parse_groups("")

    def refused(self, raw: str, what=None) -> None:
        """Stopped at start, with one line that names the key (R5.39, R8.1)."""
        with self.assertRaises(ConfigError, msg=repr(what if what is not None else raw)[:60]) as cm:
            from_env(GRANGE_GROUPS=raw)
        self.assertIn("GRANGE_GROUPS", str(cm.exception))
        self.assertNotIn("\n", str(cm.exception))


class OneGroupTest(unittest.TestCase):
    """When GRANGE_GROUPS is empty or absent, GRANGE_GROUP and
    GRANGE_SUPERUSER_PUBLIC_KEY are read, so a `.env` written for 1.1.0 goes
    on working (R5.39, section 7)."""

    def test_absent_or_empty_reads_the_two_older_keys(self):
        for groups in ({}, {"GRANGE_GROUPS": ""}, {"GRANGE_GROUPS": "  \n"}):
            cfg = from_env(GRANGE_GROUP="staging", GRANGE_SUPERUSER_PUBLIC_KEY=f"  {KEY}\n", **groups)
            self.assertEqual(cfg.groups, (("staging", KEY),))
            self.assertEqual((cfg.superuser_key("staging"), cfg.superuser_hash("staging")), (KEY, KEY_HASH))

    def test_the_one_group_is_default_and_has_no_key_when_neither_is_set(self):
        cfg = from_env()
        self.assertEqual((cfg.groups, cfg.group_names), ((("default", ""),), ("default",)))
        self.assertEqual((cfg.superuser_key("default"), cfg.superuser_hash("default")), ("", None))
        self.assertEqual(from_env(GRANGE_SUPERUSER_PUBLIC_KEY=KEY).groups, (("default", KEY),))
        self.assertEqual(from_env(GRANGE_GROUP="staging").groups, (("staging", ""),))

    def test_the_one_groups_name_follows_the_rule(self):
        for name in GOOD_IDS:
            self.assertEqual(from_env(GRANGE_GROUP=name).group_names, (name,))
        for name in BAD_IDS:
            if name.strip() != name:
                continue
            with self.assertRaises(ConfigError, msg=name) as cm:
                from_env(GRANGE_GROUP=name)
            self.assertIn("GRANGE_GROUP", str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))

    def test_a_value_that_is_not_a_key_is_refused_without_being_repeated(self):
        for value in (KEY[:-1], KEY + "=", KEY.replace("ml-dsa-44", "ed25519"), "yes", "null", KEY_HASH,
                      EXAMPLE["key_entry"]["sig"]):
            with self.assertRaises(ConfigError) as cm:
                from_env(GRANGE_SUPERUSER_PUBLIC_KEY=value)
            self.assertIn("GRANGE_SUPERUSER_PUBLIC_KEY", str(cm.exception))
            if len(value) > 40:
                self.assertNotIn(value[:40], str(cm.exception))
            self.assertNotIn("\n", str(cm.exception))
            self.assertLess(len(str(cm.exception)), 300)

    def test_with_groups_set_the_two_older_keys_are_not_read(self):
        """Section 7: each of the two is read when GRANGE_GROUPS is empty."""
        cfg = from_env(GRANGE_GROUPS='{"staging": null}', GRANGE_GROUP="default", GRANGE_SUPERUSER_PUBLIC_KEY=KEY)
        self.assertEqual(cfg.groups, (("staging", ""),))
        cfg = from_env(GRANGE_GROUPS=json.dumps({"staging": OTHER_KEY}), GRANGE_GROUP="Not An Id",
                       GRANGE_SUPERUSER_PUBLIC_KEY="not a key")
        self.assertEqual(cfg.groups, (("staging", OTHER_KEY),))

    def test_a_bad_groups_value_is_not_made_good_by_the_older_keys(self):
        with self.assertRaises(ConfigError):
            from_env(GRANGE_GROUPS="{}", GRANGE_GROUP="default", GRANGE_SUPERUSER_PUBLIC_KEY=KEY)


class ConstantsTest(unittest.TestCase):
    """Section 7: what is a constant in code, and not configuration."""

    def test_the_limits_are_constants_in_code_with_the_values_the_requirements_give(self):
        """Section 7, last but one paragraph: the caps of R4.3 and R5.17, the
        72 hours of R4.20, the 60 seconds of R5.46, the 16 groups of R5.39, the
        resume gap of R6.22, and the limits of 5.5. The body limits of R5.1,
        R5.29, and R5.46 and the long-poll wait of R5.7 are beside them."""
        self.assertEqual((config.MAX_STRING_BYTES, config.MAX_AGENTS), (256, 200))
        self.assertEqual((config.MAX_GOSSIP_BYTES, config.MAX_GRANGES, config.MAX_DIGEST_ENTRIES),
                         (1 << 20, 1000, 1000))
        self.assertEqual((config.MAX_KEY_ENTRIES_PER_MESSAGE, config.MAX_STATEMENTS_PER_MESSAGE), (200, 200))
        self.assertEqual(config.MAX_LEAD_AGENTS, 1000)
        self.assertEqual(config.MAX_EXPIRES_AHEAD_MS, 259_200 * 1000)
        self.assertEqual(config.SIGNED_AT_WINDOW_MS, 60_000)
        self.assertEqual(config.MAX_CALL_BODY_BYTES, 1 << 20)

    def test_read_only_agents_have_caps_of_their_own(self):
        """R5.17, R4.24: at most 1000 `read_only_agent_digest` entries in a
        message, and key entries remembered for at most 1000 read-only agents
        in a group, each beside the cap for lead agents and not part of it."""
        self.assertEqual((config.MAX_READ_ONLY_DIGEST_ENTRIES, config.MAX_READ_ONLY_AGENTS), (1000, 1000))
        self.assertEqual((config.MAX_DIGEST_ENTRIES, config.MAX_LEAD_AGENTS), (1000, 1000))
        self.assertEqual(config.MAX_GROUPS, 16)
        self.assertEqual(config.RESUME_GAP_SECONDS, 5.0)
        self.assertEqual((config.TAILNET_FRESH_SECONDS, config.TAILNET_READ_SECONDS, config.PING_SECONDS),
                         (2.0, 2.0, 2.0))
        self.assertEqual(config.MAX_REFUSALS, 256)
        self.assertEqual((config.MAX_STATEMENT_BODY_BYTES, config.MAX_KEY_BODY_BYTES), (1 << 20, 8 * 1024))
        self.assertEqual(config.WAIT_MAX_SECONDS, 30.0)

    def test_the_protocol_version_is_5(self):
        """5.3, R4.24, R5.40: `proto` 5 is the form in which a key entry may be
        a read-only agent's and a repair carries `read_only_agent_digest`."""
        self.assertEqual(config.PROTO, 5)

    def test_no_limit_is_read_from_the_environment(self):
        env = {"MAX_GROUPS": "99", "MAX_AGENTS": "1", "MAX_REFUSALS": "1", "MAX_GOSSIP_BYTES": "1",
               "RESUME_GAP_SECONDS": "100", "MAX_READ_ONLY_AGENTS": "1", "MAX_READ_ONLY_DIGEST_ENTRIES": "1",
               "SIGNED_AT_WINDOW_MS": "1", "PROTO": "4"}
        self.assertEqual(from_env(**env), from_env())
        with self.assertRaises(ConfigError):
            from_env(GRANGE_GROUPS=json.dumps({f"group-{i}": None for i in range(17)}), **env)


class SignatureCheckTest(unittest.TestCase):
    """R8.2: a grange with a super user key checks one signature whose answer
    it knows when it starts, and refuses to start if the library cannot."""

    @needs_openssl
    def test_a_grange_with_a_key_checks_a_known_signature(self):
        check_signatures(Config(grange_id="djp3", groups=(("default", KEY),)))
        check_signatures(Config(grange_id="djp3", groups=(("default", ""), ("staging", KEY))))

    def test_a_library_that_cannot_check_stops_a_grange_that_has_a_key(self):
        with mock.patch.object(keys, "self_test", side_effect=keys.NoOpenSSL("no ML-DSA-44 here")):
            for groups in ((("default", KEY),), (("default", ""), ("staging", KEY)),
                           (("default", KEY), ("staging", ""))):
                with self.assertRaises(ConfigError) as cm:
                    check_signatures(Config(grange_id="djp3", groups=groups))
                self.assertIn("no ML-DSA-44 here", str(cm.exception))
                self.assertNotIn("\n", str(cm.exception))

    def test_a_grange_with_no_key_checks_nothing(self):
        with mock.patch.object(keys, "self_test", side_effect=keys.NoOpenSSL("no ML-DSA-44 here")) as check:
            check_signatures(Config(grange_id="djp3"))
            check_signatures(Config(grange_id="djp3", groups=(("default", ""), ("staging", ""))))
        check.assert_not_called()


class CheckScriptTest(unittest.TestCase):
    """check_config.py, which compose runs before the sidecar starts (R8.1)."""

    def run_check(self, **env):
        clean = {k: v for k, v in os.environ.items() if k not in READ_KEYS}
        return subprocess.run([sys.executable, str(CHECK)], env={**clean, **env},
                              capture_output=True, text=True, timeout=30)

    def refused(self, reason: str, **env) -> None:
        done = self.run_check(**env)
        self.assertEqual(done.returncode, EX_CONFIG, done.stderr)
        self.assertIn(reason, done.stderr)
        self.assertEqual(len(done.stderr.strip().splitlines()), 1, done.stderr)      # one line

    def test_valid_id_passes(self):
        done = self.run_check(GRANGE_ID="carol")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "configuration ok: GRANGE_ID=carol"))

    def test_capital_letter_refuses_with_the_reason(self):
        self.refused("REFUSING TO START: GRANGE_ID='Carol' is invalid", GRANGE_ID="Carol")

    def test_missing_id_refuses(self):
        self.refused("GRANGE_ID is not set")

    def test_spaces_around_the_id_refuse(self):
        """The grange strips them, but the sidecar's hostname would carry them."""
        self.refused("GRANGE_ID=' carol' is invalid", GRANGE_ID=" carol")

    def test_other_keys_are_checked_too(self):
        self.refused("FANOUT=0", GRANGE_ID="carol", FANOUT="0")

    def test_a_publish_address_that_is_not_an_ipv4_address_refuses(self):
        """R8.1, R8.18: refused there too, before the sidecar starts, an IPv6 address among them."""
        for bad in ("localhost", "::1", "::", "127.0.0.1:7788", "10.0.0.0/8", "256.1.1.1"):
            self.refused("REFUSING TO START: GRANGE_PUBLISH_ADDRESS", GRANGE_ID="carol", GRANGE_PUBLISH_ADDRESS=bad)

    def test_a_publish_address_that_is_one_passes(self):
        """R8.18: `0.0.0.0` is every address the machine has; unset or empty, it is `127.0.0.1`."""
        for address in ("0.0.0.0", "127.0.0.1", "192.168.1.26", ""):
            done = self.run_check(GRANGE_ID="carol", GRANGE_PUBLISH_ADDRESS=address)
            self.assertEqual((done.returncode, done.stdout.strip()), (0, "configuration ok: GRANGE_ID=carol"), address)

    def test_groups_that_are_not_what_is_asked_refuse(self):
        """R8.1: a GRANGE_GROUPS that is not what R5.39 asks is refused there too."""
        for raw in ("{", "[]", "{}", '{"Default": null}', '{"default": null, "default": null}', '{"default": 7}',
                    json.dumps({f"group-{i}": None for i in range(17)})):
            self.refused("REFUSING TO START: GRANGE_GROUPS", GRANGE_ID="carol", GRANGE_GROUPS=raw)

    def test_groups_with_no_key_pass(self):
        done = self.run_check(GRANGE_ID="carol", GRANGE_GROUPS='{"default": null, "staging": null}')
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "configuration ok: GRANGE_ID=carol"))

    @needs_openssl
    def test_groups_with_a_key_pass(self):
        done = self.run_check(GRANGE_ID="carol", GRANGE_GROUPS=json.dumps({"default": KEY, "staging": None}))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "configuration ok: GRANGE_ID=carol"), done.stderr)

    def test_a_value_that_is_not_a_key_refuses(self):
        """Section 7: in GRANGE_GROUPS or in GRANGE_SUPERUSER_PUBLIC_KEY, as a bad GRANGE_ID does."""
        self.refused("REFUSING TO START: GRANGE_SUPERUSER_PUBLIC_KEY is not a key",
                     GRANGE_ID="carol", GRANGE_SUPERUSER_PUBLIC_KEY="ml-dsa-44:AAAA")
        self.refused("REFUSING TO START: GRANGE_GROUPS", GRANGE_ID="carol",
                     GRANGE_GROUPS='{"default": "ml-dsa-44:AAAA"}')

    def test_a_bad_group_name_in_the_older_key_refuses(self):
        self.refused("REFUSING TO START: GRANGE_GROUP='Staging' is invalid", GRANGE_ID="carol", GRANGE_GROUP="Staging")


if __name__ == "__main__":
    unittest.main()
