"""Model and validation (section 4, 5.3, R5.17, R5.28, R5.39, R9.10): an agent,
a key entry of a lead agent or of a read-only agent (R4.24), a statement, a
grange's entry in `granges`, the digest of lead agents and the digest of
read-only agents, and the gossip message that carries them."""
import copy
import dataclasses
import json
import unittest

from grange import keys
from grange.config import Config
from grange.model import (Agent, GossipMessage, GrangeEntry, ValidationError, decode_json, encode_json,
                          gossip_header, json_size, parse_agent, parse_agents, parse_gossip, parse_granges,
                          parse_key_entry, parse_lead_agent_digest, parse_read_only_agent_digest, parse_statement,
                          same_agents)

from keysupport import EXAMPLE, Lead, Signer, needs_openssl

ENTRY = EXAMPLE["key_entry"]
STATEMENT = EXAMPLE["statement"]
SUPERUSER = EXAMPLE["group_superuser_public_key"]
SUPERUSER_HASH = EXAMPLE["group_superuser_public_key_hash"]
replace = dataclasses.replace

# The repair request of 5.3, as the requirements write it.
REPAIR_REQUEST = {
    "proto": 5,
    "group": {
        "name": "default",
        "group_superuser_public_key_hash": "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478",
        "sending_grange": "alice",
        "granges": {"alice": [1763323200123, 418, False], "djp3": [1763300000000, 77, False]},
        "lead_agent_digest": {"alice-web": [1, 12], "bob-docs": [2, 40]},
        "read_only_agent_digest": {"alice-frolic": 1, "alice-grange-viz": 1},
        "key_entries": [],
        "lead_agent_statements": [],
    },
}

# Ids that break the rule for GRANGE_ID (section 7), which every id in a message is held to (R5.28).
BAD_IDS = ("bob\x1b[2J", "bob\x07", "bob\n", "\nbob", "bob\x9b", "bob\u2028", "Bob", "b ob", "b\u043eb", "-bob",
           "bob-", "bob.", "bob_docs", "", "\ud800", "b" * 57, "b" * 257, "\x1b" * 5000)
GOOD_IDS = ("a", "7", "djp3", "alice-web", "a-b", "a--b", "0" * 56)


def message_json(**fields) -> dict:
    """A gossip message about the group `default` from the grange `alice`,
    which has no super user key: a push of nothing. `fields` replace or add
    fields of its group object."""
    group = {"name": "default", "group_superuser_public_key_hash": None, "sending_grange": "alice",
             "granges": {}, "key_entries": [], "lead_agent_statements": []}
    group.update(fields)
    return {"proto": 5, "group": group}


def repair_json(**fields) -> dict:
    """The same message as a repair (R5.10): with its two digests, of lead
    agents and of read-only agents, both empty unless `fields` give them."""
    return message_json(**{"lead_agent_digest": {}, "read_only_agent_digest": {}, **fields})


def read_only(entry: dict, agent: str = "alice-frolic") -> dict:
    """A lead agent's entry, as JSON, written as a read-only agent's (R4.24):
    `read_only_agent` where it had `lead_agent`, in the same place. The
    signature is left as it was, so it is the signature of the other text."""
    signed = {("read_only_agent" if name == "lead_agent" else name): (agent if name == "lead_agent" else value)
              for name, value in entry["signed"].items()}
    return {"signed": signed, "sig": entry["sig"]}


def changed(original: dict, **fields) -> dict:
    """An entry or a statement with fields of its `signed` part replaced."""
    out = copy.deepcopy(original)
    out["signed"].update(fields)
    return out


def without(original: dict, name: str) -> dict:
    out = copy.deepcopy(original)
    del out["signed"][name]
    return out


def agent_json(**fields) -> dict:
    return {"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy", **fields}


class Checks(unittest.TestCase):
    def refused(self, parse, value, status: int = 400) -> ValidationError:
        with self.assertRaises(ValidationError, msg=repr(value)[:80]) as cm:
            parse(value)
        self.assertEqual(cm.exception.status, status, repr(value)[:80])
        return cm.exception


class JsonTest(Checks):
    """Every body is read as strict JSON before any field of it is used (R9.10)."""

    def test_round_trip(self):
        self.assertEqual(decode_json(encode_json({"a": [1, None, "é"]})), {"a": [1, None, "é"]})

    def test_what_is_sent_is_compact_utf_8(self):
        sent = encode_json({"a": [1, False, "é"], "b": None})
        self.assertEqual(sent, '{"a":[1,false,"é"],"b":null}'.encode("utf-8"))
        self.assertEqual(json_size({"a": "é"}), 10)

    def test_invalid_json_is_400(self):
        """R9.10."""
        for raw in (b"{", b"\xff", b"NaN", b'{"a": Infinity}', b'{"a": -Infinity}', b"[1,]", b"", b"{'a': 1}"):
            self.refused(decode_json, raw)

    def test_a_body_nested_deeper_than_the_reader_goes_is_400_too(self):
        """R9.10: a body that is not valid JSON is refused with 400. A body may
        be 1 MiB (R5.1, R5.17), and all of it may be opening brackets."""
        for raw in (b"[" * 400_000, b'{"a":' * 200_000, b"[" * 400_000 + b"]" * 400_000,
                    b'{"proto":5,"group":{"name":"default","granges":' + b"[" * 400_000):
            try:
                decode_json(raw)
            except ValidationError as e:
                self.assertEqual(e.status, 400)
            except RecursionError as e:
                self.fail(f"a body of {len(raw)} bytes was not refused with 400: {type(e).__name__} came out instead")


class AgentTest(Checks):
    """4.1: `github_account`, `agent_name`, and `state` (R4.1 to R4.4)."""

    def test_the_three_fields(self):
        agent = parse_agent(agent_json())
        self.assertEqual(agent, Agent(github_account="alice", agent_name="acme-web-pr-98 fix tests", state="busy"))
        self.assertEqual(agent.to_json(), agent_json())
        self.assertEqual(list(agent.to_json()), ["github_account", "agent_name", "state"])
        self.assertEqual(agent.fields(), ("alice", "acme-web-pr-98 fix tests", "busy"))

    def test_a_state_grange_has_not_seen_is_taken(self):
        """R4.1: all three are opaque strings."""
        for state in ("busy", "waiting", "idle", "shell", "dead", "unknown", "pondering", "", "BUSY",
                      "on fire \U0001F525"):
            self.assertEqual(parse_agent(agent_json(state=state)).state, state)

    def test_any_account_and_any_name_are_taken_as_they_come(self):
        """R4.1, R9.16: nothing is checked against anything, removed, or rejected."""
        for text in ("", "bob", "no such account", "Alice", "a\nb", "\x1b[2J", "tab\there", " padded ", "é" * 128):
            agent = parse_agent(agent_json(github_account=text, agent_name=text))
            self.assertEqual((agent.github_account, agent.agent_name), (text, text))
            self.assertEqual(parse_agent(agent.to_json()), agent)

    def test_any_other_field_is_dropped_and_the_agent_is_not_refused(self):
        """R4.4: no transcripts, prompts, tokens, paths, hostnames, or timestamps."""
        agent = parse_agent(agent_json(transcript="secret", path="/Users/alice/acme-web", hostname="alice-desk",
                                       tokens=1200, started_at="2026-12-23T14:00:00Z", lead_agent="bob-docs",
                                       owner="bob", name="other"))
        self.assertEqual(agent.to_json(), agent_json())

    def test_agents_are_a_list_and_two_with_one_name_are_two(self):
        """R4.2: grange does not deduplicate, and keeps the order."""
        agents = parse_agents([agent_json(), agent_json(), agent_json(agent_name="acme-web-pr-102 review"),
                               agent_json()])
        self.assertEqual(len(agents), 4)
        self.assertEqual([a.agent_name for a in agents], ["acme-web-pr-98 fix tests"] * 2
                         + ["acme-web-pr-102 review", "acme-web-pr-98 fix tests"])
        self.assertEqual(parse_agents([]), ())

    def test_a_map_of_agents_is_not_a_list(self):
        for value in ({}, {"acme-web-pr-98": agent_json()}, None, "agents", 3):
            self.refused(parse_agents, value)

    def test_wrong_types_and_missing_fields_are_400(self):
        """R9.10."""
        cases = [[], None, "x", 7, agent_json(github_account=1), agent_json(agent_name=None),
                 agent_json(state=["busy"]), agent_json(state=True), agent_json(agent_name={"name": "n"})]
        cases += [{k: v for k, v in agent_json().items() if k != name}
                  for name in ("github_account", "agent_name", "state")]
        for case in cases:
            self.refused(parse_agent, case)

    def test_the_names_before_1_2_0_are_not_the_fields(self):
        """R4.1: `github_account` was `owner` and `agent_name` was `name`."""
        self.refused(parse_agent, {"owner": "alice", "name": "acme-web-pr-98 fix tests", "state": "busy"})

    def test_a_string_over_256_bytes_is_not_well_formed(self):
        """R4.3 with R4.16: it is 400, the answer for a statement that is not well formed."""
        for field in ("github_account", "agent_name", "state"):
            self.assertEqual(getattr(parse_agent(agent_json(**{field: "x" * 256})), field), "x" * 256)
            self.refused(parse_agent, agent_json(**{field: "x" * 257}))
            self.refused(parse_agents, [agent_json(), agent_json(**{field: "x" * 5000})])

    def test_the_limit_is_bytes_not_characters(self):
        ok = "é" * 128                                     # 256 bytes
        self.assertEqual(parse_agent(agent_json(agent_name=ok)).agent_name, ok)
        self.refused(parse_agent, agent_json(agent_name=ok + "x"))
        self.refused(parse_agent, agent_json(agent_name="\U0001F600" * 65))         # 65 characters, 260 bytes

    def test_more_than_200_agents_are_not_well_formed(self):
        """R4.3 with R4.16."""
        self.assertEqual(len(parse_agents([agent_json(github_account="o" * 256)] * 200)), 200)
        self.refused(parse_agents, [agent_json()] * 201)
        self.refused(parse_agents, [agent_json()] * 1000)

    def test_a_lone_surrogate_is_400(self):
        """JSON can spell a lone surrogate, which is not text and has no UTF-8
        form. It is refused like any other malformed value (R9.10)."""
        for field in ("github_account", "agent_name", "state"):
            raw = json.dumps(agent_json(**{field: "PLACEHOLDER"})).replace("PLACEHOLDER", "x\\ud800").encode()
            self.refused(parse_agent, decode_json(raw))

    def test_a_surrogate_pair_is_one_character(self):
        agent = parse_agent(decode_json(b'{"github_account":"o","agent_name":"\\ud83d\\ude00","state":"s"}'))
        self.assertEqual(agent.agent_name, "\U0001F600")

    def test_the_same_agents_in_any_order_the_same_number_of_times(self):
        """R5.3: what makes a statement a refresh and not a change."""
        a, b = Agent("alice", "a", "busy"), Agent("alice", "b", "idle")
        self.assertTrue(same_agents((a, b), (b, a)))
        self.assertTrue(same_agents((), ()))
        self.assertTrue(same_agents((a, a, b), (a, b, a)))
        self.assertFalse(same_agents((a, a, b), (a, b, b)))
        self.assertFalse(same_agents((a,), (a, a)))
        self.assertFalse(same_agents((a,), ()))
        self.assertFalse(same_agents((a,), (replace(a, state="idle"),)))
        self.assertFalse(same_agents((a,), (replace(a, github_account="bob"),)))
        self.assertFalse(same_agents((a,), (replace(a, agent_name="A"),)))


class KeyEntryTest(Checks):
    """4.4: a well-formed entry (R4.11)."""

    def test_the_example_entry(self):
        entry = parse_key_entry(ENTRY)
        self.assertEqual((entry.format_version, entry.group, entry.lead_agent, entry.key_serial),
                         (1, "default", "alice-web", 1))
        self.assertEqual((entry.public_key, entry.sig), (ENTRY["signed"]["public_key"], ENTRY["sig"]))
        self.assertEqual((entry.kind, entry.read_only, entry.removed), (keys.LEAD_AGENT, False, False))

    def test_a_read_only_agents_entry_has_read_only_agent_in_place_of_lead_agent(self):
        """R4.11, R4.24: the entry of 4.4 under the other name. It is the same
        five fields in the same order, and it is written as it was read."""
        body = read_only(ENTRY)
        entry = parse_key_entry(body)
        self.assertEqual((entry.kind, entry.read_only, entry.removed), (keys.READ_ONLY_AGENT, True, False))
        self.assertEqual((entry.format_version, entry.group, entry.agent_id, entry.key_serial),
                         (1, "default", "alice-frolic", 1))
        self.assertEqual((entry.public_key, entry.sig), (ENTRY["signed"]["public_key"], ENTRY["sig"]))
        self.assertEqual(entry.to_json(), body)
        self.assertEqual(list(entry.to_json()["signed"]),
                         ["format_version", "group", "read_only_agent", "key_serial", "public_key"])
        self.assertNotIn("lead_agent", entry.to_json()["signed"])
        self.assertEqual(parse_key_entry(entry.to_json()), entry)
        self.assertNotEqual(entry, parse_key_entry(changed(ENTRY, lead_agent="alice-frolic")))

    def test_an_entry_with_both_names_or_with_neither_is_400(self):
        """R4.11, R4.24: an entry names a lead agent or a read-only agent, and
        nothing says which of two names would be meant."""
        for case in (changed(ENTRY, read_only_agent="alice-frolic"), changed(ENTRY, read_only_agent="alice-web"),
                     changed(read_only(ENTRY), lead_agent="alice-web"),
                     changed(ENTRY, read_only_agent="Not An Id"), changed(read_only(ENTRY), lead_agent=7),
                     without(ENTRY, "lead_agent"), without(read_only(ENTRY), "read_only_agent")):
            error = self.refused(parse_key_entry, case)
            self.assertLess(len(error.message), 200)

    def test_it_is_written_as_it_was_read(self):
        """4.4: `signed` with these five fields, and `sig` beside it."""
        entry = parse_key_entry(ENTRY)
        self.assertEqual(entry.to_json(), ENTRY)
        self.assertEqual(list(entry.to_json()), ["signed", "sig"])
        self.assertEqual(list(entry.to_json()["signed"]),
                         ["format_version", "group", "lead_agent", "key_serial", "public_key"])
        self.assertEqual(parse_key_entry(entry.to_json()), entry)
        self.assertEqual(len(encode_json(entry.to_json())), 5104)

    def test_each_way_of_not_being_an_entry_is_400(self):
        """R4.11. A refusal repeats neither long string."""
        key, sig = ENTRY["signed"]["public_key"], ENTRY["sig"]
        cases = [None, [], "x", 7, {}, {"sig": sig}, {"signed": ENTRY["signed"]}, {"signed": [], "sig": sig},
                 {"signed": None, "sig": sig}, {"signed": "x", "sig": sig}, [ENTRY]]
        cases += [without(ENTRY, name) for name in ENTRY["signed"]]
        cases += [changed(ENTRY, format_version=v) for v in (0, 2, -1, "1", True, 1.0, 1.5, None, [1])]
        cases += [changed(ENTRY, group=g) for g in (None, 7, "g\udc80", "x" * 257, "Default", "", "default\n", ["x"])]
        cases += [changed(ENTRY, lead_agent=g) for g in ("Alice-web", "", "alice-web\n", None, "a" * 57, "alice web",
                                                         7, "-alice", "alice-")]
        cases += [changed(ENTRY, key_serial=n) for n in (0, -1, "1", True, 1.0, 1.5, None, [1], 9007199254740992,
                                                         1 << 63, 10 ** 30)]
        cases += [changed(ENTRY, public_key=k) for k in (key[:-1], key + "A", key.replace("ml-dsa-44", "ed25519"),
                                                         key[len("ml-dsa-44:"):], 5, "x" * 1762, "", sig, False, 0,
                                                         "null", [None])]       # null itself is a removal (R4.23)
        cases += [{**ENTRY, "sig": s} for s in (sig[:-1], sig + "=", sig[:-4], "", None, 7, key, [sig])]
        # the names this form had in release 1.1.0, when a key named a grange
        cases += [{"signed": {"format_version": 1, "group": "default", "grange": "alice-web", "key_serial": 1,
                              "public_key": key}, "sig": sig}]
        cases += [{"signed": {"v": 1, "group": "default", "lead_agent": "alice-web", "serial": 1, "key": key},
                   "sig": sig}]
        # a read-only agent's entry is held to the same rule in each of its fields (R4.24)
        cases += [changed(read_only(ENTRY), read_only_agent=g) for g in ("Alice-frolic", "", "alice-frolic\n", None,
                                                                         "a" * 57, "alice frolic", 7, "-alice")]
        cases += [changed(read_only(ENTRY), key_serial=0), changed(read_only(ENTRY), public_key=key[:-1]),
                  changed(read_only(ENTRY), format_version=2), {**read_only(ENTRY), "sig": sig[:-4]}]
        self.assertGreater(len(cases), 70)
        for case in cases:
            error = self.refused(parse_key_entry, case)
            self.assertLess(len(error.message), 200)

    def test_any_other_field_is_dropped(self):
        """R4.11, R9.10."""
        entry = changed(ENTRY, issued="2026-12-23", grange="djp3", serial=99)
        entry["note"] = "x"
        entry["signed_by"] = "djp3"
        self.assertEqual(parse_key_entry(entry).to_json(), ENTRY)

    def test_the_serials_an_entry_may_have(self):
        """R4.11: 1 to 9007199254740991."""
        for serial in (1, 2, 20261223, 9007199254740991):
            self.assertEqual(parse_key_entry(changed(ENTRY, key_serial=serial)).key_serial, serial)

    def test_the_group_and_the_lead_agent_follow_the_rule_for_an_id(self):
        """R4.11: the rule for GRANGE_ID (section 7), which a grange holds its own id to."""
        for name in GOOD_IDS:
            Config.from_env({"GRANGE_ID": name})
            entry = parse_key_entry(changed(ENTRY, group=name, lead_agent=name))
            self.assertEqual((entry.group, entry.lead_agent), (name, name))
        for name in BAD_IDS:
            self.refused(parse_key_entry, changed(ENTRY, group=name))
            error = self.refused(parse_key_entry, changed(ENTRY, lead_agent=name))
            self.assertTrue(error.message.isprintable())

    def test_a_read_only_agent_id_follows_the_same_rule(self):
        """R4.11, R4.24: `read_only_agent` is under the rule `lead_agent` is under."""
        for name in GOOD_IDS:
            entry = parse_key_entry(changed(read_only(ENTRY), group=name, read_only_agent=name))
            self.assertEqual((entry.group, entry.agent_id, entry.kind), (name, name, keys.READ_ONLY_AGENT))
        for name in BAD_IDS:
            self.refused(parse_key_entry, changed(read_only(ENTRY), group=name))
            error = self.refused(parse_key_entry, changed(read_only(ENTRY), read_only_agent=name))
            self.assertTrue(error.message.isprintable())

    def test_being_well_formed_says_nothing_about_who_signed_it(self):
        """R4.11: a signature of the right length that is no signature at all."""
        zeros = "A" * 3224 + "AAA="
        self.assertIsNotNone(keys.sig_bytes(zeros))
        self.assertEqual(parse_key_entry({**ENTRY, "sig": zeros}).sig, zeros)


@needs_openssl
class VerifiedKeyEntryTest(unittest.TestCase):
    """R4.12: well formed, and signed by the super user of the entry's group."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.other = Signer(), Signer()

    def test_an_entry_the_super_user_signed_is_verified(self):
        entry = self.boss.entry("alice-web")
        self.assertEqual(parse_key_entry(entry.to_json()), entry)
        self.assertTrue(entry.verified_by(self.boss.public))
        self.assertEqual((entry.key_serial, self.boss.entry("alice-web", key_serial=7).key_serial), (1, 7))

    def test_an_entry_another_key_signed_is_not(self):
        self.assertFalse(self.other.entry("alice-web").verified_by(self.boss.public))
        self.assertFalse(self.boss.entry("alice-web").verified_by(self.other.public))

    def test_an_entry_cannot_be_moved_or_given_another_serial_or_key(self):
        """R4.10: the group, the id, and the serial are in the signed text."""
        entry = self.boss.entry("alice-web", group="default", key_serial=3)
        for moved in (replace(entry, agent_id="bob-docs"), replace(entry, group="staging"),
                      replace(entry, key_serial=4), replace(entry, key_serial=2), replace(entry, key_serial=33),
                      replace(entry, public_key=self.other.public),
                      replace(entry, sig=self.boss.entry("alice-web", key_serial=3).sig)):
            self.assertFalse(moved.verified_by(self.boss.public), moved)
        self.assertTrue(entry.verified_by(self.boss.public))

    def test_a_read_only_agents_entry_is_verified_over_its_own_text(self):
        """R4.12, R4.24: the five lines of R4.10 with a first line of its own,
        so the signature of an entry of the one kind is that of no entry of
        the other."""
        entry = self.boss.read_only_entry("alice-frolic")
        self.assertEqual(parse_key_entry(entry.to_json()), entry)
        self.assertTrue(entry.verified_by(self.boss.public))
        self.assertFalse(entry.verified_by(self.other.public))
        self.assertEqual(entry.signed_text().split(b"\n")[0], b"agent-grange read-only key v1")
        as_lead = replace(entry, kind=keys.LEAD_AGENT)
        self.assertEqual(as_lead.signed_text().split(b"\n")[0], b"agent-grange key v1")
        self.assertEqual(as_lead.signed_text().split(b"\n")[1:], entry.signed_text().split(b"\n")[1:])
        self.assertFalse(as_lead.verified_by(self.boss.public))
        lead = self.boss.entry("alice-web")
        self.assertFalse(replace(lead, kind=keys.READ_ONLY_AGENT).verified_by(self.boss.public))
        for moved in (replace(entry, agent_id="alice-grange-viz"), replace(entry, group="staging"),
                      replace(entry, key_serial=2), replace(entry, public_key=self.other.public)):
            self.assertFalse(moved.verified_by(self.boss.public), moved)

    def test_with_no_super_user_key_nothing_is_verified(self):
        """R4.12: a grange with no super user key for a group verifies nothing in it."""
        self.assertFalse(self.boss.entry("alice-web").verified_by(""))
        self.assertFalse(parse_key_entry(ENTRY).verified_by(""))

    def test_the_example_entry_against_the_example_key_and_against_another(self):
        self.assertTrue(parse_key_entry(ENTRY).verified_by(SUPERUSER))
        self.assertFalse(parse_key_entry(ENTRY).verified_by(self.boss.public))


class StatementTest(Checks):
    """4.5: a well-formed statement (R4.16)."""

    def test_the_example_statement(self):
        stmt = parse_statement(STATEMENT)
        self.assertEqual((stmt.format_version, stmt.group, stmt.lead_agent), (1, "default", "alice-web"))
        self.assertEqual((stmt.key_serial, stmt.statement_serial, stmt.expires_at), (1, 12, 1798034700000))
        self.assertEqual(stmt.agents, (Agent("alice", "acme-web-pr-98 fix tests", "busy"),
                                       Agent("alice", "acme-web-pr-102 review", "waiting")))
        self.assertEqual(stmt.sig, STATEMENT["sig"])

    def test_it_travels_exactly_as_it_was_signed_with_nothing_added(self):
        """5.3. As compact JSON it is 3551 bytes (4.5)."""
        stmt = parse_statement(STATEMENT)
        self.assertEqual(stmt.to_json(), STATEMENT)
        self.assertEqual(list(stmt.to_json()), ["signed", "sig"])
        self.assertEqual(list(stmt.to_json()["signed"]), ["format_version", "group", "lead_agent", "key_serial",
                                                          "statement_serial", "expires_at", "agents"])
        self.assertEqual(parse_statement(stmt.to_json()), stmt)
        self.assertEqual(len(encode_json(stmt.to_json())), 3551)
        for name, size in (("statement_with_ten_agents", 4214), ("statement_with_no_agents", 3387)):
            self.assertEqual(len(encode_json(parse_statement(EXAMPLE[name]).to_json())), size)

    def test_each_way_of_not_being_a_statement_is_400(self):
        """R4.16. A refusal does not repeat the signature."""
        sig = STATEMENT["sig"]
        cases = [None, [], "x", 7, {}, {"sig": sig}, {"signed": STATEMENT["signed"]}, {"signed": [], "sig": sig},
                 {"signed": None, "sig": sig}, [STATEMENT], {"agents": []}]
        cases += [without(STATEMENT, name) for name in STATEMENT["signed"]]
        cases += [changed(STATEMENT, format_version=v) for v in (0, 2, -1, "1", True, 1.0, 1.5, None)]
        cases += [changed(STATEMENT, group=g) for g in (None, 7, "Default", "", "default\n", "x" * 57, ["default"])]
        cases += [changed(STATEMENT, lead_agent=g) for g in (None, 7, "Alice-web", "", "alice-web\n", "a" * 57,
                                                             "alice web", "-alice", "alice-")]
        for name in ("key_serial", "statement_serial", "expires_at"):
            cases += [changed(STATEMENT, **{name: n}) for n in (0, -1, "1", True, 1.0, 1.5, None, [1],
                                                                9007199254740992, 1 << 63, 10 ** 30)]
        cases += [changed(STATEMENT, agents=a) for a in (None, {}, "agents", 2, [1], [None], [[]], [{}],
                                                         [agent_json(state=1)], [agent_json(), "x"],
                                                         [{"owner": "alice", "name": "n", "state": "busy"}],
                                                         [{"github_account": "alice", "agent_name": "n"}],
                                                         [agent_json(agent_name="x" * 257)],
                                                         [agent_json(github_account="x" * 257)],
                                                         [agent_json(state="x" * 257)], [agent_json()] * 201)]
        cases += [{**STATEMENT, "sig": s} for s in (sig[:-1], sig + "=", sig[:-4], "", None, 7, [sig],
                                                    ENTRY["signed"]["public_key"])]
        self.assertGreater(len(cases), 90)
        for case in cases:
            error = self.refused(parse_statement, case)
            self.assertLess(len(error.message), 200)

    def test_the_numbers_a_statement_may_have(self):
        """R4.16: integers from 1 to 9007199254740991."""
        for n in (1, 2, 1798034700000, 9007199254740991):
            stmt = parse_statement(changed(STATEMENT, key_serial=n, statement_serial=n, expires_at=n))
            self.assertEqual((stmt.key_serial, stmt.statement_serial, stmt.expires_at), (n, n, n))

    def test_the_group_and_the_lead_agent_follow_the_rule_for_an_id(self):
        for name in GOOD_IDS:
            stmt = parse_statement(changed(STATEMENT, group=name, lead_agent=name))
            self.assertEqual((stmt.group, stmt.lead_agent), (name, name))
        for name in BAD_IDS:
            self.refused(parse_statement, changed(STATEMENT, group=name))
            error = self.refused(parse_statement, changed(STATEMENT, lead_agent=name))
            self.assertTrue(error.message.isprintable())

    def test_up_to_200_agents_each_string_up_to_256_bytes(self):
        """R4.3."""
        full = [agent_json(github_account="o" * 256, agent_name="é" * 128, state="s" * 256)] * 200
        self.assertEqual(len(parse_statement(changed(STATEMENT, agents=full)).agents), 200)

    def test_a_statement_with_no_agents_is_a_statement(self):
        """R4.20: a lead agent that is stopping signs an empty list."""
        self.assertEqual(parse_statement(changed(STATEMENT, agents=[])).agents, ())
        self.assertEqual(parse_statement(EXAMPLE["statement_with_no_agents"]).agents, ())

    def test_any_other_field_is_dropped_and_the_statement_is_not_refused(self):
        """R4.4, R4.16, R9.10: beside `signed`, in it, and in an agent."""
        stmt = changed(STATEMENT, note="x", grange="alice", farm_age_s=3.5, farm_stale=False)
        stmt["via"] = "alice-desk"
        stmt["signed"]["agents"][0]["transcript"] = "secret"
        stmt["signed"]["agents"][1]["path"] = "/Users/alice/acme-web"
        self.assertEqual(parse_statement(stmt).to_json(), STATEMENT)
        self.assertEqual(parse_statement(stmt), parse_statement(STATEMENT))

    def test_a_field_that_is_dropped_is_not_in_the_signed_text(self):
        """R4.4, R4.15: so the signature does not miss it."""
        stmt = copy.deepcopy(STATEMENT)
        stmt["signed"]["agents"][0]["transcript"] = "secret"
        self.assertEqual(parse_statement(stmt).signed_text(), parse_statement(STATEMENT).signed_text())
        self.assertEqual(parse_statement(stmt).signed_text().decode(), EXAMPLE["statement_signed_text"])

    def test_the_signed_text_has_one_line_for_each_agent(self):
        """R4.15: a line feed in a name does not make a line."""
        stmt = parse_statement(changed(STATEMENT, agents=[agent_json(agent_name="a\nb"), agent_json(state="")]))
        lines = stmt.signed_text().decode().split("\n")
        self.assertEqual(lines[:6], ["agent-grange statement v1", "default", "alice-web", "1", "12", "1798034700000"])
        self.assertEqual(lines[6:], ["YWxpY2U= YQpi YnVzeQ==", "YWxpY2U= YWNtZS13ZWItcHItOTggZml4IHRlc3Rz ", ""])

    def test_which_of_two_statements_is_the_newer(self):
        """R4.19: the higher `key_serial`, and with one `key_serial` the higher `statement_serial`."""
        def version(key_serial, statement_serial):
            return parse_statement(changed(STATEMENT, key_serial=key_serial,
                                           statement_serial=statement_serial)).version()
        self.assertGreater(version(1, 13), version(1, 12))
        self.assertGreater(version(2, 1), version(1, 9007199254740991))
        self.assertGreater(version(2, 2), version(2, 1))
        self.assertEqual(version(1, 12), parse_statement(STATEMENT).version())
        later = parse_statement(changed(STATEMENT, expires_at=1798034700001))
        self.assertEqual(later.version(), parse_statement(STATEMENT).version())     # the time decides nothing

    def test_being_well_formed_says_nothing_about_who_signed_it(self):
        zeros = "A" * 3224 + "AAA="
        self.assertEqual(parse_statement({**STATEMENT, "sig": zeros}).sig, zeros)


@needs_openssl
class VerifiedStatementTest(unittest.TestCase):
    """R4.17: well formed, an entry for its lead agent with its `key_serial`,
    and a signature that checks against that entry's key."""

    @classmethod
    def setUpClass(cls):
        cls.boss = Signer()
        cls.lead = Lead(cls.boss, "alice-web")
        cls.agents = (Agent("alice", "acme-web-pr-98 fix tests", "busy"),
                      Agent("alice", "acme-web-pr-102 review", "waiting"))
        cls.stmt = cls.lead.statement(1798034700000, cls.agents, serial=12)

    def test_a_statement_its_lead_agent_signed_is_verified(self):
        self.assertTrue(self.stmt.verified_by(self.lead.entry))
        self.assertEqual(parse_statement(self.stmt.to_json()), self.stmt)
        self.assertTrue(parse_statement(self.stmt.to_json()).verified_by(self.lead.entry))
        self.assertTrue(self.lead.statement(1798034700000, (), serial=13).verified_by(self.lead.entry))

    def test_each_change_makes_it_fail(self):
        """The changes R4.17 names, on a statement made for the test."""
        one, two = self.agents
        for other in (replace(self.stmt, agents=(replace(one, state="idle"), two)),
                      replace(self.stmt, agents=(replace(one, github_account="bob"), two)),
                      replace(self.stmt, agents=(one, replace(two, agent_name="acme-web-pr-103 review"))),
                      replace(self.stmt, agents=(one,)), replace(self.stmt, agents=(two, one)),
                      replace(self.stmt, agents=(one, two, two)), replace(self.stmt, agents=()),
                      replace(self.stmt, statement_serial=13), replace(self.stmt, expires_at=1798034700001)):
            self.assertFalse(other.verified_by(self.lead.entry), other)

    def test_no_entry_or_one_with_another_serial_verifies_nothing(self):
        """R4.17: `key_serial` tells which entry a statement is checked against."""
        self.assertFalse(self.stmt.verified_by(None))
        same_key_next_serial = self.boss.entry("alice-web", public_key=self.lead.signer.public, key_serial=2)
        self.assertTrue(same_key_next_serial.verified_by(self.boss.public))
        self.assertFalse(self.stmt.verified_by(same_key_next_serial))
        self.assertFalse(replace(self.stmt, key_serial=2).verified_by(same_key_next_serial))   # 2 was not signed

    def test_it_cannot_pass_for_another_lead_agents(self):
        """R9.20: a lead agent speaks under its own id alone. The super user
        signs the same public key for `bob-docs`; the statement relabelled
        still fails, because the id is in the signed text."""
        bobs = self.boss.entry("bob-docs", public_key=self.lead.signer.public)
        self.assertFalse(self.stmt.verified_by(bobs))
        self.assertFalse(replace(self.stmt, lead_agent="bob-docs").verified_by(bobs))
        self.assertFalse(replace(self.stmt, lead_agent="bob-docs").verified_by(self.lead.entry))

    def test_it_cannot_be_carried_into_another_group(self):
        """R4.18: a second group's super user signs the lead agent's public
        key into `staging` without asking. A statement made for `default`
        checks in `default` and nowhere else."""
        second = Signer()
        in_staging = second.entry("alice-web", group="staging", public_key=self.lead.signer.public)
        self.assertTrue(in_staging.verified_by(second.public))
        self.assertFalse(self.stmt.verified_by(in_staging))
        self.assertFalse(replace(self.stmt, group="staging").verified_by(in_staging))
        made_for_staging = self.lead.signer.statement("alice-web", 1, 1798034700000, self.agents, group="staging")
        self.assertTrue(made_for_staging.verified_by(in_staging))
        self.assertFalse(made_for_staging.verified_by(self.lead.entry))

    def test_a_statement_another_key_signed_fails(self):
        """4.6 step 7: signed with the key of another lead agent."""
        bob = Lead(self.boss, "bob-docs")
        forged = bob.signer.statement("alice-web", 16, 1798034700000, self.agents)
        self.assertFalse(forged.verified_by(self.lead.entry))
        self.assertFalse(forged.verified_by(bob.entry))

    def test_the_example_statement_against_the_example_entry(self):
        entry = parse_key_entry(ENTRY)
        self.assertTrue(parse_statement(STATEMENT).verified_by(entry))
        self.assertFalse(parse_statement(STATEMENT).verified_by(self.lead.entry))
        extra = copy.deepcopy(STATEMENT)
        extra["signed"]["agents"][0]["transcript"] = "secret"            # dropped, and not signed (R4.4)
        self.assertTrue(parse_statement(extra).verified_by(entry))


class GrangesTest(Checks):
    """4.2: all a grange says of itself is `[incarnation, counter, leaving]`."""

    def test_the_list_of_4_2(self):
        granges = parse_granges({"alice": [1763323200123, 418, False], "djp3": [1763300000000, 77, False]})
        self.assertEqual(granges, {"alice": GrangeEntry(1763323200123, 418, False),
                                   "djp3": GrangeEntry(1763300000000, 77, False)})
        alice = granges["alice"]
        self.assertEqual((alice.incarnation, alice.counter, alice.leaving), (1763323200123, 418, False))
        self.assertEqual(alice.to_json(), [1763323200123, 418, False])
        self.assertEqual(parse_granges({}), {})

    def test_an_entry_is_33_bytes_for_alice(self):
        """4.2."""
        entry = GrangeEntry(1763323200123, 418, False)
        self.assertEqual(len(encode_json({"alice": entry.to_json()})) - len("{}"), 33)

    def test_an_entry_that_says_leaving(self):
        """R6.16: true in the last entry a grange sends."""
        entry = parse_granges({"alice": [1763323200123, 62, True]})["alice"]
        self.assertIs(entry.leaving, True)
        self.assertEqual(entry.to_json(), [1763323200123, 62, True])

    def test_which_of_two_entries_is_the_newer(self):
        """R4.5: the greater `(incarnation, counter)`. `leaving` decides nothing."""
        self.assertGreater(GrangeEntry(100, 6).version(), GrangeEntry(100, 5).version())
        self.assertGreater(GrangeEntry(101, 1).version(), GrangeEntry(100, 62).version())
        self.assertEqual(GrangeEntry(100, 5, True).version(), GrangeEntry(100, 5, False).version())
        self.assertEqual(GrangeEntry(1763323200123, 418).version(), (1763323200123, 418))

    def test_an_entry_of_another_shape_is_400(self):
        for value in ([], None, "x", {"alice": "x"}, {"alice": None}, {"alice": {}}, {"alice": []},
                      {"alice": [1, 1]}, {"alice": [1, 1, False, 1]}, {"alice": [1, 1, False, None]},
                      {"alice": {"incarnation": 1, "counter": 1, "leaving": False}},
                      {"alice": [1763323200123, 418, 12, 7.2]},                  # a digest entry of release 1.1.0
                      {"alice": ["1", 1, False]}, {"alice": [1, "1", False]}, {"alice": [1, 1, "false"]},
                      {"alice": [1, 1, 0]}, {"alice": [1, 1, None]}, {"alice": [1.5, 1, False]},
                      {"alice": [1, 1.5, False]}, {"alice": [True, 1, False]}, {"alice": [1, True, False]},
                      {"alice": [None, 1, False]}, {"djp3": [1, 1, False], "alice": [1, 1]}):
            self.refused(parse_granges, value)

    def test_a_counter_starts_at_1_and_neither_number_is_negative(self):
        """R4.9."""
        self.assertEqual(parse_granges({"alice": [1763323200123, 1, False]})["alice"].counter, 1)
        for value in ({"alice": [1763323200123, 0, False]}, {"alice": [1763323200123, -1, False]},
                      {"alice": [-1, 1, False]}):
            self.refused(parse_granges, value)

    def test_an_id_that_breaks_the_rule_is_400(self):
        """R5.28: the id of each entry in `granges`."""
        for gid in BAD_IDS:
            error = self.refused(parse_granges, {"djp3": [1, 1, False], gid: [1, 1, False]})
            self.assertTrue(error.message.isprintable())
        for gid in GOOD_IDS:
            self.assertIn(gid, parse_granges({gid: [1, 1, False]}))

    def test_more_than_1000_entries_is_413(self):
        """R5.17."""
        self.assertEqual(len(parse_granges({f"g{i}": [1, 1, False] for i in range(1000)})), 1000)
        self.refused(parse_granges, {f"g{i}": [1, 1, False] for i in range(1001)}, 413)


class LeadAgentDigestTest(Checks):
    """R5.40: for each lead agent `[key_serial, statement_serial]`."""

    def test_the_digest_of_5_3(self):
        digest = parse_lead_agent_digest({"alice-web": [1, 12], "bob-docs": [2, 40]})
        self.assertEqual(digest, {"alice-web": (1, 12), "bob-docs": (2, 40)})
        self.assertEqual(parse_lead_agent_digest({}), {})

    def test_the_statement_serial_is_0_when_none_was_taken(self):
        self.assertEqual(parse_lead_agent_digest({"alice-web": [3, 0]}), {"alice-web": (3, 0)})
        self.assertEqual(parse_lead_agent_digest({"alice-web": [9007199254740991, 9007199254740991]}),
                         {"alice-web": (9007199254740991, 9007199254740991)})

    def test_a_digest_of_another_shape_is_400(self):
        for value in ([], None, "x", {"alice-web": None}, {"alice-web": "x"}, {"alice-web": {}}, {"alice-web": []},
                      {"alice-web": [1]}, {"alice-web": [1, 2, 3]}, {"alice-web": [1763323200123, 418, 12, 7.2]},
                      {"alice-web": ["1", 12]}, {"alice-web": [1, "12"]}, {"alice-web": [True, 12]},
                      {"alice-web": [1, False]}, {"alice-web": [1.5, 12]}, {"alice-web": [1, 12.5]},
                      {"alice-web": [1, None]}, {"alice-web": [1, -1]}, {"alice-web": [-1, 1]},
                      {"alice-web": [1, 9007199254740992]}, {"alice-web": [9007199254740992, 1]},
                      {"bob-docs": [2, 40], "alice-web": [1]}):
            self.refused(parse_lead_agent_digest, value)

    def test_a_key_serial_is_never_0(self):
        """R5.40: it is that of an entry the sender remembers, and an entry's serial is at least 1 (R4.11)."""
        self.refused(parse_lead_agent_digest, {"alice-web": [0, 0]})
        self.refused(parse_lead_agent_digest, {"alice-web": [0, 12]})

    def test_an_id_that_breaks_the_rule_is_400(self):
        """R5.28: the id of each entry in `lead_agent_digest`."""
        for lead in BAD_IDS:
            error = self.refused(parse_lead_agent_digest, {"alice-web": [1, 12], lead: [1, 1]})
            self.assertTrue(error.message.isprintable())
        for lead in GOOD_IDS:
            self.assertIn(lead, parse_lead_agent_digest({lead: [1, 1]}))

    def test_more_than_1000_entries_is_413(self):
        """R5.17."""
        self.assertEqual(len(parse_lead_agent_digest({f"lead-{i}": [1, 1] for i in range(1000)})), 1000)
        self.refused(parse_lead_agent_digest, {f"lead-{i}": [1, 1] for i in range(1001)}, 413)


class ReadOnlyAgentDigestTest(Checks):
    """R5.40: for each read-only agent the `key_serial` of the entry the
    sender remembers, a number alone, since a read-only agent has no statement."""

    def test_the_digest_of_5_3(self):
        digest = parse_read_only_agent_digest({"alice-frolic": 1, "alice-grange-viz": 1})
        self.assertEqual(digest, {"alice-frolic": 1, "alice-grange-viz": 1})
        self.assertEqual(parse_read_only_agent_digest({}), {})

    def test_the_serials_it_may_give(self):
        """R4.11: 1 to 9007199254740991, as in an entry."""
        for serial in (1, 2, 20261227, 9007199254740991):
            self.assertEqual(parse_read_only_agent_digest({"alice-frolic": serial}), {"alice-frolic": serial})

    def test_a_digest_of_another_shape_is_400(self):
        """A number alone: the pair a lead agent has is not one."""
        for value in ([], None, "x", 7, {"alice-frolic": None}, {"alice-frolic": "1"}, {"alice-frolic": {}},
                      {"alice-frolic": []}, {"alice-frolic": [1]}, {"alice-frolic": [1, 0]}, {"alice-frolic": [1, 12]},
                      {"alice-frolic": True}, {"alice-frolic": 1.0}, {"alice-frolic": 1.5}, {"alice-frolic": -1},
                      {"alice-frolic": 9007199254740992}, {"alice-frolic": 1 << 63},
                      {"alice-grange-viz": 1, "alice-frolic": [1]}):
            self.refused(parse_read_only_agent_digest, value)

    def test_a_key_serial_is_never_0(self):
        """R5.40: it is that of an entry the sender remembers, and an entry's serial is at least 1 (R4.11)."""
        self.refused(parse_read_only_agent_digest, {"alice-frolic": 0})

    def test_an_id_that_breaks_the_rule_is_400(self):
        """R5.28: the id of each entry in `read_only_agent_digest`."""
        for agent in BAD_IDS:
            error = self.refused(parse_read_only_agent_digest, {"alice-frolic": 1, agent: 1})
            self.assertTrue(error.message.isprintable())
        for agent in GOOD_IDS:
            self.assertIn(agent, parse_read_only_agent_digest({agent: 1}))

    def test_more_than_1000_entries_is_413(self):
        """R5.17."""
        self.assertEqual(len(parse_read_only_agent_digest({f"reader-{i}": 1 for i in range(1000)})), 1000)
        self.refused(parse_read_only_agent_digest, {f"reader-{i}": 1 for i in range(1001)}, 413)

    def test_an_entry_is_about_17_bytes(self):
        """Section 12: about 17 bytes each, the comma after it counted, so 300
        of them add about 5 KB to a repair message."""
        one, two = encode_json({"bob-frolic": 1}), encode_json({"bob-frolic": 1, "alice-frolic": 1})
        self.assertEqual(len(two) - len(one), 17)
        three_hundred = {f"reader-{i:05d}": 1 for i in range(300)}            # ids as long as `alice-frolic`
        self.assertEqual({len(agent) for agent in three_hundred}, {len("alice-frolic")})
        self.assertEqual(len(encode_json(three_hundred)), 300 * 17 + 1)
        self.assertLess(abs(len(encode_json(three_hundred)) - 5_000), 200)


class GossipMessageTest(Checks):
    """5.3, R5.39: `proto`, and one group object with all the message says."""

    def test_the_repair_request_of_5_3(self):
        msg = parse_gossip(REPAIR_REQUEST)
        self.assertEqual((msg.proto, msg.group, msg.sender), (5, "default", "alice"))
        self.assertEqual(msg.superuser_hash, SUPERUSER_HASH)
        self.assertEqual(msg.granges, {"alice": GrangeEntry(1763323200123, 418, False),
                                       "djp3": GrangeEntry(1763300000000, 77, False)})
        self.assertEqual(msg.digest, {"alice-web": (1, 12), "bob-docs": (2, 40)})
        self.assertEqual(msg.read_only_digest, {"alice-frolic": 1, "alice-grange-viz": 1})
        self.assertEqual((msg.key_entries, msg.statements), ((), ()))
        self.assertTrue(msg.is_repair)
        self.assertEqual(msg.to_json(), REPAIR_REQUEST)

    def test_the_push_of_one_statement_of_5_3(self):
        """Neither digest and no grange to tell of. With the statement of 4.5
        in it the push is 3779 bytes (5.3, and step 2 of 4.6)."""
        body = message_json(group_superuser_public_key_hash=SUPERUSER_HASH, lead_agent_statements=[STATEMENT])
        msg = parse_gossip(body)
        self.assertFalse(msg.is_repair)
        self.assertIsNone(msg.digest)
        self.assertIsNone(msg.read_only_digest)
        self.assertEqual((msg.granges, msg.key_entries), ({}, ()))
        self.assertEqual(msg.statements, (parse_statement(STATEMENT),))
        self.assertEqual(msg.to_json(), body)
        self.assertNotIn("lead_agent_digest", msg.to_json()["group"])
        self.assertNotIn("read_only_agent_digest", msg.to_json()["group"])
        self.assertEqual(msg.to_json()["group"]["lead_agent_statements"], [STATEMENT])     # as signed, nothing added
        self.assertEqual(len(encode_json(msg.to_json())), 3779)

    def test_all_that_is_left_at_the_top_is_proto(self):
        """R5.39: one group object, with these fields."""
        fields = ["name", "group_superuser_public_key_hash", "sending_grange", "granges", "key_entries",
                  "lead_agent_statements"]
        push = parse_gossip(message_json()).to_json()
        self.assertEqual((list(push), list(push["group"])), (["proto", "group"], fields))
        repair = parse_gossip(repair_json()).to_json()
        self.assertEqual(list(repair), ["proto", "group"])
        self.assertEqual(list(repair["group"]),
                         fields[:4] + ["lead_agent_digest", "read_only_agent_digest"] + fields[4:])
        self.assertEqual(list(REPAIR_REQUEST["group"]), list(repair["group"]))      # in the order 5.3 writes them

    def test_a_repair_has_both_digests_and_a_push_neither(self):
        """R5.10, R5.39: `lead_agent_digest` and `read_only_agent_digest` are
        in a repair, request or answer, and neither is in a push. A message
        with one of them and not the other is neither, and is malformed."""
        repair = parse_gossip(repair_json())
        self.assertTrue(repair.is_repair)
        self.assertEqual((repair.digest, repair.read_only_digest), ({}, {}))
        push = parse_gossip(message_json())
        self.assertFalse(push.is_repair)
        self.assertEqual((push.digest, push.read_only_digest), (None, None))
        for fields in ({"lead_agent_digest": {}}, {"read_only_agent_digest": {}},
                       {"lead_agent_digest": {"alice-web": [1, 12]}}, {"read_only_agent_digest": {"alice-frolic": 1}},
                       REPAIR_REQUEST["group"] | {"read_only_agent_digest": None},
                       {"lead_agent_digest": {"alice-web": [1, 12]}, "key_entries": [ENTRY]},
                       {"read_only_agent_digest": {"alice-frolic": 1}, "lead_agent_statements": [STATEMENT]}):
            self.refused(parse_gossip, message_json(**fields))
        # the repair request as it was before read-only agents, with the one digest it had
        old = copy.deepcopy(REPAIR_REQUEST)
        del old["group"]["read_only_agent_digest"]
        self.refused(parse_gossip, old)

    def test_the_two_digests_are_kept_apart(self):
        """R4.24, R5.40: an id means one thing among lead agents and another
        among read-only agents, so one id may be in both digests."""
        msg = parse_gossip(repair_json(lead_agent_digest={"alice-web": [3, 12]},
                                       read_only_agent_digest={"alice-web": 1}))
        self.assertEqual((msg.digest, msg.read_only_digest), ({"alice-web": (3, 12)}, {"alice-web": 1}))
        self.assertEqual(msg.to_json()["group"]["lead_agent_digest"], {"alice-web": [3, 12]})
        self.assertEqual(msg.to_json()["group"]["read_only_agent_digest"], {"alice-web": 1})

    def test_key_entries_holds_entries_of_both_kinds(self):
        """R4.24, R5.41: a read-only agent's entry is carried as a lead
        agent's is, in `key_entries`, and each is read as what it says it is.
        A removal of either kind travels there too (R4.23)."""
        entries = [ENTRY, read_only(ENTRY),
                   changed(read_only(ENTRY, "alice-grange-viz"), key_serial=2, public_key=None),
                   changed(ENTRY, lead_agent="alice-frolic")]
        for body in (message_json(key_entries=entries), repair_json(key_entries=entries)):
            msg = parse_gossip(body)
            self.assertEqual([(e.kind, e.agent_id, e.key_serial, e.removed) for e in msg.key_entries],
                             [(keys.LEAD_AGENT, "alice-web", 1, False),
                              (keys.READ_ONLY_AGENT, "alice-frolic", 1, False),
                              (keys.READ_ONLY_AGENT, "alice-grange-viz", 2, True),
                              (keys.LEAD_AGENT, "alice-frolic", 1, False)])
            self.assertEqual(msg.to_json()["group"]["key_entries"], entries)
            self.assertEqual(parse_gossip(decode_json(encode_json(msg.to_json()))), msg)

    def test_a_message_built_here_is_written_the_same_way(self):
        entry, stmt = parse_key_entry(ENTRY), parse_statement(STATEMENT)
        reader = parse_key_entry(read_only(ENTRY))
        msg = GossipMessage(proto=5, group="default", sender="djp3", granges={"djp3": GrangeEntry(1763323200123, 418)},
                            digest={"alice-web": (1, 12)}, read_only_digest={"alice-frolic": 1},
                            key_entries=(entry, reader), statements=(stmt,), superuser_hash=SUPERUSER_HASH)
        self.assertEqual(msg.to_json(), {"proto": 5, "group": {
            "name": "default", "group_superuser_public_key_hash": SUPERUSER_HASH, "sending_grange": "djp3",
            "granges": {"djp3": [1763323200123, 418, False]}, "lead_agent_digest": {"alice-web": [1, 12]},
            "read_only_agent_digest": {"alice-frolic": 1},
            "key_entries": [ENTRY, read_only(ENTRY)], "lead_agent_statements": [STATEMENT]}})
        self.assertEqual(parse_gossip(msg.to_json()), msg)

    def test_a_push_built_here_has_neither_digest(self):
        """R5.10."""
        push = GossipMessage(proto=5, group="default", sender="djp3", granges={},
                             key_entries=(parse_key_entry(read_only(ENTRY)),))
        self.assertFalse(push.is_repair)
        self.assertEqual(list(push.to_json()["group"]), ["name", "group_superuser_public_key_hash", "sending_grange",
                                                         "granges", "key_entries", "lead_agent_statements"])
        self.assertEqual(parse_gossip(push.to_json()), push)

    def test_round_trips_through_to_json(self):
        """A push, a repair request, and a repair answer (R5.10)."""
        push = message_json(granges={"alice": [1763323200123, 62, True]}, key_entries=[ENTRY, read_only(ENTRY)],
                            lead_agent_statements=[STATEMENT, EXAMPLE["statement_with_no_agents"]],
                            group_superuser_public_key_hash=SUPERUSER_HASH)
        answer = copy.deepcopy(REPAIR_REQUEST)
        answer["group"].update(sending_grange="djp3", key_entries=[ENTRY, read_only(ENTRY)],
                               lead_agent_statements=[EXAMPLE["statement_with_ten_agents"]])
        for body in (message_json(), push, REPAIR_REQUEST, answer, repair_json()):
            msg = parse_gossip(body)
            self.assertEqual(msg.to_json(), body)
            self.assertEqual(parse_gossip(msg.to_json()), msg)
            self.assertEqual(parse_gossip(decode_json(encode_json(msg.to_json()))), msg)
        self.assertTrue(parse_gossip(answer).is_repair)
        self.assertFalse(parse_gossip(push).is_repair)

    def test_a_message_without_its_group_object_is_400(self):
        """R5.39: a single group object, and not a name or a list of them."""
        group = message_json()["group"]
        for body in ({"proto": 5}, {"proto": 5, "group": "default"}, {"proto": 5, "group": None},
                     {"proto": 5, "group": [group]}, {"proto": 5, "groups": [group]}, {"proto": 5, "group": 7},
                     {"proto": 5, "group": []},
                     # the form of release 1.1.0, with the group's name at the top
                     {"proto": 5, "group": "default", "superuser_public_key_hash": None, "from": "alice",
                      "records": [], "key_entries": []},
                     {"proto": 5, **group}):
            self.refused(parse_gossip, body)

    def test_a_body_that_is_no_object_is_400(self):
        """R9.10."""
        for body in ([], None, "x", 3, True, [message_json()], [["proto", 5]]):
            self.refused(parse_gossip, body)

    def test_a_group_object_that_lacks_a_field_is_400(self):
        """R5.39: what a group object has. The two digests alone are for a
        repair only, and a repair has both (R5.10)."""
        for name in ("name", "group_superuser_public_key_hash", "sending_grange", "granges", "key_entries",
                     "lead_agent_statements"):
            for body in (repair_json(), message_json()):
                del body["group"][name]
                self.refused(parse_gossip, body)
        for name in ("lead_agent_digest", "read_only_agent_digest"):
            body = repair_json()
            del body["group"][name]
            self.refused(parse_gossip, body)
        self.assertFalse(parse_gossip(message_json()).is_repair)

    def test_a_field_of_the_wrong_type_is_400(self):
        """R9.10."""
        for fields in ({"name": 7}, {"name": None}, {"name": ["default"]}, {"sending_grange": None},
                       {"sending_grange": 7}, {"sending_grange": ["alice"]}, {"granges": []}, {"granges": None},
                       {"granges": "x"}, {"key_entries": {}}, {"key_entries": None}, {"key_entries": "x"},
                       {"lead_agent_statements": {}}, {"lead_agent_statements": None}, {"key_entries": [None]},
                       {"key_entries": ["x"]}, {"lead_agent_statements": [7]}, {"lead_agent_statements": [[]]}):
            self.refused(parse_gossip, message_json(**fields))
            self.refused(parse_gossip, repair_json(**fields))
        for fields in ({"lead_agent_digest": []}, {"lead_agent_digest": "x"}, {"lead_agent_digest": 7},
                       {"lead_agent_digest": {"alice-web": 1}}, {"read_only_agent_digest": []},
                       {"read_only_agent_digest": "x"}, {"read_only_agent_digest": 7},
                       {"read_only_agent_digest": {"alice-frolic": [1, 0]}},
                       {"read_only_agent_digest": {"alice-frolic": "1"}},
                       # each written as the other is
                       {"lead_agent_digest": {"alice-frolic": 1}, "read_only_agent_digest": {"alice-web": [1, 12]}}):
            self.refused(parse_gossip, repair_json(**fields))

    def test_the_hash_is_null_or_a_hash_and_it_must_be_there(self):
        """R5.34: `sha256:` and 64 hexadecimal digits, or null when the sender has no key."""
        self.assertIsNone(parse_gossip(message_json()).superuser_hash)
        with_one = parse_gossip(message_json(group_superuser_public_key_hash=SUPERUSER_HASH))
        self.assertEqual(with_one.superuser_hash, SUPERUSER_HASH)
        self.assertEqual(with_one.to_json()["group"]["group_superuser_public_key_hash"], SUPERUSER_HASH)
        for value in (SUPERUSER_HASH.upper(), SUPERUSER_HASH[:-1], SUPERUSER_HASH + "0", SUPERUSER_HASH[7:], "", 0,
                      False, [SUPERUSER_HASH], SUPERUSER, "sha256:" + "g" * 64, SUPERUSER_HASH + "\n"):
            self.refused(parse_gossip, message_json(group_superuser_public_key_hash=value))

    def test_the_hash_at_the_top_is_not_the_groups(self):
        """R5.39: it moved into the group object, and was renamed for it."""
        body = message_json()
        del body["group"]["group_superuser_public_key_hash"]
        body["superuser_public_key_hash"] = None
        self.refused(parse_gossip, body)
        body["group"]["superuser_public_key_hash"] = None
        self.refused(parse_gossip, body)

    def test_the_sender_is_sending_grange_and_not_from(self):
        """5.3: `sending_grange` is what `from` was."""
        body = message_json()
        del body["group"]["sending_grange"]
        body["group"]["from"] = "alice"
        self.refused(parse_gossip, body)

    def test_unknown_fields_are_dropped_not_rejected(self):
        """R9.10: at the top and in the group object. They are never relayed."""
        body = message_json(note="x", records=[], digest={"alice": [1, 2, 3, None]})
        body["group"]["from"] = "alice"
        body["extra"] = {"a": 1}
        body["superuser_public_key_hash"] = SUPERUSER_HASH
        msg = parse_gossip(body)
        self.assertEqual(msg.to_json(), message_json())
        self.assertFalse(msg.is_repair)

    def test_key_entries_and_statements_keep_their_order(self):
        """R5.41: each is taken in its order, whichever kind an entry is of."""
        statements = [changed(STATEMENT, statement_serial=n) for n in (14, 12, 13)]
        entries = [changed(ENTRY, key_serial=2), changed(read_only(ENTRY), key_serial=5), changed(ENTRY, key_serial=1),
                   changed(read_only(ENTRY), key_serial=4), changed(ENTRY, key_serial=3)]
        msg = parse_gossip(message_json(key_entries=entries, lead_agent_statements=statements))
        self.assertEqual([s.statement_serial for s in msg.statements], [14, 12, 13])
        self.assertEqual([e.key_serial for e in msg.key_entries], [2, 5, 1, 4, 3])
        self.assertEqual([e.read_only for e in msg.key_entries], [False, True, False, True, False])
        self.assertEqual(msg.to_json()["group"]["lead_agent_statements"], statements)
        self.assertEqual(msg.to_json()["group"]["key_entries"], entries)

    def test_a_key_entry_or_a_statement_for_another_group_than_its_object_is_400(self):
        """R5.39, R5.41: each sits in the object of the group it names."""
        self.assertEqual(len(parse_gossip(message_json(key_entries=[ENTRY], lead_agent_statements=[STATEMENT]))
                             .statements), 1)
        for fields in ({"key_entries": [ENTRY]}, {"lead_agent_statements": [STATEMENT]},
                       {"key_entries": [ENTRY], "lead_agent_statements": [STATEMENT]}):
            self.refused(parse_gossip, message_json(name="staging", **fields))
        self.refused(parse_gossip, message_json(key_entries=[ENTRY, changed(ENTRY, group="staging")]))
        self.assertEqual(len(parse_gossip(message_json(key_entries=[ENTRY, read_only(ENTRY)])).key_entries), 2)
        self.refused(parse_gossip, message_json(key_entries=[ENTRY, changed(read_only(ENTRY), group="staging")]))
        self.refused(parse_gossip, message_json(name="staging", key_entries=[read_only(ENTRY)]))
        self.refused(parse_gossip, message_json(lead_agent_statements=[STATEMENT, changed(STATEMENT, group="staging")]))
        self.refused(parse_gossip, message_json(key_entries=[ENTRY],
                                                lead_agent_statements=[changed(STATEMENT, group="staging")]))

    def test_a_key_entry_or_a_statement_that_is_not_well_formed_is_400(self):
        """R5.41: the whole message."""
        for fields in ({"key_entries": [{}]}, {"key_entries": [ENTRY, changed(ENTRY, key_serial=0)]},
                       {"key_entries": [{**ENTRY, "sig": ENTRY["sig"][:-4]}]},
                       {"key_entries": [without(ENTRY, "lead_agent")]},
                       # an entry with both names, and one with neither (R4.24)
                       {"key_entries": [ENTRY, changed(ENTRY, read_only_agent="alice-frolic")]},
                       {"key_entries": [read_only(ENTRY), without(read_only(ENTRY), "read_only_agent")]},
                       {"key_entries": [changed(read_only(ENTRY), key_serial=0)]},
                       {"key_entries": [STATEMENT]}, {"lead_agent_statements": [ENTRY]},
                       {"lead_agent_statements": [read_only(ENTRY)]},
                       {"lead_agent_statements": [{}]},
                       {"lead_agent_statements": [STATEMENT, changed(STATEMENT, statement_serial=0)]},
                       {"lead_agent_statements": [changed(STATEMENT, agents=[agent_json()] * 201)]},
                       {"lead_agent_statements": [changed(STATEMENT, agents=[agent_json(state="x" * 257)])]},
                       {"lead_agent_statements": [without(STATEMENT, "expires_at")]},
                       {"lead_agent_statements": [{**STATEMENT, "sig": ""}]}):
            self.refused(parse_gossip, message_json(**fields))
            self.refused(parse_gossip, repair_json(**fields))

    def test_at_the_caps_a_message_is_taken(self):
        """R5.17: 1000 entries in `granges`, 1000 in each digest, 200 key entries, 200 statements."""
        msg = parse_gossip(message_json(granges={f"g{i}": [1, 1, False] for i in range(1000)},
                                        lead_agent_digest={f"lead-{i}": [1, 0] for i in range(1000)},
                                        read_only_agent_digest={f"reader-{i}": 1 for i in range(1000)},
                                        key_entries=[ENTRY] * 200, lead_agent_statements=[STATEMENT] * 200))
        self.assertEqual((len(msg.granges), len(msg.digest), len(msg.read_only_digest), len(msg.key_entries),
                          len(msg.statements)), (1000, 1000, 1000, 200, 200))
        mixed = parse_gossip(message_json(key_entries=[ENTRY] * 100 + [read_only(ENTRY)] * 100))
        self.assertEqual(len(mixed.key_entries), 200)

    def test_over_a_cap_a_message_is_413(self):
        """R5.17. The 200 key entries are of both kinds together."""
        for fields in ({"granges": {f"g{i}": [1, 1, False] for i in range(1001)}},
                       {"key_entries": [ENTRY] * 201}, {"lead_agent_statements": [STATEMENT] * 201},
                       {"key_entries": [ENTRY] * 201, "lead_agent_statements": [STATEMENT] * 201},
                       {"key_entries": [read_only(ENTRY)] * 201},
                       {"key_entries": [ENTRY] * 101 + [read_only(ENTRY)] * 100}):
            self.refused(parse_gossip, message_json(**fields), 413)
            self.refused(parse_gossip, repair_json(**fields), 413)
        for fields in ({"lead_agent_digest": {f"lead-{i}": [1, 0] for i in range(1001)}},
                       {"read_only_agent_digest": {f"reader-{i}": 1 for i in range(1001)}},
                       {"lead_agent_digest": {f"lead-{i}": [1, 0] for i in range(1001)},
                        "read_only_agent_digest": {f"reader-{i}": 1 for i in range(1001)}}):
            self.refused(parse_gossip, repair_json(**fields), 413)

    def test_each_digest_has_its_own_cap(self):
        """R5.17: at most 1000 entries in `lead_agent_digest` and at most 1000
        in `read_only_agent_digest`, so 1000 of each is 2000 and is taken."""
        msg = parse_gossip(repair_json(lead_agent_digest={f"agent-{i}": [1, 0] for i in range(1000)},
                                       read_only_agent_digest={f"agent-{i}": 1 for i in range(1000)}))
        self.assertEqual((len(msg.digest), len(msg.read_only_digest)), (1000, 1000))

    def test_the_answer_to_a_grange_that_has_just_started_fits_at_the_design_size(self):
        """R5.17: 100 lead agents with 10 agents each, a statement of 4214
        bytes and a key entry of about 5.1 KB: about 932,000 bytes, inside the 1 MiB."""
        entry, stmt = parse_key_entry(ENTRY), parse_statement(EXAMPLE["statement_with_ten_agents"])
        answer = GossipMessage(proto=5, group="default", sender="bob", granges={}, digest={}, read_only_digest={},
                               key_entries=(entry,) * 100, statements=(stmt,) * 100, superuser_hash=SUPERUSER_HASH)
        size = len(encode_json(answer.to_json()))
        self.assertLess(abs(size - 932_000), 1_000)
        self.assertLess(size, 1 << 20)

    def test_about_twenty_read_only_agents_entries_fit_beside_it(self):
        """R5.17: with 300 read-only agents as well, about twenty of their
        entries fit in that answer. Here the answer has what it would have at
        that size: 100 granges, a digest of 100 lead agents, and a digest of
        300 read-only agents."""
        entry, stmt = parse_key_entry(ENTRY), parse_statement(EXAMPLE["statement_with_ten_agents"])
        reader = parse_key_entry(read_only(ENTRY))
        answer = GossipMessage(proto=5, group="default", sender="bob",
                               granges={f"grange-{i:03d}": GrangeEntry(1763323200123, 418) for i in range(100)},
                               digest={f"lead-{i:05d}": (1, 12) for i in range(100)},
                               read_only_digest={f"reader-{i:05d}": 1 for i in range(300)},
                               key_entries=(entry,) * 100, statements=(stmt,) * 100, superuser_hash=SUPERUSER_HASH)
        room = (1 << 20) - len(encode_json(answer.to_json()))
        fit = room // (len(encode_json(reader.to_json())) + 1)                      # each with its comma
        self.assertLess(abs(fit - 20), 3)
        answer.key_entries += (reader,) * fit
        self.assertLessEqual(len(encode_json(answer.to_json())), 1 << 20)
        answer.key_entries += (reader,)
        self.assertGreater(len(encode_json(answer.to_json())), 1 << 20)

    def test_an_id_that_breaks_the_rule_is_400_in_each_place_a_message_has_one(self):
        """R5.28: the group's `name`, `sending_grange`, the id of each entry in
        `granges`, in `lead_agent_digest`, and in `read_only_agent_digest`, and
        `group` and `lead_agent` or `read_only_agent` in each key entry and each
        statement. The refusal goes back over the wire and into a log, so it
        does not repeat what it refuses."""
        for bad in BAD_IDS:
            places = (message_json(name=bad),
                      message_json(sending_grange=bad),
                      message_json(granges={"djp3": [1, 1, False], bad: [1, 1, False]}),
                      repair_json(lead_agent_digest={"alice-web": [1, 12], bad: [1, 1]}),
                      repair_json(read_only_agent_digest={"alice-frolic": 1, bad: 1}),
                      message_json(key_entries=[ENTRY, changed(ENTRY, group=bad)]),
                      message_json(key_entries=[ENTRY, changed(ENTRY, lead_agent=bad)]),
                      message_json(key_entries=[ENTRY, changed(read_only(ENTRY), group=bad)]),
                      message_json(key_entries=[ENTRY, changed(read_only(ENTRY), read_only_agent=bad)]),
                      message_json(lead_agent_statements=[STATEMENT, changed(STATEMENT, group=bad)]),
                      message_json(lead_agent_statements=[STATEMENT, changed(STATEMENT, lead_agent=bad)]),
                      message_json(name=bad, key_entries=[changed(ENTRY, group=bad)]),
                      message_json(name=bad, lead_agent_statements=[changed(STATEMENT, group=bad)]))
            for place, body in enumerate(places):
                with self.assertRaises(ValidationError, msg=(bad[:20], place)) as cm:
                    parse_gossip(body)
                self.assertEqual(cm.exception.status, 400, (bad[:20], place))
                self.assertTrue(cm.exception.message.isprintable(), (bad[:20], place))
                self.assertLess(len(cm.exception.message), 200)

    def test_every_id_a_grange_may_have_itself_is_taken_from_another(self):
        """R5.28: no working grange is refused by the rule."""
        for name in GOOD_IDS:
            Config.from_env({"GRANGE_ID": name})
            msg = parse_gossip(message_json(name=name, sending_grange=name, granges={name: [1, 1, False]},
                                            lead_agent_digest={name: [1, 1]}, read_only_agent_digest={name: 1},
                                            key_entries=[changed(ENTRY, group=name, lead_agent=name),
                                                         changed(read_only(ENTRY), group=name, read_only_agent=name)],
                                            lead_agent_statements=[changed(STATEMENT, group=name, lead_agent=name)]))
            self.assertEqual((msg.group, msg.sender, list(msg.granges), list(msg.digest)), (name, name, [name], [name]))
            self.assertEqual(list(msg.read_only_digest), [name])
            self.assertEqual((msg.key_entries[0].lead_agent, msg.statements[0].lead_agent), (name, name))
            self.assertEqual((msg.key_entries[1].agent_id, msg.key_entries[1].read_only), (name, True))

    def test_a_lone_surrogate_in_an_id_is_400(self):
        for body in (message_json(sending_grange="a\udc80"), message_json(name="g\udc80"),
                     message_json(granges={"a\udc80": [1, 1, False]}),
                     repair_json(lead_agent_digest={"a\udc80": [1, 1]}),
                     repair_json(read_only_agent_digest={"a\udc80": 1}),
                     message_json(key_entries=[changed(read_only(ENTRY), read_only_agent="a\udc80")])):
            self.refused(parse_gossip, body)


class GossipHeaderTest(Checks):
    """What is looked at before the rest of a message (R5.11, R5.34, R5.39):
    its `proto`, the name of its group, and the hash its sender gives."""

    def test_the_header_of_a_message(self):
        self.assertEqual(gossip_header(REPAIR_REQUEST), (5, "default", SUPERUSER_HASH))
        self.assertEqual(gossip_header(message_json(name="staging")), (5, "staging", None))

    def test_another_proto_is_told_whatever_the_rest_holds(self):
        """R5.11: so that a message in another form is answered 409 and not 400."""
        for body in ({"proto": 2, "group": "default", "from": "alice", "records": []}, {"proto": 3},
                     {"proto": 2, "group": {"name": "Not An Id"}}, {"proto": 1, "group": []},
                     # a message with `proto` 4, from before read-only agents (R4.24)
                     {**message_json(lead_agent_digest={}), "proto": 4}, {"proto": 4}, {"proto": 6, "group": {}}):
            self.assertEqual(gossip_header(body)[0], body["proto"])
            self.assertNotEqual(body["proto"], 5)

    def test_a_message_of_this_proto_needs_its_group_object_and_a_name_that_is_an_id(self):
        """R5.39, R5.28."""
        for body in ([], "x", {"proto": 5}, {"proto": 5, "group": "default"}, {"proto": 5, "group": []},
                     {"proto": 5, "group": {}}, {"proto": 5, "group": {"name": "Default"}},
                     {"proto": 5, "group": {"name": None}}, {"proto": 5, "group": {"name": "bob\x1b[2J"}}):
            self.refused(gossip_header, body)


if __name__ == "__main__":
    unittest.main()
