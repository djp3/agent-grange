"""Read-only agents (R4.24), as the second bullet of R10.9 asks for them.

A read-only agent is a program that reads a grange and puts nothing on a board, such as frolic or grange-viz.
Its group's super user signs its key as a lead agent's is signed, in a key entry that names it under
`read_only_agent`, over a text with a first line of its own. A grange remembers such entries apart from lead
agents', carries them by gossip in `key_entries` with their serials in `read_only_agent_digest`, and checks
the agent's calls against the key it remembers. These tests hold the code to what the requirements say of
that: the entry and its removal, well formed and verified; an entry with both names, or with neither; an
entry of one kind under the other kind's name; the sizes R4.24 gives for its example; how a grange remembers
them, and what taking one does not do; the cap; the digest and a repair; the push that follows a higher
serial; the calls a grange takes and refuses under the key; and what `/v1/mesh` and `/v1/mesh/gossip` show.

The removal of a read-only agent's key through `DELETE /v1/key` has its tests with the other removals, in
test_removal.py, and a signed call in test_signed_calls.py. The keys are real ML-DSA-44 keys made for the run.
"""
from __future__ import annotations

import copy
import email.message
import json
import unittest
from dataclasses import replace
from pathlib import Path

from grange import calls, keys
from grange.api_gossip import GossipApp, parse_reply
from grange.api_local import LocalApp
from grange.calls import Caller
from grange.clock import FakeClock
from grange.gossip import Core
from grange.model import GossipMessage, ValidationError, encode_json, parse_gossip, parse_key_entry
from grange.state import KEY, Refusal
from grange.stats import Stats

from helpers import GROUP, agent, board, make_store, repair, superuser
from keysupport import EXAMPLE, Lead, Reader, Signer, needs_openssl

PROTO = 5                                   # 5.3
PER_MESSAGE = 200                           # R5.17: key entries in one message
SOURCE = "100.64.0.9:7789"                  # the address a message came from
ALICE_IP = "100.64.0.6"
BUILD = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
TLS_HASH = "sha256:" + "5be1" * 16      # the hash of a TLS key, as a running grange gives it (R5.51)
REQUIREMENTS = Path(__file__).resolve().parent.parent.parent / "docs" / "requirements.md"   # not in the image
LEAD, READ_ONLY = keys.LEAD_AGENT, keys.READ_ONLY_AGENT
NAME = {LEAD: "lead_agent", READ_ONLY: "read_only_agent"}      # what the id is under, in an entry of each kind
EXAMPLE_KEY = EXAMPLE["key_entry"]["signed"]["public_key"]     # the key of the entry of 4.4, which R4.24 shows again


def compact(obj) -> bytes:
    """Compact JSON, which is what the sizes in 4.4 and R4.24 are of."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def renamed(body: dict) -> dict:
    """An entry or a removal, as JSON, with its id under the other kind's name, in the same place, and nothing
    else changed."""
    other = {"lead_agent": "read_only_agent", "read_only_agent": "lead_agent"}
    return {"signed": {other.get(name, name): value for name, value in body["signed"].items()}, "sig": body["sig"]}


def message(entries=(), statements=(), group=GROUP, sender="erin", digest=None, read_only_digest=None):
    """A gossip message as it reaches a Store: a push, or a repair when it has its two digests (R5.10)."""
    if (digest is None) != (read_only_digest is None):
        digest, read_only_digest = digest or {}, read_only_digest or {}
    return GossipMessage(proto=PROTO, group=group, sender=sender, digest=digest, read_only_digest=read_only_digest,
                         granges={}, key_entries=tuple(entries), statements=tuple(statements))


def as_headers(pairs: dict) -> email.message.Message:
    """The headers of a call as a grange reads them: by name, without regard to case (R5.44)."""
    headers = email.message.Message()
    for name, value in pairs.items():
        headers[name] = value
    return headers


@needs_openssl
class ReadOnlyCase(unittest.TestCase):
    """Don's grange, `djp3`, which carries `default` with Don's key for its super user. `alice-frolic` is
    Alice's frolic, a read-only agent, and `alice-web` her lead agent."""
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.don, cls.outsider = Signer(), Signer()

    def setUp(self):
        self.clock = FakeClock()
        self.s = self.grange("djp3")
        self.frolic = Reader(self.don, "alice-frolic")
        self.lead = Lead(self.don, "alice-web")

    def grange(self, gid: str):
        """Another grange of `default`, on the same clock."""
        return make_store(gid, self.clock, superuser_key=self.don.public)

    def soon(self, store=None) -> int:
        return (store or self.s).now_ms() + 300_000

    def entry(self, reader: str = "alice-frolic", store=None):
        """What a grange remembers for a read-only agent."""
        return (store or self.s).key_entry(GROUP, reader, READ_ONLY)

    def rows(self, store=None) -> list:
        return (store or self.s).mesh_view(GROUP)["read_only_agents"]

    def digests(self, store=None) -> tuple:
        """(the digest of lead agents, the digest of read-only agents), as a repair sends them."""
        request = (store or self.s).repair_request(GROUP)
        return request.digest, request.read_only_digest

    def refusal(self, fn, *args, **kwargs) -> Refusal:
        with self.assertRaises(Refusal) as caught:
            fn(*args, **kwargs)
        return caught.exception

    def on_the_board(self, lead=None, serial=None, store=None):
        """A lead agent's entry is remembered and a statement of it held. Returns the statement."""
        lead, store = lead or self.lead, store or self.s
        store.put_key(lead.entry)
        stmt = lead.statement(self.soon(store), [agent("acme-web-pr-98 fix tests", account="alice")], serial=serial)
        store.put_statement(stmt)
        self.assertIn(lead.id, board(store))
        return stmt

    def boards(self, store=None) -> tuple:
        """All that a reader of the board is told, and all that is remembered of lead agents: the cursor,
        the board, the lead agents' rows of `/v1/mesh`, and their digest."""
        store = store or self.s
        return store.cursor, store.picture(GROUP), store.mesh_view(GROUP)["lead_agents"], self.digests(store)[0]


# ------------------------------------------------------------------------------------------- the entry itself

class TheEntryTest(ReadOnlyCase):
    """R4.24 with R4.10 to R4.12: the form of the entry and of its removal, the signed text, and the check."""

    def test_it_has_read_only_agent_where_a_lead_agents_entry_has_lead_agent(self):
        """R4.24, R4.11: the same five fields in the same order, and `sig` beside them."""
        body = self.frolic.entry.to_json()
        self.assertEqual(list(body), ["signed", "sig"])
        self.assertEqual(list(body["signed"]),
                         ["format_version", "group", "read_only_agent", "key_serial", "public_key"])
        self.assertEqual(body["signed"], {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic",
                                          "key_serial": 1, "public_key": self.frolic.signer.public})
        self.assertNotIn("lead_agent", body["signed"])
        parsed = parse_key_entry(json.loads(compact(body)))
        self.assertEqual(parsed, self.frolic.entry)
        self.assertEqual((parsed.kind, parsed.read_only, parsed.removed, parsed.agent_id),
                         (READ_ONLY, True, False, "alice-frolic"))
        self.assertEqual(parsed.to_json(), body)
        with self.assertRaises(AttributeError):                     # it names no lead agent
            parsed.lead_agent
        lead = parse_key_entry(self.lead.entry.to_json())
        self.assertEqual((lead.kind, lead.read_only, lead.lead_agent), (LEAD, False, "alice-web"))
        self.assertEqual(list(lead.to_json()["signed"]),
                         ["format_version", "group", "lead_agent", "key_serial", "public_key"])

    def test_the_signed_text_is_the_five_lines_of_r4_10_with_a_first_line_of_its_own(self):
        """R4.24: `agent-grange read-only key v1`, then the group, the id, the serial, and the key as the entry
        writes it. Built from the fields, so the order and the spacing of the JSON do not matter."""
        key = self.frolic.signer.public
        text = self.frolic.entry.signed_text()
        self.assertEqual(text, ("agent-grange read-only key v1\ndefault\nalice-frolic\n1\n" + key + "\n").encode())
        self.assertEqual(text.count(b"\n"), 5)
        body = self.frolic.entry.to_json()
        shuffled = {"sig": body["sig"], "signed": dict(reversed(list(body["signed"].items())))}
        again = parse_key_entry(json.loads(json.dumps(shuffled, indent=4)))
        self.assertEqual((again, again.signed_text()), (self.frolic.entry, text))
        self.assertTrue(again.verified_by(self.don.public))

    def test_the_sizes_r4_24_gives_for_its_example(self):
        """R4.24: for the entry it shows, `alice-frolic` in `default` with serial 1 and the key of the entry of
        4.4, the text is 1816 bytes and the entry is 5112 bytes as compact JSON. For its removal, serial 2,
        the text is 61 bytes and the removal is 3352 bytes."""
        entry = self.don.read_only_entry("alice-frolic", "default", EXAMPLE_KEY, 1)
        removal = self.don.read_only_removal("alice-frolic", "default", 2)
        self.assertEqual(entry.signed_text().decode(),
                         "agent-grange read-only key v1\ndefault\nalice-frolic\n1\n" + EXAMPLE_KEY + "\n")
        self.assertEqual(removal.signed_text(), b"agent-grange read-only key removal v1\ndefault\nalice-frolic\n2\n")
        self.assertEqual((len(entry.signed_text()), len(compact(entry.to_json()))), (1816, 5112))
        self.assertEqual((len(removal.signed_text()), len(compact(removal.to_json()))), (61, 3352))
        self.assertEqual((len(encode_json(entry.to_json())), len(encode_json(removal.to_json()))), (5112, 3352))
        self.assertTrue(entry.verified_by(self.don.public))
        self.assertTrue(removal.verified_by(self.don.public))

    def test_they_are_the_sizes_of_a_lead_agents_and_the_longer_names_more(self):
        """4.4, R4.23, R4.24: a lead agent's entry is 5104 bytes over a text of 1803, and its removal 3344
        over a text of 48. `read_only_agent` is five characters longer than `lead_agent`, `alice-frolic`
        three longer than `alice-web`, and the first line of each text ten longer."""
        lead_entry = parse_key_entry(EXAMPLE["key_entry"])
        lead_removal = self.don.removal("alice-web", "default", 2)
        self.assertEqual((len(lead_entry.signed_text()), len(compact(lead_entry.to_json()))), (1803, 5104))
        self.assertEqual((len(lead_removal.signed_text()), len(compact(lead_removal.to_json()))), (48, 3344))
        self.assertEqual((len("read_only_agent") - len("lead_agent"), len("alice-frolic") - len("alice-web")), (5, 3))
        self.assertEqual((1816 - 1803, 61 - 48, 5112 - 5104, 3352 - 3344), (13, 13, 8, 8))

    @unittest.skipUnless(REQUIREMENTS.is_file(), "the requirements are not in the image")
    def test_the_requirements_print_this_entry_and_these_numbers(self):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        start = text.index("- **R4.24** ")
        rule = text[start:text.index("### 4.5 Statement", start)]
        self.assertIn('      "read_only_agent": "alice-frolic",\n      "key_serial": 1,\n', rule)
        self.assertIn("  agent-grange read-only key v1\n  default\n  alice-frolic\n  1\n", rule)
        for shown in ("`agent-grange read-only key v1`", "`agent-grange read-only key removal v1`", "1816 bytes",
                      "5112 bytes", "61 bytes", "3352 bytes", "at most 1000"):
            self.assertIn(shown, " ".join(rule.split()))

    def test_its_removal_is_the_same_entry_with_null_for_its_key(self):
        """R4.24, R4.23: the field is there either way, and the text is four lines that begin
        `agent-grange read-only key removal v1`."""
        removal = self.frolic.removal()
        body = removal.to_json()
        self.assertEqual(body["signed"], {"format_version": 1, "group": "default", "read_only_agent": "alice-frolic",
                                          "key_serial": 2, "public_key": None})
        self.assertIn(b'"public_key":null', compact(body))
        parsed = parse_key_entry(json.loads(compact(body)))
        self.assertEqual(parsed, removal)
        self.assertEqual((parsed.kind, parsed.removed, parsed.public_key_hash()), (READ_ONLY, True, None))
        self.assertEqual(parsed.signed_text(), b"agent-grange read-only key removal v1\ndefault\nalice-frolic\n2\n")
        self.assertTrue(parsed.verified_by(self.don.public))
        gone = copy.deepcopy(body)
        del gone["signed"]["public_key"]
        with self.assertRaises(ValidationError) as caught:
            parse_key_entry(gone)
        self.assertEqual(caught.exception.status, 400)

    def test_an_entry_and_its_removal_do_not_pass_for_each_other(self):
        """R4.23 as R4.24 has it hold: the first line of a removal's text is its own, so the signature of a
        removal is that of no entry with a key, and the other way round."""
        entry = self.don.read_only_entry("alice-frolic", key_serial=2)
        removal = self.don.read_only_removal("alice-frolic", key_serial=2)
        self.assertFalse(replace(entry, public_key=None).verified_by(self.don.public))
        self.assertFalse(replace(removal, public_key=entry.public_key).verified_by(self.don.public))
        self.assertFalse(replace(entry, sig=removal.sig).verified_by(self.don.public))

    def test_it_is_well_formed_by_the_rules_of_r4_11(self):
        """R4.11, R4.24: `read_only_agent` is under the rule `lead_agent` is under, and every other field is
        held as in a lead agent's entry. Each way of not being one is 400, and a refusal repeats neither
        long string."""
        body = self.frolic.entry.to_json()
        key, sig = body["signed"]["public_key"], body["sig"]

        def changed(**fields) -> dict:
            out = copy.deepcopy(body)
            out["signed"].update(fields)
            return out

        cases = [changed(read_only_agent=bad) for bad in ("Alice-frolic", "", "alice-frolic\n", "alice frolic",
                                                          "-alice", "alice-", "a" * 57, "bob\x1b[2J", None, 7,
                                                          ["alice-frolic"])]
        cases += [changed(group=bad) for bad in ("Default", "", None, "default\n")]
        cases += [changed(format_version=bad) for bad in (0, 2, "1", True, None)]
        cases += [changed(key_serial=bad) for bad in (0, -1, "1", True, 1.5, None, 9007199254740992)]
        cases += [changed(public_key=bad) for bad in (key[:-1], key + "A", key[len("ml-dsa-44:"):], "", 0, False, sig)]
        cases += [{**body, "sig": bad} for bad in (sig[:-1], sig + "=", "", None, key)]
        cases += [{"signed": body["signed"]}, {"sig": sig}, {"signed": None, "sig": sig}]
        for name in ("format_version", "group", "key_serial", "public_key"):
            missing = copy.deepcopy(body)
            del missing["signed"][name]
            cases.append(missing)
        for case in cases:
            with self.assertRaises(ValidationError, msg=repr(case)[:100]) as caught:
                parse_key_entry(case)
            self.assertEqual(caught.exception.status, 400)
            self.assertLess(len(caught.exception.message), 200)
            self.assertTrue(caught.exception.message.isprintable())
        for serial in (1, 2, 20261227, 9007199254740991):
            self.assertEqual(parse_key_entry(changed(key_serial=serial)).key_serial, serial)
        for good in ("a", "7", "alice-grange-viz", "a--b", "0" * 56):
            self.assertEqual(parse_key_entry(changed(read_only_agent=good)).agent_id, good)
        extra = changed(issued="2026-12-27", reads="everything")       # any other field is dropped (R9.10)
        extra["note"] = "x"
        self.assertEqual(parse_key_entry(extra).to_json(), body)

    def test_an_entry_with_both_names_and_one_with_neither_is_not_well_formed(self):
        """R4.11, R4.24: an entry names a lead agent or a read-only agent. One with both names, whichever ids
        they give, or with neither, is refused with 400, a removal as much as an entry with a key; and it is
        refused though the super user signed what one of its two names says."""
        for signed in (self.frolic.entry, self.lead.entry, self.don.read_only_removal("alice-frolic"),
                       self.don.removal("alice-web")):
            body = signed.to_json()
            mine, others = NAME[signed.kind], NAME[READ_ONLY if signed.kind == LEAD else LEAD]
            neither = copy.deepcopy(body)
            del neither["signed"][mine]
            cases = [neither]
            for other_id in (signed.agent_id, "bob-docs", None, "Not An Id"):
                both = copy.deepcopy(body)
                both["signed"][others] = other_id
                cases.append(both)
            for case in cases:
                with self.assertRaises(ValidationError, msg=repr(case["signed"])[:120]) as caught:
                    parse_key_entry(case)
                self.assertEqual(caught.exception.status, 400)
                self.assertLess(len(caught.exception.message), 200)
            self.assertTrue(parse_key_entry(body).verified_by(self.don.public))

    def test_such_an_entry_is_refused_wherever_it_is_sent(self):
        """R5.29, R5.43, R5.41: 400 from `PUT /v1/key` and from `DELETE /v1/key`, before anything is asked of
        the entry; and a gossip message that carries one is refused whole with 400, with nothing merged and
        nothing counted, the good entry beside it included."""
        local = LocalApp(self.s, Stats(self.clock), BUILD, tls_public_key_hash=TLS_HASH)
        stats = Stats(self.clock)
        gossip = GossipApp(self.s, None, stats, self.s.cfg, allow_source=lambda ip: True)
        both, neither = self.frolic.entry.to_json(), self.frolic.entry.to_json()
        both["signed"]["lead_agent"] = "alice-frolic"
        del neither["signed"]["read_only_agent"]
        gone_both, gone_neither = copy.deepcopy(both), copy.deepcopy(neither)
        gone_both["signed"]["public_key"] = gone_neither["signed"]["public_key"] = None
        for bad, route in ((both, local.put_key), (neither, local.put_key),
                           (gone_both, local.remove_key), (gone_neither, local.remove_key)):
            with self.assertRaises(ValidationError) as caught:
                route(bad, superuser())
            self.assertEqual(caught.exception.status, 400)
            wire = {"proto": 5, "group": {
                "name": "default", "group_superuser_public_key_hash": self.s.cfg.superuser_hash("default"),
                "sending_grange": "alice", "granges": {"alice": [1763323200123, 418, False]},
                "key_entries": [self.lead.entry.to_json(), bad], "lead_agent_statements": []}}
            status, answer = gossip.handle(ALICE_IP, encode_json(wire))
            self.assertEqual(status, 400)
            self.assertTrue(answer["error"])
        self.assertEqual(set(stats.snapshot()["rejected"].values()), {0})
        self.assertEqual((self.digests(), self.s.grange_ids(GROUP), self.s.events), (({}, {}), set(), []))

    def test_it_is_verified_against_the_key_of_its_groups_super_user(self):
        """R4.12, R4.24: over its own text. Another key verifies nothing, a grange with no super user key for
        the group verifies nothing, and nothing in the entry can be changed after it was signed."""
        entry = self.frolic.entry
        self.assertTrue(entry.verified_by(self.don.public))
        self.assertFalse(entry.verified_by(self.outsider.public))
        self.assertFalse(entry.verified_by(""))
        self.assertFalse(self.outsider.read_only_entry("alice-frolic").verified_by(self.don.public))
        for other in (replace(entry, agent_id="alice-grange-viz"), replace(entry, group="staging"),
                      replace(entry, key_serial=2), replace(entry, public_key=Signer().public),
                      replace(entry, sig=self.don.read_only_entry("alice-frolic").sig)):
            self.assertFalse(other.verified_by(self.don.public), other)
        removal = self.frolic.removal()
        self.assertTrue(removal.verified_by(self.don.public))
        for other in (replace(removal, agent_id="alice-grange-viz"), replace(removal, group="staging"),
                      replace(removal, key_serial=3)):
            self.assertFalse(other.verified_by(self.don.public), other)

    def test_an_entry_of_each_kind_fails_to_verify_when_its_name_is_changed_for_the_others(self):
        """R4.24, with its example: change `read_only_agent` to `lead_agent` in the entry and it no longer
        verifies, since the first line of its text is then another. So nobody turns a key that was signed
        for reading into one that puts agents on a board by renaming a field, and a lead agent's entry
        cannot be passed off as a read-only agent's. A removal goes the same way."""
        for signed in (self.frolic.entry, self.lead.entry, self.don.read_only_removal("alice-frolic"),
                       self.don.removal("alice-web")):
            body = signed.to_json()
            self.assertTrue(parse_key_entry(body).verified_by(self.don.public))
            other = parse_key_entry(renamed(body))                  # well formed, and of the other kind
            self.assertEqual({other.kind, signed.kind}, {LEAD, READ_ONLY})
            self.assertEqual((other.agent_id, other.key_serial, other.public_key, other.sig),
                             (signed.agent_id, signed.key_serial, signed.public_key, signed.sig))
            self.assertNotEqual(other.signed_text().split(b"\n")[0], signed.signed_text().split(b"\n")[0])
            self.assertEqual(other.signed_text().split(b"\n")[1:], signed.signed_text().split(b"\n")[1:])
            self.assertFalse(other.verified_by(self.don.public), other.kind)

    def test_a_grange_takes_no_entry_under_the_other_kinds_name(self):
        """R4.24, R5.29, R5.43, R5.41: put, it is refused with 403, `signature_invalid`; in a gossip message
        it has the whole message refused with 403, counted as `rejected.key`. Nothing is remembered."""
        for signed in (self.frolic.entry, self.lead.entry, self.don.read_only_removal("alice-frolic"),
                       self.don.removal("alice-web")):
            other = parse_key_entry(renamed(signed.to_json()))
            put = self.s.remove_key if other.removed else self.s.put_key
            refusal = self.refusal(put, other)
            self.assertEqual((refusal.status, refusal.reason), (403, "signature_invalid"))
            for take, digest in ((self.s.take_push, None), (self.s.answer_repair, {}),
                                 (self.s.take_repair_response, {})):
                refusal = self.refusal(take, message(entries=[other], digest=digest), SOURCE)
                self.assertEqual((refusal.status, refusal.counter), (403, "key"))
        self.assertEqual((self.digests(), self.rows(), self.s.events), (({}, {}), [], []))


# ------------------------------------------------------------------------------------------ remembered apart

class RememberedApartTest(ReadOnlyCase):
    """R4.24, R4.14: a grange remembers read-only agents' entries in a list of their own, by the rules it
    remembers lead agents' by; an id means one thing in the one list and another in the other; and there is
    no statement, so taking an entry or a removal drops nothing and moves no cursor."""

    def test_an_entry_put_is_remembered_among_read_only_agents_and_not_among_lead_agents(self):
        """R4.24, R5.30, R5.33: remembered, pushed, shown in `/v1/mesh` under `read_only_agents`, and on no
        board."""
        self.assertTrue(self.s.put_key(self.frolic.entry))
        self.assertEqual(self.entry(), self.frolic.entry)
        self.assertIsNone(self.s.key_entry(GROUP, "alice-frolic"))                  # no lead agent of that id
        self.assertIsNone(self.s.key_entry(GROUP, "alice-frolic", LEAD))
        self.assertEqual(self.digests(), ({}, {"alice-frolic": 1}))
        view = self.s.mesh_view(GROUP)
        self.assertEqual((view["lead_agents"], [row["read_only_agent"] for row in view["read_only_agents"]]),
                         ([], ["alice-frolic"]))
        self.assertEqual((board(self.s), self.s.cursor), ({}, 1))
        (event,) = self.s.events
        self.assertEqual((event.kind, event.group, event.key_entry, event.source),
                         (KEY, GROUP, self.frolic.entry, None))

    def test_one_from_gossip_is_taken_when_none_is_remembered(self):
        """R4.14: and remembered in the same list."""
        self.assertEqual(self.s.take_push(message(entries=[self.frolic.entry]), SOURCE), 1)
        self.assertEqual((self.entry(), self.s.key_entry(GROUP, "alice-frolic")), (self.frolic.entry, None))
        (event,) = self.s.events
        self.assertEqual((event.kind, event.key_entry, event.source), (KEY, self.frolic.entry, SOURCE))
        self.assertEqual(self.s.cursor, 1)

    def test_a_higher_serial_takes_its_place_and_a_lower_one_is_refused_or_passed_over(self):
        """R4.14, R5.29: put, an entry is taken when its serial is not lower; from gossip, when it is higher.
        A lower one is refused with 409 when it is put, with the serial remembered, and passed over from
        gossip."""
        first = self.frolic.entry
        self.s.put_key(first)
        second = self.frolic.new_key()
        self.assertTrue(self.s.put_key(second))
        self.assertEqual(self.entry(), second)
        third = self.frolic.new_key()
        self.assertEqual(self.s.take_push(message(entries=[third]), SOURCE), 1)
        self.assertEqual((self.entry(), self.digests()[1]), (third, {"alice-frolic": 3}))
        for older in (first, second):
            refusal = self.refusal(self.s.put_key, older)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (409, "key_serial_lower", {"key_serial_remembered": 3}))
            self.assertEqual(self.s.take_push(message(entries=[older]), SOURCE), 0)
        self.assertEqual(self.entry(), third)

    def test_the_same_entry_again_changes_nothing(self):
        """R4.14, R5.30: the serial and the key make the same entry, whatever the bytes of its signature. Put
        again it is pushed again; from gossip it is passed over."""
        self.s.put_key(self.frolic.entry)
        again = self.don.read_only_entry("alice-frolic", public_key=self.frolic.signer.public)
        self.assertNotEqual(again.sig, self.frolic.entry.sig)
        events = len(self.s.events)
        self.assertFalse(self.s.put_key(again))
        self.assertEqual(self.entry(), self.frolic.entry)
        self.assertEqual([(e.kind, e.key_entry) for e in self.s.events[events:]], [(KEY, self.frolic.entry)])
        self.assertEqual(self.s.take_push(message(entries=[again, self.frolic.entry]), SOURCE), 0)
        self.assertEqual(len(self.s.events), events + 1)

    def test_a_removal_is_remembered_as_its_newest_entry(self):
        """R4.24, R4.23: taken with a higher serial, put or from gossip, and with none remembered. From then
        on the read-only agent has no key here; the entry that was removed is refused when put and passed
        over from gossip; and an entry with a serial higher still gives it a key again."""
        self.s.put_key(self.frolic.entry)
        gone = self.frolic.removal()
        self.assertTrue(self.s.remove_key(gone))
        self.assertEqual((self.entry(), self.digests()[1]), (gone, {"alice-frolic": 2}))
        refusal = self.refusal(self.s.put_key, self.frolic.entry)
        self.assertEqual((refusal.status, refusal.reason), (409, "key_serial_lower"))
        tied = self.don.read_only_entry("alice-frolic", public_key=self.frolic.signer.public, key_serial=2)
        refusal = self.refusal(self.s.put_key, tied)                # the removal gives way only to a higher serial
        self.assertEqual((refusal.status, refusal.reason), (409, "key_serial_not_higher"))
        self.assertEqual(self.s.take_push(message(entries=[self.frolic.entry, tied]), SOURCE), 0)
        self.assertEqual(self.entry(), gone)
        behind, fresh = self.grange("bob"), self.grange("carol")
        behind.put_key(self.frolic.entry)
        for store in (behind, fresh):                               # from gossip, with an entry and with none
            self.assertEqual(store.take_push(message(entries=[gone]), SOURCE), 1)
            self.assertEqual(self.entry(store=store), gone)
        back = self.frolic.new_key()
        self.assertTrue(self.s.put_key(back))
        self.assertEqual((self.entry(), back.key_serial, back.removed), (back, 3, False))

    def test_an_id_means_one_thing_among_lead_agents_and_another_among_read_only_agents(self):
        """R4.24: each with its own serials. The lead agent `alice-web` has serial 3, the read-only agent
        `alice-web` serial 1, and each is found, listed, and counted among its own kind."""
        lead, namesake = Lead(self.don, "alice-web", key_serial=3), Reader(self.don, "alice-web")
        self.s.put_key(lead.entry)
        self.s.put_key(namesake.entry)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.entry("alice-web")), (lead.entry, namesake.entry))
        self.assertEqual(self.digests(), ({"alice-web": (3, 0)}, {"alice-web": 1}))
        view = self.s.mesh_view(GROUP)
        self.assertEqual([(row["lead_agent"], row["key_serial"]) for row in view["lead_agents"]], [("alice-web", 3)])
        self.assertEqual([(row["read_only_agent"], row["key_serial"]) for row in view["read_only_agents"]],
                         [("alice-web", 1)])
        self.assertNotEqual(view["lead_agents"][0]["public_key_hash"], view["read_only_agents"][0]["public_key_hash"])

    def test_an_entry_of_one_kind_never_replaces_the_others(self):
        """R4.24: a read-only agent's entry for the id of a lead agent, with a higher serial than the lead
        agent's, leaves the lead agent its entry and its statement, and the lead agent goes on signing under
        its own key. A newer key for the lead agent leaves the read-only agent's entry as it was."""
        stmt = self.on_the_board()
        namesake = Reader(self.don, "alice-web", key_serial=7)
        before = self.boards()
        self.s.put_key(namesake.entry)
        self.assertEqual(self.boards(), before)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.s.statement(GROUP, "alice-web")),
                         (self.lead.entry, stmt))
        following = self.lead.statement(self.soon(), [agent("acme-web-pr-102 review", "waiting", "alice")])
        self.assertTrue(self.s.put_statement(following))             # under key serial 1, as before
        self.assertEqual(board(self.s)["alice-web"]["key"], self.lead.entry.to_json())
        newer = self.lead.new_key()
        self.s.put_key(newer)
        self.assertEqual((self.s.key_entry(GROUP, "alice-web"), self.entry("alice-web")), (newer, namesake.entry))
        self.assertEqual(self.digests()[1], {"alice-web": 7})

    def test_an_entry_of_one_kind_never_removes_the_others(self):
        """R4.24: a removal of the read-only agent `alice-web` takes no key from the lead agent `alice-web`,
        which stays on the board; and a removal of the lead agent's key leaves the read-only agent its key,
        put or from gossip."""
        for by_gossip in (False, True):
            store = self.grange("bob")
            lead, namesake = Lead(self.don, "alice-web"), Reader(self.don, "alice-web")
            stmt = self.on_the_board(lead, store=store)
            store.put_key(namesake.entry)
            before = self.boards(store)

            def take(removal):
                if by_gossip:
                    self.assertEqual(store.take_push(message(entries=[removal]), SOURCE), 1)
                else:
                    self.assertTrue(store.remove_key(removal))

            gone = namesake.removal()
            take(gone)
            self.assertEqual(self.boards(store), before)             # the lead agent has its key and its place
            self.assertEqual((store.key_entry(GROUP, "alice-web"), store.statement(GROUP, "alice-web")),
                             (lead.entry, stmt))
            self.assertEqual(self.entry("alice-web", store), gone)
            back = namesake.new_key()
            store.put_key(back)                                      # the read-only agent has a key again,
            take(lead.removal())                                     # and the lead agent's is taken away
            self.assertEqual((self.entry("alice-web", store), board(store)), (back, {}))
            self.assertTrue(store.key_entry(GROUP, "alice-web").removed)
            self.assertEqual(self.digests(store), ({"alice-web": (2, 0)}, {"alice-web": 3}))

    def test_an_entry_of_one_kind_never_outranks_the_others(self):
        """R4.24, R5.29, R5.41: an entry is held against the serial remembered for its own kind. With the
        read-only agent `alice-web` at serial 7, a lead agent's entry with serial 2 is higher than the lead
        agent's 1 and is taken; with the lead agent then at 9, a read-only agent's entry with serial 8 is
        higher than the read-only agent's 7 and is taken. And what is refused as lower is told the serial of
        its own kind."""
        for by_gossip in (False, True):
            store = self.grange("bob")
            lead, namesake = Lead(self.don, "alice-web"), Reader(self.don, "alice-web", key_serial=7)
            store.put_key(lead.entry)
            store.put_key(namesake.entry)

            def take(entry):
                if by_gossip:
                    self.assertEqual(store.take_push(message(entries=[entry]), SOURCE), 1)
                else:
                    self.assertTrue(store.put_key(entry))

            second = lead.new_key()                                  # serial 2: below the read-only agent's 7
            take(second)
            self.assertEqual(store.key_entry(GROUP, "alice-web"), second)
            ninth = self.don.entry("alice-web", key_serial=9)
            take(ninth)
            eighth = self.don.read_only_entry("alice-web", key_serial=8)     # below the lead agent's 9
            take(eighth)
            self.assertEqual((store.key_entry(GROUP, "alice-web"), self.entry("alice-web", store)), (ninth, eighth))
            refusal = self.refusal(store.put_key, self.don.entry("alice-web", key_serial=8))
            self.assertEqual((refusal.reason, refusal.detail), ("key_serial_lower", {"key_serial_remembered": 9}))
            refusal = self.refusal(store.put_key, namesake.entry)
            self.assertEqual((refusal.reason, refusal.detail), ("key_serial_lower", {"key_serial_remembered": 8}))
            self.assertEqual(store.take_push(message(entries=[self.don.entry("alice-web", key_serial=8),
                                                              namesake.entry]), SOURCE), 0)
            self.assertEqual(self.digests(store), ({"alice-web": (9, 0)}, {"alice-web": 8}))

    def test_taking_one_moves_no_cursor_and_drops_no_statement(self):
        """R4.24: there is no statement, so taking a first entry, a newer entry, another key under the serial
        remembered, or a removal drops nothing and moves no cursor, put or from gossip, for a read-only agent
        of an id of its own and for one with the id of a lead agent on the board. The serials of the
        statements taken from that lead agent are not forgotten either (R4.19)."""
        self.on_the_board(serial=12)
        other = Lead(self.don, "bob-docs")
        self.on_the_board(other, serial=40)
        before = self.boards()
        self.assertEqual(before[3], {"alice-web": (1, 12), "bob-docs": (1, 40)})
        for reader in (self.frolic, Reader(self.don, "alice-web")):
            taken = [reader.entry]
            self.assertTrue(self.s.put_key(taken[-1]))                                           # the first
            taken.append(reader.new_key())
            self.assertTrue(self.s.put_key(taken[-1]))                                           # a newer key
            taken.append(reader.new_key())
            self.assertEqual(self.s.take_push(message(entries=[taken[-1]]), SOURCE), 1)          # and by gossip
            tied = self.don.read_only_entry(reader.id, key_serial=3)
            self.assertTrue(self.s.put_key(tied))                                                # two keys, one serial
            taken.append(reader.removal())
            self.assertTrue(self.s.remove_key(taken[-1]))                                        # a removal
            taken.append(reader.removal())
            self.assertEqual(self.s.take_push(message(entries=[taken[-1]]), SOURCE), 1)          # and by gossip
            taken.append(reader.new_key())
            self.assertTrue(self.s.put_key(taken[-1]))                                           # a key again
            self.assertEqual([entry.key_serial for entry in taken], [1, 2, 3, 4, 5, 6])
            self.assertEqual(self.entry(reader.id), taken[-1])
            self.assertEqual(self.boards(), before, reader.id)
        self.assertEqual(sorted(board(self.s)), ["alice-web", "bob-docs"])
        self.assertEqual(self.digests()[1], {"alice-frolic": 6, "alice-web": 6})
        refusal = self.refusal(self.s.put_statement, self.lead.statement(self.soon(), [], serial=12))
        self.assertEqual((refusal.reason, refusal.detail),
                         ("not_newer", {"key_serial_taken": 1, "statement_serial_taken": 12}))

    def test_a_wait_on_the_cursor_is_not_ended_by_one(self):
        """R5.6, R5.7, R4.24: a reader of the board is told of nothing a read-only agent's entry does."""
        self.on_the_board()
        cursor = self.s.cursor
        self.s.put_key(self.frolic.entry)
        self.s.remove_key(self.frolic.removal())
        self.assertEqual(self.s.wait_for(cursor, 0.05, GROUP)["cursor"], cursor)

    def test_a_read_only_agent_has_no_statement(self):
        """R4.24, R4.17: it signs calls and nothing else. A statement signed with its key under its id has no
        lead agent's entry to be checked against: put, it is refused with 409, `no_key_entry`; from gossip it
        is passed over, alone or beside the entry of the read-only agent. Nothing reaches a board."""
        self.s.put_key(self.frolic.entry)
        stmt = self.frolic.statement(self.soon(), [agent("acme-web-pr-98 fix tests", account="alice")])
        refusal = self.refusal(self.s.put_statement, stmt)
        self.assertEqual((refusal.status, refusal.reason), (409, "no_key_entry"))
        self.assertEqual(self.s.take_push(message(statements=[stmt]), SOURCE), 0)
        self.assertEqual(self.s.take_push(message(entries=[self.frolic.entry], statements=[stmt]), SOURCE), 0)
        fresh = self.grange("bob")
        self.assertEqual(fresh.take_push(message(entries=[self.frolic.entry], statements=[stmt]), SOURCE), 1)
        for store in (self.s, fresh):
            self.assertEqual((board(store), store.cursor, self.digests(store)), ({}, 1, ({}, {"alice-frolic": 1})))
            self.assertIsNone(store.statement(GROUP, "alice-frolic"))

    def test_an_entry_for_another_group_or_from_another_super_user_is_refused(self):
        """R5.29, R4.12, as for a lead agent's: 409 for a group this grange does not carry, and 403 for an
        entry the group's super user did not sign."""
        refusal = self.refusal(self.s.put_key, self.don.read_only_entry("alice-frolic", group="staging"))
        self.assertEqual((refusal.status, refusal.reason, refusal.detail), (409, "group_not_carried", {}))
        self.assertNotIn("groups", refusal.body())                  # it names no group this grange carries (R5.42)
        self.assertNotIn("default", refusal.message)
        refusal = self.refusal(self.s.remove_key, self.don.read_only_removal("alice-frolic", group="staging"))
        self.assertEqual((refusal.status, refusal.reason, refusal.detail), (409, "group_not_carried", {}))
        refusal = self.refusal(self.s.put_key, self.outsider.read_only_entry("alice-frolic"))
        self.assertEqual((refusal.status, refusal.reason), (403, "signature_invalid"))
        keyless = make_store("bob", self.clock)
        refusal = self.refusal(keyless.put_key, self.frolic.entry)
        self.assertEqual((refusal.status, refusal.reason), (409, "group_without_superuser_key"))
        self.assertEqual((self.digests(), self.s.events), (({}, {}), []))


# ----------------------------------------------------------------------------------------------------- the cap

class CapTest(ReadOnlyCase):
    """R5.17, R4.24: a grange remembers entries for at most 1000 read-only agents in a group, a cap of their
    own beside the one for lead agents."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        key = Signer().public                                       # one key will do for them all
        cls.readers = [cls.don.read_only_entry(f"reader-{i:04d}", public_key=key) for i in range(1001)]

    def remember_1000(self, store=None) -> None:
        """The Store is told of the first 1000 by gossip, 200 to a message (R5.17)."""
        store = store or self.s
        for start in range(0, 1000, PER_MESSAGE):
            self.assertEqual(store.take_push(message(entries=self.readers[start:start + PER_MESSAGE]), SOURCE),
                             PER_MESSAGE)
        self.assertEqual((len(self.digests(store)[1]), store.overflow()), (1000, 0))

    def test_one_more_than_1000_is_passed_over_and_counted_when_it_comes_by_gossip(self):
        """R5.17: a further id is ignored and counted in `/health`, with no refusal."""
        self.remember_1000()
        last = self.readers[1000]
        self.assertEqual(self.s.take_push(message(entries=[last]), SOURCE), 0)
        self.assertIsNone(self.entry(last.agent_id))
        self.assertEqual((len(self.digests()[1]), self.s.overflow(), self.s.health()["overflow_ids"]), (1000, 1, 1))
        self.assertEqual(len(self.rows()), 1000)

    def test_one_more_than_1000_is_refused_with_409_when_it_is_put(self):
        """R5.29, R5.42: the last check. 409, `too_many_read_only_agents`, with `read_only_agents_remembered`,
        and the id is counted like any beyond the cap. A removal for a read-only agent not yet remembered is
        one more as well (R5.43). One that is remembered is not one more: a newer key for it is taken, and
        so is its removal."""
        self.remember_1000()
        last = self.readers[1000]
        events = len(self.s.events)
        refusal = self.refusal(self.s.put_key, last)
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (409, "too_many_read_only_agents", {"read_only_agents_remembered": 1000}))
        self.assertEqual(refusal.body(), {"error": refusal.message, "refusal_reason": "too_many_read_only_agents",
                                          "read_only_agents_remembered": 1000})
        refusal = self.refusal(self.s.remove_key, self.don.read_only_removal(last.agent_id, key_serial=2))
        self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                         (409, "too_many_read_only_agents", {"read_only_agents_remembered": 1000}))
        self.assertIsNone(self.entry(last.agent_id))
        self.assertEqual((len(self.digests()[1]), self.s.overflow(), len(self.s.events)), (1000, 2, events))
        refusal = self.refusal(self.s.put_key, self.outsider.read_only_entry(last.agent_id))
        self.assertEqual((refusal.status, refusal.reason, self.s.overflow()), (403, "signature_invalid", 2))
        newer = self.don.read_only_entry("reader-0000", key_serial=2)
        self.assertTrue(self.s.put_key(newer))
        gone = self.don.read_only_removal("reader-0001", key_serial=2)
        self.assertTrue(self.s.remove_key(gone))
        self.assertEqual((self.entry("reader-0000"), self.entry("reader-0001")), (newer, gone))
        self.assertEqual((len(self.digests()[1]), self.s.overflow()), (1000, 2))

    def test_a_removal_counts_as_one_read_only_agent_under_the_cap(self):
        """R4.23 as R4.24 has it hold: a removal is remembered as an entry is, so 1000 removals leave no room
        for one read-only agent more."""
        removals = [self.don.read_only_removal(f"reader-{i:04d}", key_serial=1) for i in range(1000)]
        for start in range(0, 1000, PER_MESSAGE):
            self.s.take_push(message(entries=removals[start:start + PER_MESSAGE]), SOURCE)
        self.assertEqual((len(self.digests()[1]), self.s.overflow()), (1000, 0))
        self.assertEqual({row["public_key_hash"] for row in self.rows()}, {None})
        refusal = self.refusal(self.s.put_key, self.readers[1000])
        self.assertEqual((refusal.reason, refusal.detail),
                         ("too_many_read_only_agents", {"read_only_agents_remembered": 1000}))

    def test_the_cap_is_their_own_and_lead_agents_have_theirs(self):
        """R5.17, R4.24: with 1000 read-only agents remembered a lead agent is not one more of anything: its
        entry and its statement are taken, put and from gossip. And the cap is for a group: a read-only
        agent of another group this grange carries is taken too."""
        store = make_store("djp3", self.clock, groups=((GROUP, self.don.public), ("staging", self.don.public)))
        self.remember_1000(store)
        stmt = self.on_the_board(store=store)
        other = Lead(self.don, "bob-docs")
        self.assertEqual(store.take_push(message(entries=[other.entry]), SOURCE), 1)
        self.assertEqual((store.statement(GROUP, "alice-web"), store.key_entry(GROUP, "bob-docs")), (stmt, other.entry))
        elsewhere = self.don.read_only_entry("alice-frolic", group="staging")
        self.assertTrue(store.put_key(elsewhere))
        self.assertEqual(store.key_entry("staging", "alice-frolic", READ_ONLY), elsewhere)
        request = store.repair_request(GROUP)
        self.assertEqual((sorted(request.digest), len(request.read_only_digest), store.overflow()),
                         (["alice-web", "bob-docs"], 1000, 0))
        refusal = self.refusal(store.put_key, self.readers[1000])   # and `default` is as full as it was
        self.assertEqual(refusal.reason, "too_many_read_only_agents")


# ------------------------------------------------------------------------------------- the digest and a repair

class DigestAndRepairTest(ReadOnlyCase):
    """R5.40, R5.10: `read_only_agent_digest` in a repair, and the entries a repair brings."""

    def test_the_digest_gives_the_serial_of_each_entry_remembered_and_nothing_else(self):
        """R5.40: for each read-only agent the sender remembers an entry for, the `key_serial` of that entry:
        a number alone, since a read-only agent has no statement. It is beside the digest of lead agents in
        a repair, whatever either holds, and in no push."""
        viz = Reader(self.don, "alice-grange-viz")
        self.assertEqual(self.digests(), ({}, {}))
        self.s.put_key(self.frolic.entry)
        self.s.put_key(viz.entry)
        self.s.put_key(viz.new_key())
        self.on_the_board(serial=12)
        request = self.s.repair_request(GROUP)
        self.assertEqual((request.digest, request.read_only_digest),
                         ({"alice-web": (1, 12)}, {"alice-frolic": 1, "alice-grange-viz": 2}))
        group = request.to_json()["group"]
        self.assertEqual((group["lead_agent_digest"], group["read_only_agent_digest"]),
                         ({"alice-web": [1, 12]}, {"alice-frolic": 1, "alice-grange-viz": 2}))
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []))
        self.assertEqual(parse_gossip(json.loads(encode_json(request.to_json()))), request)
        self.s.remove_key(self.frolic.removal())                    # a removal's serial is the one it gives (R4.23)
        self.assertEqual(self.digests()[1], {"alice-frolic": 2, "alice-grange-viz": 2})
        (push,) = self.s.push_messages(GROUP, None, [self.frolic.entry], ())
        self.assertEqual((push.digest, push.read_only_digest), (None, None))
        self.assertNotIn("read_only_agent_digest", push.to_json()["group"])
        self.assertNotIn("lead_agent_digest", push.to_json()["group"])

    def test_a_repair_brings_an_entry_and_a_removal(self):
        """R5.40, R4.24: Don's grange remembers the entry of `alice-grange-viz` and the removal of
        `alice-frolic`. Bob's still has the entry of `alice-frolic` that was removed, and has not heard of
        `alice-grange-viz`. His digest shows it, and the answer to his one repair carries exactly the two:
        the entry he does not list, and the removal whose serial is higher than his digest gives."""
        viz, bob = Reader(self.don, "alice-grange-viz"), self.grange("bob")
        first = self.frolic.entry
        for store in (self.s, bob):
            store.put_key(first)
        gone = self.frolic.removal()
        self.s.remove_key(gone)
        self.s.put_key(viz.entry)
        request = bob.repair_request(GROUP)
        self.assertEqual(request.read_only_digest, {"alice-frolic": 1})
        answer = self.s.answer_repair(request, "100.64.0.7:7789")
        self.assertEqual(answer.read_only_digest, {"alice-frolic": 2, "alice-grange-viz": 1})
        self.assertEqual((answer.key_entries, answer.statements), ((gone, viz.entry), ()))
        self.assertEqual([e["signed"]["public_key"] is None for e in answer.to_json()["group"]["key_entries"]],
                         [True, False])
        read = parse_reply(encode_json(answer.to_json()), bob.cfg, GROUP)          # as it comes over the wire
        self.assertEqual(read, answer)
        self.assertEqual(bob.take_repair_response(read, "100.64.0.5:7789"), ([], []))     # and Don's lacks nothing
        self.assertEqual((self.entry(store=bob), self.entry("alice-grange-viz", bob)), (gone, viz.entry))
        self.assertEqual(self.digests(bob), self.digests())
        self.assertEqual((bob.cursor, self.s.cursor, board(bob)), (1, 1, {}))
        self.assertEqual([(e.kind, e.key_entry, e.source) for e in bob.events[1:] if e.kind == KEY],
                         [(KEY, gone, "100.64.0.5:7789"), (KEY, viz.entry, "100.64.0.5:7789")])    # pushed on (R6.23)
        again = self.s.answer_repair(bob.repair_request(GROUP), "100.64.0.7:7789")
        self.assertEqual(again.key_entries, ())                     # and the next repair brings nothing

    def test_a_grange_that_has_just_started_is_brought_every_entry_and_every_removal(self):
        """R5.31, R5.40: its digests list nobody, so the answer has them all, the lead agents' before the
        read-only agents' (R5.17)."""
        viz = Reader(self.don, "alice-grange-viz")
        self.s.put_key(self.frolic.entry)
        gone = self.frolic.removal()
        self.s.remove_key(gone)
        self.s.put_key(viz.entry)
        stmt = self.on_the_board(serial=12)
        fresh = self.grange("carol")
        self.assertEqual(self.digests(fresh), ({}, {}))
        answer = self.s.answer_repair(fresh.repair_request(GROUP), "100.64.0.8:7789")
        self.assertEqual((answer.key_entries, answer.statements), ((self.lead.entry, gone, viz.entry), (stmt,)))
        fresh.take_repair_response(parse_reply(encode_json(answer.to_json()), fresh.cfg, GROUP), "100.64.0.5:7789")
        self.assertEqual((self.entry(store=fresh), self.entry("alice-grange-viz", fresh)), (gone, viz.entry))
        self.assertEqual((self.digests(fresh), sorted(board(fresh))), (self.digests(), ["alice-web"]))
        self.assertEqual(self.rows(fresh), self.rows())

    def test_the_requester_pushes_what_the_answers_digest_shows_the_peer_to_lack(self):
        """R5.40, R5.10: one round trip plus at most one push. Each side has an entry the other has not heard
        of, and Bob's has the newer of two; afterwards both remember the same."""
        viz, hq, bob = Reader(self.don, "alice-grange-viz"), Reader(self.don, "alice-hq"), self.grange("bob")
        self.s.put_key(self.frolic.entry)
        bob.put_key(self.frolic.entry)
        newer = self.frolic.new_key()
        bob.put_key(newer)                                          # Bob's is ahead on `alice-frolic`,
        bob.put_key(viz.entry)                                      # and alone remembers `alice-grange-viz`
        self.s.put_key(hq.entry)                                    # Don's alone remembers `alice-hq`
        answer = self.s.answer_repair(bob.repair_request(GROUP), "100.64.0.7:7789")
        self.assertEqual(answer.key_entries, (hq.entry,))
        entries, statements = bob.take_repair_response(answer, "100.64.0.5:7789")
        self.assertEqual((sorted(entries, key=lambda e: e.agent_id), statements), ([newer, viz.entry], []))
        (push,) = bob.push_messages(GROUP, None, entries, statements)
        self.assertEqual(self.s.take_push(parse_gossip(json.loads(encode_json(push.to_json()))), "100.64.0.7:7789"), 2)
        self.assertEqual(self.digests(), self.digests(bob))
        self.assertEqual(self.digests()[1], {"alice-frolic": 2, "alice-grange-viz": 1, "alice-hq": 1})
        self.assertEqual((self.entry(), self.entry("alice-grange-viz"), self.entry("alice-hq", bob)),
                         (newer, viz.entry, hq.entry))
        repair(bob, self.s)                                         # and a second exchange changes nothing
        self.assertEqual(self.digests(), self.digests(bob))

    def test_a_repair_over_the_gossip_endpoint_as_5_3_writes_it(self):
        """5.3, R5.10, R5.40: the request has `read_only_agent_digest` beside `lead_agent_digest`, and the
        answer has the answerer's own two and, in `key_entries`, what the requester lacks."""
        gossip = GossipApp(self.s, None, Stats(self.clock), self.s.cfg, allow_source=lambda ip: True)
        viz = Reader(self.don, "alice-grange-viz")
        self.s.put_key(self.frolic.entry)
        gone = self.frolic.removal()
        self.s.remove_key(gone)
        self.s.put_key(viz.entry)
        request = {"proto": 5, "group": {
            "name": "default", "group_superuser_public_key_hash": self.s.cfg.superuser_hash("default"),
            "sending_grange": "alice", "granges": {"alice": [1763323200123, 418, False]},
            "lead_agent_digest": {}, "read_only_agent_digest": {"alice-frolic": 1, "alice-grange-viz": 1},
            "key_entries": [], "lead_agent_statements": []}}
        status, answer = gossip.handle(ALICE_IP, encode_json(request))
        self.assertEqual(status, 200)
        self.assertEqual(answer["proto"], 5)
        self.assertEqual(sorted(answer["group"]), sorted([
            "name", "group_superuser_public_key_hash", "sending_grange", "granges", "lead_agent_digest",
            "read_only_agent_digest", "key_entries", "lead_agent_statements"]))
        self.assertEqual((answer["group"]["lead_agent_digest"], answer["group"]["read_only_agent_digest"]),
                         ({}, {"alice-frolic": 2, "alice-grange-viz": 1}))
        self.assertEqual((answer["group"]["key_entries"], answer["group"]["lead_agent_statements"]),
                         ([gone.to_json()], []))
        del request["group"]["read_only_agent_digest"]              # as a grange built before read-only agents would ask
        self.assertEqual(gossip.handle(ALICE_IP, encode_json(request))[0], 400)
        request["proto"] = 4
        self.assertEqual(gossip.handle(ALICE_IP, encode_json(request))[0], 409)


# ----------------------------------------------------------------------------------------------- pushed on

class _Transport:
    """Keeps what the core sends."""

    def __init__(self):
        self.sent = []

    def send(self, addr, msg, expect_reply, done) -> None:
        self.sent.append((addr, msg, expect_reply))


class _Discovery:
    hostnames: dict = {}
    addresses = ("100.64.0.6:7789", "100.64.0.7:7789", "100.64.0.8:7789")

    def peers(self) -> dict:
        return {addr: True for addr in self.addresses}


class PushedOnTest(ReadOnlyCase):
    """R6.23, R4.24: on taking a read-only agent's entry with a higher serial than the one remembered, or the
    first for it, put to this grange or come by gossip, a grange pushes it once to all neighbours except the
    one it came from. Here the grange has three neighbours, and the real gossip core turns what the Store
    takes into pushes."""

    def setUp(self):
        super().setUp()
        self.transport = _Transport()
        self.core = Core(self.s, self.s.cfg, self.clock, self.transport, _Discovery(), "100.64.0.5:7789")
        self.core.refresh_discovery()
        self.nbrs = sorted(_Discovery.addresses)
        self.assertEqual(sorted(self.core.neighbours(GROUP)), self.nbrs)

    def pushed(self, made_known=()) -> dict:
        """address -> the key entries pushed to it since the last call. Nothing else was sent, but the entry
        of a grange that the same message made known (R6.12)."""
        sent, self.transport.sent = self.transport.sent, []
        out = {}
        for addr, msg, expect_reply in sent:
            self.assertFalse(expect_reply)
            self.assertEqual((msg.digest, msg.read_only_digest, msg.statements), (None, None, ()))
            self.assertEqual(sorted(msg.granges), sorted(made_known))
            out.setdefault(addr, []).extend(msg.key_entries)
        return out

    def test_the_first_entry_put_goes_to_every_neighbour_and_again_when_it_is_put_again(self):
        """R6.23, R5.30."""
        self.s.put_key(self.frolic.entry)
        self.assertEqual(self.pushed(), {addr: [self.frolic.entry] for addr in self.nbrs})
        self.s.put_key(self.frolic.entry)
        self.assertEqual(self.pushed(), {addr: [self.frolic.entry] for addr in self.nbrs})

    def test_the_first_entry_from_gossip_goes_to_every_neighbour_but_the_one_it_came_from(self):
        """R6.23: the first for a read-only agent, though a lead agent of that id is remembered already."""
        self.s.put_key(Lead(self.don, "alice-frolic").entry)
        self.pushed()
        source = self.nbrs[1]
        self.s.take_push(message(entries=[self.frolic.entry]), source)
        self.assertEqual(self.pushed(), {addr: [self.frolic.entry] for addr in self.nbrs if addr != source})

    def test_a_higher_serial_is_pushed_on_once_and_what_is_not_higher_is_not(self):
        """R6.23, R4.14: a newer key, put and from gossip; then the same again and an older one, which are
        passed over; then the removal, which is an entry with a higher serial (R4.23)."""
        first = self.frolic.entry
        self.s.put_key(first)
        self.pushed()
        second = self.frolic.new_key()
        self.s.put_key(second)
        self.assertEqual(self.pushed(), {addr: [second] for addr in self.nbrs})
        third = self.frolic.new_key()
        source = self.nbrs[0]
        self.s.take_push(message(entries=[third]), source)
        self.assertEqual(self.pushed(), {addr: [third] for addr in self.nbrs if addr != source})
        for late in (third, second, first):
            self.s.take_push(message(entries=[late]), self.nbrs[2])
            self.assertEqual(self.pushed(), {})
        gone = self.frolic.removal()
        source = self.nbrs[2]
        self.s.take_push(message(entries=[gone]), source)
        self.assertEqual(self.pushed(), {addr: [gone] for addr in self.nbrs if addr != source})
        self.s.take_push(message(entries=[gone, third]), self.nbrs[0])
        self.assertEqual(self.pushed(), {})
        self.assertEqual(self.s.cursor, 1)

    def test_the_push_carries_the_entry_as_it_was_signed_in_key_entries(self):
        """R4.24, R5.10: in `key_entries`, with nothing added, in a push that has neither digest."""
        self.s.put_key(self.frolic.entry)
        (addr, msg, _), *_ = self.transport.sent
        group = msg.to_json()["group"]
        self.assertEqual(sorted(group), sorted(["name", "group_superuser_public_key_hash", "sending_grange",
                                                "granges", "key_entries", "lead_agent_statements"]))
        self.assertEqual((group["key_entries"], group["lead_agent_statements"], group["sending_grange"]),
                         ([self.frolic.entry.to_json()], [], "djp3"))
        other = self.grange("alice")                                # and the neighbour takes it
        self.assertEqual(other.take_push(parse_gossip(json.loads(encode_json(msg.to_json()))), "100.64.0.5:7789"), 1)
        self.assertEqual(self.entry(store=other), self.frolic.entry)

    def test_what_a_repair_answer_brings_is_pushed_on_to_every_neighbour_but_the_answerer(self):
        """R6.23, R5.40: an entry and a removal that came by repair are a first entry and a higher serial
        like any other."""
        other, viz = self.grange("alice"), Reader(self.don, "alice-grange-viz")
        self.s.put_key(self.frolic.entry)
        self.pushed()
        gone = self.frolic.removal()
        other.remove_key(gone)
        other.put_key(viz.entry)
        answerer = self.nbrs[0]
        answer = other.answer_repair(self.s.repair_request(GROUP), "100.64.0.5:7789")
        self.s.take_repair_response(answer, answerer)
        pushed = self.pushed(made_known=["alice"])                  # the answer has the answerer's own entry too
        self.assertEqual(sorted(pushed), [addr for addr in self.nbrs if addr != answerer])
        for entries in pushed.values():
            self.assertEqual(entries, [gone, viz.entry])


# --------------------------------------------------------------------------------------------- signed calls

class CallsTest(ReadOnlyCase):
    """R5.46, R5.47, as R4.24 and R10.9 have them for a read-only agent: once a grange has taken a newer
    entry it checks the agent's calls against the newer key, and after a removal it refuses them."""

    def call(self, signer, caller: Caller, method: str = "GET", target: str = "/v1/agents?after=9124&wait=30",
             body: bytes = b""):
        """What the check of R5.46 makes of a call signed now with `signer`'s key, which says it is `caller`:
        the caller, or the Refusal."""
        headers = as_headers(signer.call_headers(caller, self.s.now_ms(), method, target, body))
        return calls.check(self.s, headers, method, target, body)

    def check(self, by, method: str = "GET", target: str = "/v1/agents?after=9124&wait=30"):
        """The same for a call that `by`, a read-only agent or a lead agent, signs with the key it has."""
        return self.call(by.signer, by.caller, method, target)

    def refused(self, *args, **kwargs) -> tuple:
        """(status, code, fields) of the refusal of a call."""
        refusal = self.refusal(self.call, *args, **kwargs)
        return refusal.status, refusal.reason, refusal.detail

    def test_a_call_under_the_key_a_grange_remembers_is_taken(self):
        """R5.46, step 2 of the example of 5.7: the grange remembers `alice-frolic` with serial 1 among its
        read-only agents, and the signature checks. Before the entry has come the call is refused with 401,
        `no_key_entry`."""
        caller = Caller("default", READ_ONLY, "alice-frolic", 1)
        self.assertEqual(self.frolic.caller, caller)
        self.assertEqual(self.refused(self.frolic.signer, caller), (401, "no_key_entry", {}))
        self.s.put_key(self.frolic.entry)
        self.assertEqual(self.check(self.frolic), caller)
        for method, target in (("GET", "/v1/mesh"), ("GET", "/v1/mesh/gossip?read_only_agent=alice-frolic"),
                               ("GET", "/health"), ("POST", "/v1/tailnet/ping?peer=alice")):
            self.assertEqual(self.check(self.frolic, method, target), caller)
        self.assertEqual(self.refused(self.outsider, caller), (401, "signature_invalid", {}))

    def test_a_call_under_a_newer_key_is_taken_and_under_the_older_refused(self):
        """R4.24, R5.46: from the moment a grange takes the newer entry, put to it or come by gossip. The
        older key under its own serial is told the serial remembered, 401, `key_serial_mismatch`; and under
        the newer serial its signature does not check."""
        for by_gossip in (False, True):
            store = self.s = self.grange("bob")
            reader = Reader(self.don, "alice-frolic")
            older_key, older = reader.signer, reader.caller
            store.put_key(reader.entry)
            self.assertEqual(self.call(older_key, older), older)
            newer_entry = reader.new_key()
            if by_gossip:
                self.assertEqual(store.take_push(message(entries=[newer_entry]), SOURCE), 1)
            else:
                self.assertTrue(store.put_key(newer_entry))
            newer = Caller("default", READ_ONLY, "alice-frolic", 2)
            self.assertEqual(reader.caller, newer)
            self.assertEqual(self.check(reader), newer)             # under the newer key: taken
            self.assertEqual(self.refused(older_key, older), (401, "key_serial_mismatch", {"key_serial_remembered": 2}))
            self.assertEqual(self.refused(older_key, newer), (401, "signature_invalid", {}))
            self.assertEqual(self.refused(reader.signer, older),
                             (401, "key_serial_mismatch", {"key_serial_remembered": 2}))

    def test_a_grange_that_has_not_heard_of_the_newer_key_yet_says_which_serial_it_remembers(self):
        """R5.46: so the caller knows that its entry has yet to reach this grange."""
        self.s.put_key(self.frolic.entry)
        self.frolic.new_key()                                       # signed, and not here yet
        self.assertEqual(self.refused(self.frolic.signer, self.frolic.caller),
                         (401, "key_serial_mismatch", {"key_serial_remembered": 1}))

    def test_a_call_under_a_removed_key_is_refused(self):
        """R4.24, R5.46: 401, `key_removed`, with the removal's serial, whatever the call asks, from the
        moment a grange takes the removal, put to it or come by gossip. A key signed afterwards with a
        serial higher still is taken again, and the removed one stays refused."""
        for by_gossip in (False, True):
            store = self.s = self.grange("bob")
            reader = Reader(self.don, "alice-frolic")
            removed_key, removed = reader.signer, reader.caller
            store.put_key(reader.entry)
            self.assertEqual(self.check(reader), removed)
            gone = reader.removal()
            if by_gossip:
                self.assertEqual(store.take_push(message(entries=[gone]), SOURCE), 1)
            else:
                self.assertTrue(store.remove_key(gone))
            for method, target in (("GET", "/v1/agents"), ("GET", "/v1/mesh"), ("GET", "/health"),
                                   ("POST", "/v1/tailnet/ping?peer=alice"), ("GET", "/v1/nothing")):
                refusal = self.refusal(self.call, removed_key, removed, method, target)
                self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                                 (401, "key_removed", {"key_serial_remembered": 2}))
            claiming = Caller("default", READ_ONLY, "alice-frolic", 2)      # the removal's own serial
            self.assertEqual(self.refused(removed_key, claiming), (401, "key_removed", {"key_serial_remembered": 2}))
            store.put_key(reader.new_key())                          # serial 3: a key again
            self.assertEqual(self.check(reader), Caller("default", READ_ONLY, "alice-frolic", 3))
            self.assertEqual(self.refused(removed_key, removed),
                             (401, "key_serial_mismatch", {"key_serial_remembered": 3}))

    def test_a_key_is_checked_against_the_entries_of_its_own_kind(self):
        """R5.46 step 3, R4.24, and step 4 of the example of 5.7: a call under frolic's key that says
        `lead_agent` is refused with 401, `no_key_entry`, since no lead agent of that name has an entry; had
        there been one with that serial, its key would be another, and the answer 401, `signature_invalid`."""
        self.s.put_key(self.frolic.entry)
        as_lead = Caller("default", LEAD, "alice-frolic", 1)
        self.assertEqual(self.refused(self.frolic.signer, as_lead), (401, "no_key_entry", {}))
        namesake = Lead(self.don, "alice-frolic")
        self.s.put_key(namesake.entry)
        self.assertEqual(self.refused(self.frolic.signer, as_lead), (401, "signature_invalid", {}))
        self.assertEqual(self.refused(namesake.signer, self.frolic.caller), (401, "signature_invalid", {}))
        self.assertEqual((self.check(self.frolic), self.check(namesake)), (self.frolic.caller, as_lead))
        self.s.remove_key(namesake.removal())                       # the lead agent's key is taken away,
        self.assertEqual(self.check(self.frolic), self.frolic.caller)        # and the read-only agent's stands
        self.assertEqual(self.refused(namesake.signer, as_lead), (401, "key_removed", {"key_serial_remembered": 2}))
        self.s.remove_key(self.frolic.removal())
        self.assertEqual(self.refused(self.frolic.signer, self.frolic.caller),
                         (401, "key_removed", {"key_serial_remembered": 2}))

    def test_a_key_signed_into_one_group_signs_no_call_for_another(self):
        """Step 5 of the example of 5.7: with `staging` in `Grange-Group`, 401, `no_key_entry`, since
        `staging` has no read-only agent of that name."""
        staging = Signer()
        self.s = make_store("alice", self.clock, groups=((GROUP, self.don.public), ("staging", staging.public)))
        self.s.put_key(self.frolic.entry)
        self.assertEqual(self.check(self.frolic), self.frolic.caller)
        elsewhere = Caller("staging", READ_ONLY, "alice-frolic", 1)
        self.assertEqual(self.refused(self.frolic.signer, elsewhere), (401, "no_key_entry", {}))
        self.s.put_key(staging.read_only_entry("alice-frolic", group="staging"))       # another key, in `staging`
        self.assertEqual(self.refused(self.frolic.signer, elsewhere), (401, "signature_invalid", {}))

    def test_its_key_reads_and_pings_and_writes_nothing(self):
        """R5.47, R3.14, step 4 of the example of 5.7: every read and the ping, and nothing that writes. A
        call that writes is refused with 403, `key_kind_not_allowed`, and the refusal names the kinds that
        may; nothing is taken, whatever the call carries."""
        self.s.put_key(self.frolic.entry)
        caller = self.check(self.frolic)
        for method, path in (("GET", "/health"), ("GET", "/version"), ("GET", "/v1/agents"), ("GET", "/v1/mesh"),
                             ("GET", "/v1/mesh/gossip"), ("GET", "/v1/tailnet"), ("POST", "/v1/tailnet/ping")):
            self.assertIsNone(calls.may(caller, method, path))
        for method, path, allowed in (("PUT", "/v1/statement", ["lead_agent", "superuser"]),
                                      ("PUT", "/v1/key", ["superuser"]), ("DELETE", "/v1/key", ["superuser"])):
            refusal = self.refusal(calls.may, caller, method, path)
            self.assertEqual((refusal.status, refusal.reason, refusal.detail),
                             (403, "key_kind_not_allowed",
                              {"signer_kind": "read_only_agent", "signer_kinds_allowed": allowed}))
        local = LocalApp(self.s, Stats(self.clock), BUILD, tls_public_key_hash=TLS_HASH)
        before = (self.boards(), self.digests(), len(self.s.events))
        stmt = self.frolic.statement(self.soon(), [agent("acme-web-pr-98 fix tests", account="alice")])
        other = Reader(self.don, "alice-grange-viz")
        gone = self.don.read_only_removal("alice-frolic", key_serial=9)
        for status, body in (local.put_statement(stmt.to_json(), caller), local.put_key(other.entry.to_json(), caller),
                             local.put_key(self.frolic.new_key().to_json(), caller),
                             local.remove_key(gone.to_json(), caller),
                             local.put_statement({}, caller), local.put_key(None, caller)):
            self.assertEqual((status, body["refusal_reason"], body["signer_kind"]),
                             (403, "key_kind_not_allowed", "read_only_agent"))
        self.assertEqual((self.boards(), self.digests(), len(self.s.events)), before)


# --------------------------------------------------------------------------------------------------- the views

class ViewsTest(ReadOnlyCase):
    """The table of 5.5, R5.33, R5.36: where a read-only agent's entry shows."""

    def setUp(self):
        super().setUp()
        self.local = LocalApp(self.s, Stats(self.clock), BUILD, tls_public_key_hash=TLS_HASH)
        self.viz = Reader(self.don, "alice-grange-viz", key_serial=4)

    def test_the_mesh_lists_one_row_for_each_read_only_agent_in_order_of_id(self):
        """5.5: `read_only_agent`, the id; `key_serial`, the entry's serial; and `public_key_hash`, written as
        for a lead agent: `sha256:` and the SHA-256 of the key's 1312 bytes in 64 hex digits."""
        self.assertEqual(self.local.mesh(GROUP)["read_only_agents"], [])
        self.s.put_key(self.viz.entry)
        self.s.put_key(self.frolic.entry)
        self.on_the_board(serial=12)
        mesh = self.local.mesh(GROUP)
        self.assertEqual(mesh["read_only_agents"], [
            {"read_only_agent": "alice-frolic", "key_serial": 1,
             "public_key_hash": keys.key_hash(self.frolic.signer.public)},
            {"read_only_agent": "alice-grange-viz", "key_serial": 4,
             "public_key_hash": keys.key_hash(self.viz.signer.public)}])
        for row in mesh["read_only_agents"]:
            self.assertEqual(list(row), ["read_only_agent", "key_serial", "public_key_hash"])
            self.assertRegex(row["public_key_hash"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual([row["lead_agent"] for row in mesh["lead_agents"]], ["alice-web"])
        self.assertEqual(mesh["read_only_agents"], self.rows())
        self.assertEqual(json.loads(encode_json(mesh))["read_only_agents"], mesh["read_only_agents"])

    def test_the_hash_is_null_when_the_entry_is_a_removal(self):
        """5.5, R4.23: listed with the removal's serial; and with the hash of the new key once the agent is
        given a key again."""
        self.s.put_key(self.frolic.entry)
        self.s.put_key(self.viz.entry)
        self.s.remove_key(self.frolic.removal())
        self.assertEqual(self.local.mesh(GROUP)["read_only_agents"], [
            {"read_only_agent": "alice-frolic", "key_serial": 2, "public_key_hash": None},
            {"read_only_agent": "alice-grange-viz", "key_serial": 4,
             "public_key_hash": keys.key_hash(self.viz.signer.public)}])
        self.assertIn(b'"public_key_hash":null', encode_json(self.local.mesh(GROUP)))
        self.s.put_key(self.frolic.new_key())
        self.assertEqual(self.local.mesh(GROUP)["read_only_agents"][0],
                         {"read_only_agent": "alice-frolic", "key_serial": 3,
                          "public_key_hash": keys.key_hash(self.frolic.signer.public)})

    def test_it_is_never_on_a_board(self):
        """R5.33, R5.5: the board lists lead agents this grange holds a statement of."""
        empty = self.s.picture(GROUP)
        self.s.put_key(self.frolic.entry)
        self.s.put_key(self.viz.entry)
        self.assertEqual(self.s.picture(GROUP), empty)
        self.assertEqual(self.s.picture(GROUP)["groups"], [{"name": "default", "lead_agents": []}])
        self.on_the_board()
        (shown,) = self.s.picture(GROUP)["groups"]
        self.assertEqual([row["lead_agent"] for row in shown["lead_agents"]], ["alice-web"])
        self.assertNotIn("alice-frolic", json.dumps(self.s.picture(GROUP)))

    def test_gossip_view_holds_the_entry_whole_and_no_statement(self):
        """R5.36: with `read_only_agent=<id>`, `key_entries` holds the entry this grange remembers for that
        read-only agent, and `lead_agent_statements` is empty, since a read-only agent has no statement. The
        list of granges and the two digests are whole, as in a repair, and asking changes nothing."""
        self.s.put_key(self.frolic.entry)
        self.s.put_key(self.viz.entry)
        self.on_the_board(serial=12)
        before = (self.boards(), self.digests(), len(self.s.events))
        view = self.s.gossip_view(GROUP, "alice-frolic", READ_ONLY)
        self.assertEqual((view.key_entries, view.statements), ((self.frolic.entry,), ()))
        self.assertEqual((view.digest, view.read_only_digest),
                         ({"alice-web": (1, 12)}, {"alice-frolic": 1, "alice-grange-viz": 4}))
        self.assertEqual(view.granges, {"djp3": self.s.own_entry()})
        body = self.local.gossip("read_only_agent=alice-frolic", self.frolic.caller)
        self.assertEqual(body, view.to_json())
        self.assertEqual(sorted(body), ["group", "proto"])
        self.assertEqual(sorted(body["group"]), sorted([
            "name", "group_superuser_public_key_hash", "sending_grange", "granges", "lead_agent_digest",
            "read_only_agent_digest", "key_entries", "lead_agent_statements"]))
        self.assertEqual((body["group"]["key_entries"], body["group"]["lead_agent_statements"]),
                         ([self.frolic.entry.to_json()], []))
        self.assertEqual(parse_gossip(json.loads(encode_json(body))), view)        # the schema of 5.3
        self.assertEqual((self.boards(), self.digests(), len(self.s.events)), before)

    def test_gossip_view_holds_the_removal_when_that_is_what_is_remembered(self):
        """R5.36, R4.23: with `null` for its key."""
        self.s.put_key(self.frolic.entry)
        gone = self.frolic.removal()
        self.s.remove_key(gone)
        body = self.local.gossip("read_only_agent=alice-frolic", superuser())
        self.assertEqual((body["group"]["key_entries"], body["group"]["lead_agent_statements"]), ([gone.to_json()], []))
        self.assertIsNone(body["group"]["key_entries"][0]["signed"]["public_key"])
        self.assertEqual(body["group"]["read_only_agent_digest"], {"alice-frolic": 2})

    def test_gossip_view_is_asked_for_a_lead_agent_or_for_a_read_only_agent(self):
        """R5.36, R4.24: one of `lead_agent` and `read_only_agent` is required, and an id is looked for among
        the kind it is asked for. With no entry for it both lists are empty, and the answer is whole all the
        same. Neither of the two, both, an empty one, or one that breaks the rule is refused with 400."""
        self.s.put_key(self.frolic.entry)
        stmt = self.on_the_board(serial=12)
        for query in ("lead_agent=alice-frolic", "read_only_agent=alice-web", "read_only_agent=alice-grange-viz"):
            group = self.local.gossip(query, self.frolic.caller)["group"]
            self.assertEqual((group["key_entries"], group["lead_agent_statements"]), ([], []), query)
            self.assertEqual((group["lead_agent_digest"], group["read_only_agent_digest"]),
                             ({"alice-web": [1, 12]}, {"alice-frolic": 1}))
        group = self.local.gossip("lead_agent=alice-web", self.frolic.caller)["group"]
        self.assertEqual((group["key_entries"], group["lead_agent_statements"]),
                         ([self.lead.entry.to_json()], [stmt.to_json()]))
        for query in ("", "lead_agent=alice-web&read_only_agent=alice-frolic", "read_only_agent=",
                      "read_only_agent=Alice-Frolic", "read_only_agent=alice%0Afrolic", "agent=alice-frolic"):
            refusal = self.refusal(self.local.gossip, query, self.frolic.caller)
            self.assertEqual((refusal.status, refusal.reason), (400, "malformed"), query)
            self.assertNotIn("Alice-Frolic", refusal.message)


if __name__ == "__main__":
    unittest.main()
