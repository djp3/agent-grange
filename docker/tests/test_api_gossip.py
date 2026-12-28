"""POST /v1/gossip without HTTP (5.3). `GossipApp.handle` is everything a
request goes through once it is read, and `parse_reply` is what a requester
makes of an answer.

The checks come in this order (R5.12, R5.17, R5.13, R5.39, R5.11, R5.34,
R5.10, R5.41): a source that is no grange address, 403; a body over 1 MiB,
413; a device without the grange tag, 403, before anything the request says
is read; a body that is not JSON or has no group object, 400; another
`proto`, 409; a group this grange does not carry, 409 with the groups it does
carry; another super user key for the group, 409; a message over a cap, 413;
a malformed one, 400; and last a key entry or a statement whose signature
does not check, 403 with nothing merged. What is refused is counted for
/health (R5.14), kept for /v1/mesh (R5.25), and entered in the ledger of the
address it came from (R5.22).
"""
import copy
import http.client
import json
import threading
import unittest

import freshness
from grange import keys
from grange.api_gossip import GossipApp, make_handler, parse_reply
from grange.clock import FakeClock
from grange.config import Config
from grange.freshness_watch import FreshnessState
from grange.gossip import Core
from grange.httpbase import Server
from grange.model import GrangeEntry, encode_json, json_size, parse_gossip
from grange.stats import Stats

from helpers import agent, board, listed, make_store
from keysupport import EXAMPLE, Lead, Reader, Signer, needs_openssl

KEY = EXAMPLE["group_superuser_public_key"]          # a super user's public key, as `.env` has it
KEY_HASH = EXAMPLE["group_superuser_public_key_hash"]
OTHER_KEY = EXAMPLE["key_entry"]["signed"]["public_key"]    # any other key will do for another super user's
ENTRY = EXAMPLE["key_entry"]
STATEMENT = EXAMPLE["statement"]

ALICE_IP, BOB_IP = "100.64.0.6", "100.64.0.7"        # granges: on the tailnet, with the tag
STRANGER_IP = "100.64.0.40"                          # on the tailnet, without the tag (5.5, example 4)
LAN_IP = "192.168.1.26"                              # no tailnet address at all
MIB = 1 << 20
NO_REJECTIONS = {"proto": 0, "group": 0, "superuser": 0, "identity": 0, "key": 0, "statement": 0, "overflow": 0}
# What makes a message a repair (R5.10): its two digests, here of a grange that remembers no entry.
REPAIR = {"lead_agent_digest": {}, "read_only_agent_digest": {}}
READ_ONLY = keys.READ_ONLY_AGENT                     # R4.24: the kind of a read-only agent's key entry


def read_only(entry: dict, agent: str = "alice-frolic") -> dict:
    """A lead agent's entry, as JSON, written as a read-only agent's (R4.24):
    `read_only_agent` where it had `lead_agent`. The signature is left as it
    was, so it is the signature of the other text."""
    signed = {("read_only_agent" if name == "lead_agent" else name): (agent if name == "lead_agent" else value)
              for name, value in entry["signed"].items()}
    return {"signed": signed, "sig": entry["sig"]}


def on_tailnet(ip: str) -> bool:
    return ip.startswith("100.64.")


class Endpoint(unittest.TestCase):
    """The gossip endpoint of the grange `djp3`, on a clock the test moves."""
    groups = (("default", KEY),)
    identity_check = True               # tailnet mode; False is plain mode, where R5.13 is not run (R6.9)

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.stats = Stats(self.clock)
        self.lines = []
        self.app = self.endpoint()

    def endpoint(self, core=None) -> GossipApp:
        identity = (lambda ip: ip != STRANGER_IP) if self.identity_check else None
        return GossipApp(self.store, core, self.stats, self.store.cfg, allow_source=on_tailnet, identity=identity,
                         log=self.lines.append)

    def message(self, name="default", sender="alice", **fields) -> dict:
        """A message about a group from `alice`, who has this grange's super
        user key for it: a push of nothing. `fields` replace or add fields of
        the group object."""
        cfg = self.store.cfg
        key_hash = cfg.superuser_hash(name) if cfg.carries(name) else None
        group = {"name": name, "group_superuser_public_key_hash": key_hash, "sending_grange": sender,
                 "granges": {}, "key_entries": [], "lead_agent_statements": []}
        group.update(fields)
        return {"proto": 5, "group": group}

    def post(self, body, source=ALICE_IP) -> tuple:
        return self.app.handle(source, body if isinstance(body, bytes) else encode_json(body))

    def rejected(self) -> dict:
        return self.stats.snapshot()["rejected"]

    def counted(self, kind=None) -> None:
        """Exactly one refusal counted, under `kind`, or none at all."""
        want = dict(NO_REJECTIONS)
        if kind is not None:
            want[kind] = 1
        self.assertEqual(self.rejected(), want)

    def refused(self, body, status: int, kind=None, source=ALICE_IP) -> dict:
        """Refused with `status` and an `error` text, counted under `kind` or
        not at all, with nothing merged. Returns the refusal's body."""
        before = self.rejected()
        got, answer = self.post(body, source)
        self.assertEqual(got, status, answer)
        self.assertIsInstance(answer["error"], str)
        self.assertTrue(answer["error"])
        want = dict(before)
        if kind is not None:
            want[kind] += 1
        self.assertEqual(self.rejected(), want)
        return answer

    def nothing_merged(self) -> None:
        for name in self.store.cfg.group_names:
            self.assertEqual(listed(self.store, name), set(), name)
            self.assertEqual(self.store.mesh_view(name)["lead_agents"], [], name)
            self.assertEqual(self.store.mesh_view(name)["read_only_agents"], [], name)
            self.assertEqual(board(self.store, name), {}, name)
        self.assertEqual((self.store.cursor, self.store.events), (1, []))


class SourceSizeAndShapeTest(Endpoint):
    def test_a_source_that_is_no_grange_address_is_403(self):
        """R5.12, counted as `identity` (R5.14)."""
        self.refused(self.message(granges={"alice": [1763323200123, 418, False]}), 403, "identity", source=LAN_IP)
        self.nothing_merged()
        self.counted("identity")

    def test_nothing_from_such_a_source_is_looked_at(self):
        """R5.12: whatever the body is, the answer is the 403."""
        for body in (b"", b"{", b" " * (MIB + 1), encode_json({"proto": 2}), encode_json(self.message(name="other"))):
            answer = self.refused(body, 403, "identity", source=LAN_IP)
            self.assertNotIn("groups", answer)
        self.nothing_merged()

    def test_a_body_over_1_mib_is_413(self):
        """R5.17, counted as `overflow` (R5.14)."""
        self.refused(b" " * (MIB + 1), 413, "overflow")
        good = encode_json(self.message(granges={"alice": [1763323200123, 418, False]}))
        self.refused(good + b" " * (MIB + 1 - len(good)), 413, "overflow")
        self.nothing_merged()

    def test_a_body_of_exactly_1_mib_is_read(self):
        """R5.17: at most 1 MiB."""
        good = encode_json(self.message(granges={"alice": [1763323200123, 418, False]}))
        self.assertEqual(self.post(good + b" " * (MIB - len(good))), (204, None))
        self.assertEqual(listed(self.store), {"alice"})
        self.counted()

    def test_a_body_that_is_not_json_is_400(self):
        """R9.10. No counter of R5.14 is for it."""
        for raw in (b"", b"{", b"\xff", b"NaN", b"[1,]", b'{"proto": 5, "group": {"name": Infinity}}', b"proto=3"):
            self.refused(raw, 400)
        self.counted()
        self.nothing_merged()

    def test_a_body_nested_too_deep_to_read_is_400(self):
        """R9.10, within the 1 MiB of R5.17: answered 400 like any body that is not valid JSON."""
        for raw in (b"[" * 400_000, b'{"proto":5,"group":{"name":"default","granges":' + b"[" * 400_000):
            try:
                status, _ = self.post(raw)
            except RecursionError as e:
                self.fail(f"a body of {len(raw)} bytes was not answered: {type(e).__name__} came out instead")
            self.assertEqual(status, 400)
        self.counted()
        self.nothing_merged()

    def test_a_message_with_no_group_object_is_400(self):
        """R5.39: one group object, and not a name or a list of them."""
        group = self.message(granges={"alice": [1763323200123, 418, False]})["group"]
        for body in ({"proto": 5}, {"proto": 5, "group": "default"}, {"proto": 5, "group": None},
                     {"proto": 5, "group": [group]}, {"proto": 5, "groups": [group]}, {"proto": 5, **group},
                     {"proto": 5, "group": "default", "superuser_public_key_hash": KEY_HASH, "from": "alice",
                      "records": [], "key_entries": []}):
            self.refused(body, 400)
        for body in ([], [self.message()], "default", 3, None):
            self.refused(body, 400)
        self.counted()
        self.nothing_merged()

    def test_a_group_object_without_a_name_that_is_an_id_is_400(self):
        """R5.28, R5.39."""
        for name in ("Default", "", "default\n", "bob\x1b[2J", None, 7, ["default"]):
            self.refused(self.message(name=name), 400)
        body = self.message()
        del body["group"]["name"]
        self.refused(body, 400)
        self.counted()


class ProtoGroupAndSuperUserTest(Endpoint):
    groups = (("staging", OTHER_KEY), ("default", KEY), ("scratch", ""))

    def test_another_proto_is_409(self):
        """R5.11, counted as `proto`: an older one, or a later one. 3 is that of release 1.2.0, and 4 that of
        the build with key removal alone, which was never tagged (decision 105)."""
        for proto in (4, 3, 2, 1, 0, 6, 30):
            body = self.message(granges={"alice": [1763323200123, 418, False]})
            body["proto"] = proto
            self.refused(body, 409, "proto")
        self.assertEqual(self.rejected()["proto"], 7)
        self.nothing_merged()

    def test_the_refusal_names_a_proto_that_is_a_small_whole_number(self):
        """R5.11: the grange says which `proto` the message had, and which it speaks."""
        for proto in (4, 2, 0, 30, 999_999):
            body = self.message()
            body["proto"] = proto
            self.assertEqual(self.refused(body, 409, "proto")["error"], f"proto {proto}, this grange speaks 5")

    def test_the_refusal_repeats_nothing_else_a_sender_put_as_its_proto(self):
        """R5.11: a sender may put anything there, of any length. None of it is in the answer, the log,
        or the refusal list of R5.25, which keeps the words of a refusal for each source."""
        long_text = "A" * 900_000
        shown = set()
        for proto in (long_text, "\x1b[2J", "5", "4", 2.5, 5.5, 1_000_000, -1, 10 ** 400, True, [long_text],
                      {"x": long_text}):
            body = self.message()
            body["proto"] = proto
            shown.add(self.refused(body, 409, "proto")["error"])
        self.assertEqual(shown, {"proto something that is not a protocol number, this grange speaks 5"})
        kept = [row["note"] for row in self.app.refusals("default")] + self.lines
        self.assertTrue(kept)
        for text in kept:
            self.assertLess(len(text), 300, text[:120])
            self.assertNotIn("AAAA", text)
            self.assertNotIn("\x1b", text)

    def test_a_message_with_no_proto_at_all_is_one_with_another_proto(self):
        """R5.11: 409 and counted as `proto`, whatever else it holds."""
        body = self.message(granges={"alice": [1763323200123, 418, False]})
        del body["proto"]
        self.refused(body, 409, "proto")
        self.refused({"group": "default"}, 409, "proto")
        self.refused({}, 409, "proto")
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "proto": 3})
        self.nothing_merged()

    def test_a_message_in_the_form_of_release_1_1_0_is_409_and_not_400(self):
        """R5.11: its `proto` is told before the rest is looked at."""
        old = {"proto": 2, "group": "default", "superuser_public_key_hash": KEY_HASH, "from": "alice",
               "digest": {"alice": [1763323200123, 418, 12, 7.2]}, "records": [], "key_entries": []}
        self.refused(old, 409, "proto")
        self.refused({"proto": 2}, 409, "proto")
        self.nothing_merged()

    def test_a_message_with_proto_4_is_409_and_not_400(self):
        """R5.11, and decision 101: `proto` is 5 because a message now carries `read_only_agent_digest`. A
        grange built before read-only agents sends `proto` 4, and a repair with the one digest it had. It is
        told of its `proto`, before the rest is looked at, whatever the rest is."""
        old_repair = self.message(granges={"alice": [1763323200123, 418, False]},
                                  lead_agent_digest={"alice-web": [1, 12]})
        old_push = self.message(granges={"alice": [1763323200123, 418, False]})
        for body in (old_repair, old_push):
            body["proto"] = 4
            self.assertEqual(self.refused(body, 409, "proto")["error"], "proto 4, this grange speaks 5")
        self.nothing_merged()
        old_repair["proto"] = 5                              # the same repair under this `proto` is malformed
        self.refused(old_repair, 400)
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "proto": 2})
        self.nothing_merged()

    def test_a_group_this_grange_does_not_carry_is_409_and_names_the_groups_it_does(self):
        """R5.11, R5.39: counted as `group`; `groups` is a list of their names beside the `error` text."""
        for name in ("other", "default-2", "staging-old"):
            answer = self.refused(self.message(name=name, granges={"alice": [1763323200123, 418, False]}), 409, "group")
            self.assertIsInstance(answer["groups"], list)
            self.assertEqual(sorted(answer["groups"]), ["default", "scratch", "staging"])
        self.assertEqual(self.rejected()["group"], 3)
        self.nothing_merged()

    def test_another_super_user_key_for_the_group_is_409(self):
        """R5.34, counted as `superuser`: another key's hash, or none where this grange has one."""
        other_hash = keys.key_hash(OTHER_KEY)
        granges = {"alice": [1763323200123, 418, False]}
        self.refused(self.message(granges=granges, group_superuser_public_key_hash=other_hash), 409, "superuser")
        self.refused(self.message(granges=granges, group_superuser_public_key_hash=None), 409, "superuser")
        self.refused(self.message("staging", granges=granges, group_superuser_public_key_hash=KEY_HASH), 409,
                     "superuser")
        self.assertEqual(self.rejected()["superuser"], 3)
        self.nothing_merged()

    def test_a_key_where_this_grange_has_none_is_409_too(self):
        """R5.34: a grange whose own value for the group differs refuses."""
        self.refused(self.message("scratch", granges={"alice": [5, 1, False]},
                                  group_superuser_public_key_hash=KEY_HASH), 409, "superuser")
        self.nothing_merged()

    def test_null_equals_null(self):
        """R5.34: a group in which no grange has a super user key still gossips its granges."""
        body = self.message("scratch", granges={"alice": [1763323200123, 418, False]})
        self.assertIsNone(body["group"]["group_superuser_public_key_hash"])
        self.assertEqual(self.post(body), (204, None))
        self.assertEqual(listed(self.store, "scratch"), {"alice"})
        self.counted()

    def test_two_granges_shut_out_of_one_group_go_on_exchanging_another(self):
        """R5.34, R5.39."""
        granges = {"alice": [1763323200123, 418, False]}
        self.refused(self.message("default", granges=granges, group_superuser_public_key_hash=None), 409, "superuser")
        self.assertEqual(self.post(self.message("staging", granges=granges)), (204, None))
        self.assertEqual((listed(self.store, "default"), listed(self.store, "staging")), (set(), {"alice"}))

    def test_a_message_about_each_group_goes_to_that_group_alone(self):
        """R5.39: no group's gossip bears on another's."""
        self.assertEqual(self.post(self.message("default", granges={"alice": [5, 1, False]})), (204, None))
        self.assertEqual(self.post(self.message("staging", granges={"bob": [6, 1, False]}), BOB_IP), (204, None))
        self.assertEqual([listed(self.store, name) for name in ("default", "staging", "scratch")],
                         [{"alice"}, {"bob"}, set()])


class CapsSchemaAndIdentityTest(Endpoint):
    def test_a_message_over_a_cap_is_413(self):
        """R5.17, counted as `overflow`: 1000 entries in `granges`, 1000 in
        `lead_agent_digest`, 1000 in `read_only_agent_digest`, 200 key entries
        of the two kinds together, 200 statements."""
        one = {"alice": [1763323200123, 418, False]}
        for fields in ({"granges": {f"g{i}": [1, 1, False] for i in range(1001)}},
                       {"granges": one, **REPAIR, "lead_agent_digest": {f"lead-{i}": [1, 0] for i in range(1001)}},
                       {"granges": one, **REPAIR,
                        "read_only_agent_digest": {f"reader-{i}": 1 for i in range(1001)}},
                       {"granges": one, "key_entries": [ENTRY] * 201},
                       {"granges": one, "key_entries": [read_only(ENTRY)] * 201},
                       {"granges": one, "key_entries": [ENTRY] * 101 + [read_only(ENTRY)] * 100},
                       {"granges": one, "lead_agent_statements": [STATEMENT] * 201}):
            self.refused(self.message(**fields), 413, "overflow")
        self.assertEqual(self.rejected()["overflow"], 7)
        self.nothing_merged()

    def test_at_the_caps_of_granges_and_of_each_digest_a_message_is_taken(self):
        """R5.17: at most 1000 of each."""
        granges = {f"g{i}": [1, 1, False] for i in range(1000)}
        status, answer = self.post(self.message(granges=granges,
                                                lead_agent_digest={f"lead-{i}": [1, 0] for i in range(1000)},
                                                read_only_agent_digest={f"reader-{i}": 1 for i in range(1000)}))
        self.assertEqual(status, 200)
        self.assertEqual(len(parse_gossip(answer).granges), 1000)       # its own and 999 more: the list always fits
        self.counted()

    def test_an_id_that_breaks_the_rule_is_400_and_nothing_is_merged(self):
        """R5.28, with its example: an entry in `granges` whose id is `bob`
        followed by an escape sequence. Nothing of the message is merged."""
        good = {"alice": [1763323200123, 418, False]}
        for bad in ("bob\x1b[2J", "Bob", "bob.", "", "b" * 57):
            named, reader = copy.deepcopy(ENTRY), read_only(ENTRY)
            named["signed"]["lead_agent"] = reader["signed"]["read_only_agent"] = bad
            for fields in ({"granges": {**good, bad: [1, 1, False]}}, {"granges": good, "sending_grange": bad},
                           {"granges": good, **REPAIR, "lead_agent_digest": {bad: [1, 1]}},
                           {"granges": good, **REPAIR, "read_only_agent_digest": {bad: 1}},
                           {"granges": good, "key_entries": [named]}, {"granges": good, "key_entries": [reader]}):
                answer = self.refused(self.message(**fields), 400)
                self.assertTrue(answer["error"].isprintable())
        self.counted()
        self.nothing_merged()

    def test_a_malformed_message_is_400_and_nothing_is_merged(self):
        """R9.10."""
        good = {"alice": [1763323200123, 418, False]}
        for fields in ({"granges": {**good, "bob": [1, 1]}}, {"granges": {**good, "bob": [1, "1", False]}},
                       {"granges": good, "key_entries": {}}, {"granges": good, "lead_agent_statements": [{}]},
                       {"granges": good, "key_entries": [{}]}, {"granges": good, **REPAIR, "lead_agent_digest": []},
                       {"granges": good, **REPAIR, "read_only_agent_digest": []},
                       {"granges": good, **REPAIR, "read_only_agent_digest": {"alice-frolic": [1, 0]}},
                       {"granges": good, **REPAIR, "read_only_agent_digest": {"alice-frolic": 0}},
                       {"granges": good, **REPAIR, "lead_agent_digest": {"alice-web": 1}}):
            self.refused(self.message(**fields), 400)
        missing = self.message(granges=good)
        del missing["group"]["lead_agent_statements"]
        self.refused(missing, 400)
        self.counted()
        self.nothing_merged()

    def test_a_message_with_one_digest_and_not_the_other_is_400(self):
        """R5.10, R5.39, R9.10: a repair has `lead_agent_digest` and
        `read_only_agent_digest`, and a push neither. A message with one of
        them is neither, and is malformed: 400, with nothing merged and
        nothing counted."""
        good = {"alice": [1763323200123, 418, False]}
        for fields in ({"lead_agent_digest": {}}, {"read_only_agent_digest": {}},
                       {"lead_agent_digest": {"alice-web": [1, 12]}}, {"read_only_agent_digest": {"alice-frolic": 1}},
                       {"lead_agent_digest": {}, "read_only_agent_digest": None},
                       {"lead_agent_digest": {}, "key_entries": [ENTRY]}):
            self.refused(self.message(granges=good, **fields), 400)
        self.counted()
        self.nothing_merged()
        self.assertEqual(self.post(self.message(granges=good, **REPAIR))[0], 200)       # with both it is a repair
        self.assertEqual(listed(self.store), {"alice"})

    def test_a_key_entry_with_both_names_or_with_neither_is_400(self):
        """R4.11, R4.24, R5.41: such an entry is not well formed, so the
        whole message is refused with 400, the good entry beside it
        included, and it is counted under nothing."""
        good = {"alice": [1763323200123, 418, False]}
        both = {"signed": {**ENTRY["signed"], "read_only_agent": "alice-frolic"}, "sig": ENTRY["sig"]}
        neither = copy.deepcopy(ENTRY)
        del neither["signed"]["lead_agent"]
        for entries in ([both], [neither], [ENTRY, both], [neither, read_only(ENTRY)]):
            self.refused(self.message(granges=good, key_entries=entries), 400)
        self.counted()
        self.nothing_merged()

    def test_a_key_entry_or_statement_for_another_group_than_its_object_is_400(self):
        """R5.39, R5.41: the whole message, with nothing merged."""
        good = {"alice": [1763323200123, 418, False]}
        elsewhere = copy.deepcopy(ENTRY)
        elsewhere["signed"]["group"] = "staging"
        stated_elsewhere = copy.deepcopy(STATEMENT)
        stated_elsewhere["signed"]["group"] = "staging"
        self.refused(self.message(granges=good, key_entries=[elsewhere]), 400)
        self.refused(self.message(granges=good, lead_agent_statements=[stated_elsewhere]), 400)
        self.counted()
        self.nothing_merged()

    def test_a_repair_request_that_also_carries_key_entries_or_statements_is_400(self):
        """R5.10: a repair request carries the list of granges and the two digests, and no key entries or
        statements."""
        good = {"alice": [1763323200123, 418, False]}
        for fields in ({"key_entries": [ENTRY]}, {"lead_agent_statements": [STATEMENT]},
                       {"key_entries": [ENTRY], "lead_agent_statements": [STATEMENT]}):
            self.refused(self.message(granges=good, **REPAIR, **fields), 400)
            self.refused(self.message(granges=good, lead_agent_digest={"alice-web": [1, 12]},
                                      read_only_agent_digest={"alice-frolic": 1}, **fields), 400)
        self.counted()
        self.nothing_merged()

    def test_a_device_without_the_grange_tag_is_403(self):
        """R5.13, counted as `identity`: a push and a repair alike, with nothing merged."""
        good = {"alice": [1763323200123, 418, False]}
        self.refused(self.message(granges=good), 403, "identity", source=STRANGER_IP)
        self.refused(self.message(granges=good, **REPAIR), 403, "identity", source=STRANGER_IP)
        self.assertEqual(self.rejected()["identity"], 2)
        self.nothing_merged()
        self.assertEqual(self.post(self.message(granges=good)), (204, None))        # the same from a grange
        self.assertEqual(listed(self.store), {"alice"})

    def test_such_a_device_is_not_told_which_groups_this_grange_carries(self):
        """R5.11: the refusal names the groups to a grange only. In tag mode a
        device that does not carry the grange tag is refused with 403 under
        R5.13 whatever group it asks about, and is told nothing of the groups."""
        for name in ("other", "default", "another"):
            answer = self.refused(self.message(name=name), 403, "identity", source=STRANGER_IP)
            self.assertNotIn("groups", answer)
            self.assertNotIn("default", json.dumps(answer))
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "identity": 3})       # and none counted as `group`
        answer = self.refused(self.message(name="other"), 409, "group")           # a grange is told
        self.assertEqual(answer["groups"], ["default"])

    def test_such_a_device_gets_the_same_answer_whatever_it_sent(self):
        """R5.13: before anything the request says is read, beyond its size.
        It learns nothing from the answer: not the `proto`, not a group, not
        whether a key matches."""
        good = {"alice": [1763323200123, 418, False]}
        other_proto = self.message(granges=good)
        other_proto["proto"] = 2
        no_proto = self.message(granges=good)
        del no_proto["proto"]
        sent = (self.message(granges=good), self.message(granges=good, **REPAIR),
                self.message(granges=good, lead_agent_digest={}), self.message(read_only_agent_digest={}),
                b"", b"{", b"NaN", [], {"proto": 5}, {"proto": 5, "group": "default"}, other_proto, no_proto,
                self.message(name="other"), self.message(name="Not A Name"),
                self.message(group_superuser_public_key_hash=None),
                self.message(group_superuser_public_key_hash=keys.key_hash(OTHER_KEY)),
                self.message(granges={f"g{i}": [1, 1, False] for i in range(1001)}),
                self.message(granges={"bob": [1, 1]}), self.message(sending_grange="Not An Id"),
                self.message(**REPAIR, key_entries=[ENTRY]),
                self.message(key_entries=[{**ENTRY, "sig": STATEMENT["sig"]}]),
                self.message(key_entries=[read_only(ENTRY)]),
                self.message(key_entries=[ENTRY], lead_agent_statements=[STATEMENT]))
        answers = [self.post(body, source=STRANGER_IP) for body in sent]
        self.assertEqual(answers[0][0], 403)
        self.assertEqual(answers, [answers[0]] * len(sent))
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "identity": len(sent)})
        self.assertEqual([(r["kind"], r["status"], r["count"]) for r in self.app.refusals("default")],
                         [("identity", 403, len(sent))])
        self.nothing_merged()

    def test_its_size_is_all_that_is_read_of_such_a_request(self):
        """R5.13 with R5.17: over 1 MiB is 413 for any source on the tailnet, and says nothing of this grange."""
        answer = self.refused(b" " * (MIB + 1), 413, "overflow", source=STRANGER_IP)
        self.assertEqual(self.post(b" " * (MIB + 1)), (413, answer))               # the same to a grange
        self.refused(b" " * MIB, 403, "identity", source=STRANGER_IP)


class PlainModeTest(Endpoint):
    identity_check = False

    def test_without_a_sidecar_the_identity_check_is_not_run(self):
        """R6.9: only the source address is held to the network."""
        self.assertEqual(self.post(self.message(granges={"alice": [5, 1, False]}), source=STRANGER_IP), (204, None))
        self.refused(self.message(granges={"bob": [5, 1, False]}), 403, "identity", source=LAN_IP)
        self.assertEqual(listed(self.store), {"alice"})

    def test_a_group_not_carried_is_still_409_with_the_groups(self):
        """R5.11, with no identity check to run first (R6.9)."""
        answer = self.refused(self.message(name="other"), 409, "group", source=STRANGER_IP)
        self.assertEqual(answer["groups"], ["default"])


class OrderOfChecksTest(Endpoint):
    """Two faults in one request: the earlier check answers."""
    groups = (("default", KEY), ("staging", ""))

    def test_each_check_comes_before_the_ones_after_it(self):
        """R5.12, R5.17, R5.13, R5.39, R5.11, R5.34, R5.10, R5.41, in that order."""
        other_hash = keys.key_hash(OTHER_KEY)
        too_many = {f"g{i}": [1, 1, False] for i in range(1001)}
        good = {"alice": [1763323200123, 418, False]}
        old_form = self.message(name="other", granges=too_many)
        old_form["proto"] = 2
        cases = (
            ("the source, before the size", LAN_IP, b" " * (MIB + 1), 403, "identity"),
            ("the size, before the tag", STRANGER_IP, b"{" * (MIB + 1), 413, "overflow"),
            ("the size, before JSON", ALICE_IP, b"{" * (MIB + 1), 413, "overflow"),
            ("the tag, before JSON", STRANGER_IP, b"{", 403, "identity"),
            ("the tag, before the group object", STRANGER_IP, {"proto": 5}, 403, "identity"),
            ("the tag, before proto", STRANGER_IP, old_form, 403, "identity"),
            ("the tag, before the group carried", STRANGER_IP, self.message(name="other"), 403, "identity"),
            ("the tag, before the super user key", STRANGER_IP,
             self.message(granges=good, group_superuser_public_key_hash=None), 403, "identity"),
            ("the tag, before the caps", STRANGER_IP, self.message(granges=too_many), 403, "identity"),
            ("the tag, before the schema", STRANGER_IP, self.message(granges={"bob": [1, 1]}), 403, "identity"),
            ("the tag, before a repair with key entries", STRANGER_IP,
             self.message(granges=good, **REPAIR, key_entries=[ENTRY]), 403, "identity"),
            ("the tag, before the signatures", STRANGER_IP,
             self.message(granges=good, key_entries=[{**ENTRY, "sig": STATEMENT["sig"]}]), 403, "identity"),
            ("JSON, before proto", ALICE_IP, b'{"proto": 2', 400, None),
            ("proto, before the group object", ALICE_IP, {"proto": 2}, 409, "proto"),
            ("proto, before the group carried", ALICE_IP, old_form, 409, "proto"),
            ("the group object, before anything in it", ALICE_IP,
             {"proto": 5, "name": "other", "granges": too_many}, 400, None),
            ("the group carried, before the super user key", ALICE_IP,
             self.message(name="other", group_superuser_public_key_hash=other_hash), 409, "group"),
            ("the group carried, before the caps", ALICE_IP, self.message(name="other", granges=too_many), 409,
             "group"),
            ("the group carried, before the schema", ALICE_IP,
             self.message(name="other", sending_grange="Not An Id"), 409, "group"),
            ("the super user key, before the caps", ALICE_IP,
             self.message(granges=too_many, group_superuser_public_key_hash=other_hash), 409, "superuser"),
            ("the super user key, before the schema", ALICE_IP,
             self.message(sending_grange="Not An Id", group_superuser_public_key_hash=other_hash), 409, "superuser"),
            ("the caps, before a repair with key entries", ALICE_IP,
             self.message(granges=good, **REPAIR, key_entries=[ENTRY] * 201), 413, "overflow"),
        )
        for what, source, body, status, kind in cases:
            with self.subTest(what):
                self.refused(body, status, kind, source=source)
        self.nothing_merged()


class LoggedOncePerPeerTest(Endpoint):
    groups = (("default", KEY), ("staging", ""))

    def test_each_kind_of_refusal_is_logged_once_for_a_source(self):
        """R5.11, R5.13, R5.17, R5.34: logged once per peer, and counted every time."""
        wrong_proto = self.message()
        wrong_proto["proto"] = 2
        kinds = (("proto", wrong_proto, ALICE_IP), ("group", self.message(name="other"), ALICE_IP),
                 ("superuser", self.message(group_superuser_public_key_hash=None), ALICE_IP),
                 ("overflow", self.message(granges={f"g{i}": [1, 1, False] for i in range(1001)}), ALICE_IP),
                 ("identity", self.message(), STRANGER_IP))
        for count, (kind, body, source) in enumerate(kinds, 1):
            for _ in range(3):
                self.post(body, source)
            self.assertEqual(len(self.lines), count, kind)
            self.assertIn(source, self.lines[-1])
            self.assertEqual(self.rejected()[kind], 3, kind)
        self.post(wrong_proto, BOB_IP)                       # another peer: logged for it too
        self.assertEqual(len(self.lines), len(kinds) + 1)
        self.assertEqual(self.rejected()["proto"], 4)


@needs_openssl
class Signed(Endpoint):
    """Messages with key entries and statements in them, signed for the test.
    `default` has one super user, `staging` another, and `scratch` none."""

    @classmethod
    def setUpClass(cls):
        cls.boss, cls.second, cls.outsider = Signer(), Signer(), Signer()
        cls.groups = (("default", cls.boss.public), ("staging", cls.second.public), ("scratch", ""))

    def setUp(self):
        super().setUp()
        self.lead = Lead(self.boss, "alice-web")

    def later(self, seconds: float = 300) -> int:
        """A time `seconds` ahead of this grange's clock, as `expires_at` writes one."""
        return self.store.now_ms() + int(seconds * 1000)

    def statement(self, lead=None, serial=None, agents=None, seconds: float = 300):
        lead = lead or self.lead
        agents = agents if agents is not None else [agent("acme-web-pr-98 fix tests", account="alice")]
        return lead.statement(self.later(seconds), agents, serial=serial)

    def push(self, granges=None, entries=(), statements=(), name="default", source=ALICE_IP) -> tuple:
        return self.post(self.message(name, granges=granges or {}, key_entries=[e.to_json() for e in entries],
                                      lead_agent_statements=[s.to_json() for s in statements]), source)

    def remembered(self, lead_agent="alice-web", name="default"):
        return self.store.key_entry(name, lead_agent)

    def remembered_reader(self, read_only_agent="alice-frolic", name="default"):
        """The entry this grange remembers for a read-only agent (R4.24)."""
        return self.store.key_entry(name, read_only_agent, READ_ONLY)

    def held(self, lead_agent="alice-web", name="default"):
        return self.store.statement(name, lead_agent)


class PushTest(Signed):
    def test_a_good_push_is_204_with_no_body_and_all_of_it_is_taken(self):
        """R5.10, R5.41: the entries in `granges`, the key entry, and the
        statement, which comes in the same message as the entry that checks it."""
        stmt = self.statement()
        self.assertEqual(self.push({"alice": [1763323200123, 418, False]}, [self.lead.entry], [stmt]), (204, None))
        self.assertEqual(listed(self.store), {"alice"})
        self.assertEqual((self.remembered(), self.held()), (self.lead.entry, stmt))
        self.assertEqual(board(self.store)["alice-web"]["agents"],
                         [{"github_account": "alice", "agent_name": "acme-web-pr-98 fix tests", "state": "busy"}])
        self.counted()
        self.assertEqual(self.app.refusals("default"), [])

    def test_a_push_of_one_statement_alone(self):
        """5.3: no digest and no grange to tell of."""
        self.push(entries=[self.lead.entry])
        stmt = self.statement()
        self.assertEqual(self.push(statements=[stmt]), (204, None))
        self.assertEqual(self.held(), stmt)

    def test_a_push_counts_as_a_successful_exchange_and_a_refusal_does_not(self):
        """R5.14: `last_gossip_age_s`."""
        self.push({"alice": [5, 1, False]}, [self.outsider.entry("bob-docs")])
        self.assertIsNone(self.stats.snapshot()["last_gossip_age_s"])
        self.push({"alice": [5, 1, False]})
        self.clock.advance(7)
        self.assertEqual(self.stats.snapshot()["last_gossip_age_s"], 7.0)

    def test_a_key_entry_the_super_user_did_not_sign_refuses_the_whole_message(self):
        """R5.41 and step 4 of the example in 5.6: 403, counted as `key`, and
        nothing in the message is merged, the good parts included."""
        forged = self.outsider.entry("bob-docs")
        good = self.statement()
        for entries in ([self.lead.entry, forged], [forged, self.lead.entry], [forged]):
            before = self.rejected()["key"]
            status, answer = self.push({"alice": [1763323200123, 418, False]}, entries, [good])
            self.assertEqual(status, 403)
            self.assertTrue(answer["error"])
            self.assertEqual(self.rejected()["key"], before + 1)
            self.nothing_merged()
            self.assertIsNone(self.remembered())
            self.assertIsNone(self.remembered("bob-docs"))
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "key": 3})

    def test_an_entry_signed_by_another_groups_super_user_is_not_verified_here(self):
        """R4.12, R5.39: each group has its own super user."""
        self.assertEqual(self.push(entries=[self.second.entry("alice-web", group="default")])[0], 403)
        self.assertEqual(self.push(entries=[self.boss.entry("alice-web", group="staging")], name="staging")[0], 403)
        self.assertEqual(self.rejected()["key"], 2)
        self.nothing_merged()
        theirs = self.second.entry("alice-web", group="staging")
        self.assertEqual(self.push(entries=[theirs], name="staging"), (204, None))
        self.assertEqual((self.remembered(name="staging"), self.remembered(name="default")), (theirs, None))

    def test_an_entry_changed_after_it_was_signed_is_not_verified(self):
        """R4.14: only the group's super user can raise the serial."""
        raised = self.lead.entry.to_json()
        raised["signed"]["key_serial"] = 2
        renamed = self.lead.entry.to_json()
        renamed["signed"]["lead_agent"] = "bob-docs"
        for entry in (raised, renamed):
            status, _ = self.post(self.message(granges={"alice": [5, 1, False]}, key_entries=[entry]))
            self.assertEqual(status, 403)
        self.assertEqual(self.rejected()["key"], 2)
        self.nothing_merged()

    def test_a_push_of_a_read_only_agents_entry_is_204_and_it_is_remembered_apart(self):
        """R4.24, R5.10, R5.41: carried in `key_entries` as a lead agent's is,
        and taken; no board changes. The same id as a lead agent's is another
        agent's, and neither entry takes the other's place."""
        reader, namesake = Reader(self.boss, "alice-frolic"), Reader(self.boss, "alice-web", key_serial=7)
        self.assertEqual(self.push({"alice": [1763323200123, 418, False]},
                                   [reader.entry, self.lead.entry, namesake.entry]), (204, None))
        self.assertEqual((self.remembered_reader(), self.remembered_reader("alice-web"), self.remembered()),
                         (reader.entry, namesake.entry, self.lead.entry))
        self.assertIsNone(self.remembered("alice-frolic"))
        view = self.store.mesh_view("default")
        self.assertEqual([(row["read_only_agent"], row["key_serial"]) for row in view["read_only_agents"]],
                         [("alice-frolic", 1), ("alice-web", 7)])
        self.assertEqual([(row["lead_agent"], row["key_serial"]) for row in view["lead_agents"]], [("alice-web", 1)])
        self.assertEqual((board(self.store), self.store.cursor), ({}, 1))
        self.counted()

    def test_a_removal_of_a_read_only_agents_key_is_taken_from_a_push(self):
        """R4.24, R4.23: the same entry with `null` for its key and a higher
        serial. No statement is dropped and no cursor moves, a lead agent
        of the same id on the board included."""
        reader = Reader(self.boss, "alice-web")
        stmt = self.statement()
        self.push(entries=[self.lead.entry, reader.entry], statements=[stmt])
        cursor = self.store.cursor
        gone = reader.removal()
        self.assertIsNone(gone.to_json()["signed"]["public_key"])
        self.assertEqual(self.push(entries=[gone]), (204, None))
        self.assertEqual((self.remembered_reader("alice-web"), self.remembered(), self.held()),
                         (gone, self.lead.entry, stmt))
        self.assertEqual((self.store.cursor, sorted(board(self.store))), (cursor, ["alice-web"]))
        self.assertEqual(self.push(entries=[reader.entry]), (204, None))        # the removed entry: passed over
        self.assertEqual(self.remembered_reader("alice-web"), gone)
        self.counted()

    def test_a_read_only_agents_entry_the_super_user_did_not_sign_refuses_the_whole_message(self):
        """R5.41, R4.12: 403, counted as `key`, and nothing in the message
        is merged, the good parts included."""
        forged = self.outsider.read_only_entry("alice-frolic")
        good = self.statement()
        for entries in ([self.lead.entry, forged], [forged, self.lead.entry], [forged]):
            status, answer = self.push({"alice": [1763323200123, 418, False]}, entries, [good])
            self.assertEqual(status, 403)
            self.assertTrue(answer["error"])
            self.nothing_merged()
            self.assertIsNone(self.remembered_reader())
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "key": 3})

    def test_an_entry_of_one_kind_sent_under_the_other_kinds_name_is_not_verified(self):
        """R4.24, with its example: change `read_only_agent` to `lead_agent`
        in the entry and it no longer verifies, since the first line of its
        text is then another; and a lead agent's entry cannot be passed off
        as a read-only agent's. Each is well formed, and refused with 403."""
        reader = Reader(self.boss, "alice-frolic")
        as_lead = reader.entry.to_json()
        as_lead["signed"]["lead_agent"] = as_lead["signed"].pop("read_only_agent")
        as_reader = self.lead.entry.to_json()
        as_reader["signed"]["read_only_agent"] = as_reader["signed"].pop("lead_agent")
        raised = reader.entry.to_json()
        raised["signed"]["key_serial"] = 2
        renamed = reader.entry.to_json()
        renamed["signed"]["read_only_agent"] = "alice-grange-viz"
        for entry in (as_lead, as_reader, raised, renamed):
            status, _ = self.post(self.message(granges={"alice": [5, 1, False]}, key_entries=[entry]))
            self.assertEqual(status, 403)
        self.assertEqual(self.rejected()["key"], 4)
        self.nothing_merged()
        self.assertEqual(self.push(entries=[reader.entry, self.lead.entry]), (204, None))      # as they were signed
        self.assertEqual((self.remembered_reader(), self.remembered()), (reader.entry, self.lead.entry))

    def test_a_read_only_agents_entry_that_is_not_newer_is_passed_over_with_no_refusal(self):
        """R5.41: held against what is remembered for its own kind, and
        passed over before its signature is checked, so one nobody signed
        refuses nothing when its serial is not higher."""
        reader = Reader(self.boss, "alice-frolic", key_serial=2)
        self.push(entries=[reader.entry, Lead(self.boss, "alice-frolic", key_serial=9).entry])
        for serial in (1, 2):
            forged = self.outsider.read_only_entry("alice-frolic", key_serial=serial)
            self.assertEqual(self.push({"bob": [5, serial, False]}, [forged]), (204, None))
        self.counted()
        self.assertEqual(listed(self.store), {"bob"})               # the rest of such a message is merged
        self.assertEqual(self.remembered_reader(), reader.entry)
        forged = self.outsider.read_only_entry("alice-frolic", key_serial=3)   # higher among read-only agents,
        self.assertEqual(self.push(entries=[forged])[0], 403)                   # though the lead agent's is 9
        self.counted("key")

    def test_a_group_with_no_super_user_key_takes_granges_and_verifies_no_key_entry(self):
        """R4.12, R5.34."""
        self.assertEqual(self.push({"alice": [5, 1, False]}, name="scratch"), (204, None))
        entry = self.boss.entry("alice-web", group="scratch")
        self.assertEqual(self.push({"bob": [5, 1, False]}, [entry], name="scratch")[0], 403)
        self.assertEqual(self.rejected()["key"], 1)
        self.assertEqual(listed(self.store, "scratch"), {"alice"})
        self.assertIsNone(self.remembered(name="scratch"))

    def test_a_forged_statement_refuses_the_whole_message(self):
        """R5.41 and step 6 of 4.6: this grange remembers the entry with key
        serial 1, and the signature does not check against it. 403, counted as
        `statement`, and no board changes."""
        self.push(entries=[self.lead.entry], statements=[self.statement(serial=15)])
        cursor, events = self.store.cursor, list(self.store.events)
        forged = self.outsider.statement("alice-web", 16, self.later(), [agent("acme-web-pr-98", account="bob")])
        status, answer = self.push({"bob": [1763321990310, 541, False]}, statements=[forged], source=BOB_IP)
        self.assertEqual(status, 403)
        self.assertTrue(answer["error"])
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "statement": 1})
        self.assertEqual(listed(self.store), set())
        self.assertEqual(self.held().statement_serial, 15)
        self.assertEqual((self.store.cursor, self.store.events), (cursor, events))
        true_13 = self.statement(serial=13)                 # the true statement 13, sent again: passed over
        self.assertEqual(self.push(statements=[true_13]), (204, None))
        self.assertEqual(self.held().statement_serial, 15)
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "statement": 1})

    def test_a_forged_statement_beside_good_ones_refuses_them_too(self):
        """R5.41: the whole message, wherever in it the forged one stands."""
        bob = Lead(self.boss, "bob-docs")
        self.push(entries=[self.lead.entry])
        forged = self.outsider.statement("alice-web", 2, self.later(), [agent("acme-web-pr-98")])
        good = bob.statement(self.later(), [agent("acme-web-pr-102 review", "waiting", "bob")])
        for statements in ([good, forged], [forged, good]):
            status, _ = self.push({"bob": [5, 1, False]}, [bob.entry], statements)
            self.assertEqual(status, 403)
            self.assertEqual((listed(self.store), self.remembered("bob-docs"), board(self.store)), (set(), None, {}))
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "statement": 2})

    def test_a_forged_statement_beside_the_entry_that_would_check_it(self):
        """R5.41: checked against the entry the message brings, and nothing is merged, that entry included."""
        forged = self.outsider.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98")])
        self.assertEqual(self.push({"alice": [5, 1, False]}, [self.lead.entry], [forged])[0], 403)
        self.counted("statement")
        self.nothing_merged()
        self.assertIsNone(self.remembered())

    def test_a_statement_signed_by_another_lead_agents_key_is_forged(self):
        """Step 7 of 4.6, by gossip: `bob-docs` signs under the id `alice-web`."""
        bob = Lead(self.boss, "bob-docs")
        self.push(entries=[self.lead.entry, bob.entry])
        forged = bob.signer.statement("alice-web", 1, self.later(), [agent("acme-web-pr-98")])
        self.assertEqual(self.push(statements=[forged])[0], 403)
        self.counted("statement")
        self.assertEqual(board(self.store), {})

    def test_a_changed_statement_is_forged(self):
        """R5.41, R4.20: a state changed, or a later time written in, after it was signed."""
        self.push(entries=[self.lead.entry])
        changed = self.statement(serial=3).to_json()
        changed["signed"]["agents"][0]["state"] = "idle"
        self.assertEqual(self.post(self.message(lead_agent_statements=[changed]))[0], 403)
        later = self.statement(serial=4).to_json()
        later["signed"]["expires_at"] += 3_600_000          # no device without the key makes one last longer (R4.20)
        self.assertEqual(self.post(self.message(lead_agent_statements=[later]))[0], 403)
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "statement": 2})
        self.assertEqual(board(self.store), {})

    def test_what_has_only_come_late_is_passed_over_with_no_refusal_and_no_count(self):
        """R5.41: an entry or a statement that is not newer; a statement a
        replaced key signed; one whose entry has not come; one that has
        expired, or expires too far ahead."""
        first_entry = self.lead.entry
        old = self.statement(serial=1)
        self.push(entries=[first_entry], statements=[old])
        self.lead.new_key()
        current = self.statement(serial=5)
        self.push(entries=[self.lead.entry], statements=[current])
        self.assertEqual((self.remembered().key_serial, self.held()), (2, current))
        cursor = self.store.cursor

        carol = Lead(self.boss, "carol")
        ahead = Lead(self.boss, "alice-web", key_serial=3)
        expired = Lead(self.boss, "bob-docs")
        self.push(entries=[expired.entry])
        late = (
            ("an entry that is not newer", {"entries": [first_entry]}),
            ("the entry remembered, again", {"entries": [self.lead.entry]}),
            ("a statement that is not newer", {"statements": [self.statement(serial=4)]}),
            ("the statement held, again", {"statements": [current]}),
            ("a statement a replaced key signed", {"statements": [old]}),
            ("a statement whose entry has not come", {"statements": [carol.statement(self.later(), [])]}),
            ("a statement with a key serial not remembered yet", {"statements": [ahead.statement(self.later(), [])]}),
            ("a statement that has expired", {"statements": [expired.statement(self.later(0), [])]}),
            ("a statement that expired long ago", {"statements": [expired.statement(self.later(-3600), [])]}),
            ("a statement that expires too far ahead",
             {"statements": [expired.statement(self.later(72 * 3600 + 1), [])]}),
        )
        for what, parts in late:
            with self.subTest(what):
                self.assertEqual(self.push(**parts), (204, None))
                self.assertEqual((self.remembered().key_serial, self.held()), (2, current))
                self.assertEqual(sorted(board(self.store)), ["alice-web"])
                self.assertEqual(self.store.cursor, cursor)
        self.counted()
        self.assertEqual(self.app.refusals("default"), [])

    def test_a_statement_that_is_not_newer_is_passed_over_before_its_signature_is_checked(self):
        """R5.41: so sending old ones costs a grange nothing, and refuses nothing."""
        self.push(entries=[self.lead.entry], statements=[self.statement(serial=15)])
        for serial in (15, 14, 1):
            forged = self.outsider.statement("alice-web", serial, self.later(), [agent("acme-web-pr-98")])
            self.assertEqual(self.push({"bob": [5, serial, False]}, statements=[forged]), (204, None))
        self.counted()
        self.assertEqual(listed(self.store), {"bob"})                # the rest of such a message is merged
        self.assertEqual(self.held().statement_serial, 15)


class RepairTest(Signed):
    def setUp(self):
        """This grange lists `bob`, remembers three lead agents, holds
        statements of two of them, and remembers two read-only agents."""
        super().setUp()
        self.bob, self.carol = Lead(self.boss, "bob-docs", key_serial=2), Lead(self.boss, "carol")
        self.frolic, self.viz = Reader(self.boss, "alice-frolic"), Reader(self.boss, "alice-grange-viz", key_serial=3)
        self.alice_12 = self.statement(serial=12)
        self.bob_40 = self.statement(self.bob, serial=40, agents=[agent("acme-web-pr-102 review", "waiting", "bob")],
                                     seconds=60)
        self.assertEqual(self.push({"bob": [1763321990310, 541, False]},
                                   [self.lead.entry, self.bob.entry, self.carol.entry, self.frolic.entry,
                                    self.viz.entry],
                                   [self.alice_12, self.bob_40], source=BOB_IP), (204, None))

    def repair(self, digest: dict, read_only: dict = None, granges=None, source=ALICE_IP):
        """A repair request from `alice`, with her digest of lead agents and
        her digest of read-only agents, which lists none unless it is given:
        (status, the answer parsed as a message, the answer as it was)."""
        granges = granges if granges is not None else {"alice": [1763323200123, 418, False]}
        status, answer = self.post(self.message(granges=granges, lead_agent_digest=digest,
                                                read_only_agent_digest=read_only or {}), source)
        return status, parse_gossip(answer), answer

    def test_a_good_repair_is_200_with_the_whole_list_the_two_digests_and_what_the_requester_lacks(self):
        """R5.10, R5.40: asked by a grange that has just started, whose
        digests list no lead agent and no read-only agent."""
        status, msg, answer = self.repair({})
        self.assertEqual(status, 200)
        self.assertEqual(sorted(answer), ["group", "proto"])
        self.assertEqual(sorted(answer["group"]), ["granges", "group_superuser_public_key_hash", "key_entries",
                                                   "lead_agent_digest", "lead_agent_statements", "name",
                                                   "read_only_agent_digest", "sending_grange"])
        self.assertEqual((msg.proto, msg.group, msg.sender), (5, "default", "djp3"))
        self.assertEqual(msg.superuser_hash, keys.key_hash(self.boss.public))
        self.assertEqual(msg.granges, {"djp3": self.store.own_entry(),                 # its own entry included
                                       "alice": GrangeEntry(1763323200123, 418, False),
                                       "bob": GrangeEntry(1763321990310, 541, False)})
        self.assertEqual(msg.digest, {"alice-web": (1, 12), "bob-docs": (2, 40), "carol": (1, 0)})
        self.assertEqual(msg.read_only_digest, {"alice-frolic": 1, "alice-grange-viz": 3})
        self.assertEqual(answer["group"]["read_only_agent_digest"], {"alice-frolic": 1, "alice-grange-viz": 3})
        self.assertCountEqual(msg.key_entries, [self.lead.entry, self.bob.entry, self.carol.entry, self.frolic.entry,
                                                self.viz.entry])
        self.assertEqual([e.read_only for e in msg.key_entries], [False] * 3 + [True] * 2)   # lead agents' first
        self.assertCountEqual(msg.statements, [self.alice_12, self.bob_40])
        self.assertTrue(msg.is_repair)
        self.counted()

    def test_the_requesters_list_is_merged(self):
        """R5.10: its own entry included, which is how a grange becomes known."""
        self.repair({}, granges={"alice": [1763323200123, 418, False], "carol": [1763320000000, 9, False]})
        self.assertEqual(listed(self.store), {"alice", "bob", "carol"})

    def test_the_answer_carries_exactly_what_the_digest_shows_the_requester_to_lack(self):
        """R5.40: each entry with a higher serial than the digest gives, or
        whose lead agent it does not list; each statement held that is newer
        than it gives, or whose lead agent it does not list."""
        whole = {"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]}
        readers = {"alice-frolic": 1, "alice-grange-viz": 3}
        cases = (
            ("it has everything", whole, [], []),
            ("it is behind on one statement", {**whole, "alice-web": [1, 11]}, [], ["alice-web"]),
            ("it has taken no statement of one", {**whole, "bob-docs": [2, 0]}, [], ["bob-docs"]),
            ("it has an older key for one", {**whole, "bob-docs": [1, 77]}, ["bob-docs"], ["bob-docs"]),
            ("it does not list one", {"bob-docs": [2, 40], "carol": [1, 0]}, ["alice-web"], ["alice-web"]),
            ("it does not list one that has no statement", {"alice-web": [1, 12], "bob-docs": [2, 40]},
             ["carol"], []),
            ("it is ahead on a statement", {**whole, "alice-web": [1, 13]}, [], []),
            ("it is ahead on a key", {**whole, "alice-web": [2, 0]}, [], []),
            ("it lists one this grange does not", {**whole, "djp3": [4, 4]}, [], []),
            ("it lists none", {}, ["alice-web", "bob-docs", "carol"], ["alice-web", "bob-docs"]),
        )
        for what, digest, entries, statements in cases:
            with self.subTest(what):
                status, msg, _ = self.repair(digest, readers)
                self.assertEqual(status, 200)
                self.assertEqual(sorted(e.lead_agent for e in msg.key_entries), entries)
                self.assertEqual(sorted(s.lead_agent for s in msg.statements), statements)
                self.assertEqual(msg.digest, {"alice-web": (1, 12), "bob-docs": (2, 40), "carol": (1, 0)})
                self.assertEqual(msg.read_only_digest, readers)
                self.assertEqual(sorted(msg.granges), ["alice", "bob", "djp3"])       # whole, whatever is lacking

    def test_the_answer_carries_exactly_the_read_only_agents_entries_the_digest_shows_the_requester_to_lack(self):
        """R5.40: each read-only agent's entry whose serial is higher than
        the requester's `read_only_agent_digest` gives, or whose id it does
        not list. What the digest of lead agents says of an id decides
        nothing here, and no statement is sent for a read-only agent."""
        leads = {"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]}
        whole = {"alice-frolic": 1, "alice-grange-viz": 3}
        cases = (
            ("it has everything", whole, []),
            ("it has an older key for one", {**whole, "alice-grange-viz": 2}, ["alice-grange-viz"]),
            ("it does not list one", {"alice-grange-viz": 3}, ["alice-frolic"]),
            ("it is ahead on a key", {**whole, "alice-frolic": 2}, []),
            ("it lists one this grange does not", {**whole, "bob-frolic": 4}, []),
            ("it lists none", {}, ["alice-frolic", "alice-grange-viz"]),
        )
        for what, read_only_digest, entries in cases:
            with self.subTest(what):
                status, msg, _ = self.repair(leads, read_only_digest)
                self.assertEqual(status, 200)
                self.assertEqual(sorted(e.agent_id for e in msg.key_entries), entries)
                self.assertTrue(all(e.read_only for e in msg.key_entries))
                self.assertEqual(msg.statements, ())
                self.assertEqual(msg.read_only_digest, whole)                           # whole, whatever is lacking
                self.assertEqual(msg.digest, {"alice-web": (1, 12), "bob-docs": (2, 40), "carol": (1, 0)})
        with self.subTest("the ids of read-only agents listed among lead agents, and the other way round"):
            _, msg, _ = self.repair({**leads, "alice-frolic": [1, 0], "alice-grange-viz": [3, 0]},
                                    {"alice-web": 1, "bob-docs": 2, "carol": 1})
            self.assertEqual(sorted(e.agent_id for e in msg.key_entries), ["alice-frolic", "alice-grange-viz"])
            _, msg, _ = self.repair({"alice-frolic": [9, 9]}, whole)
            self.assertEqual(sorted(e.lead_agent for e in msg.key_entries), ["alice-web", "bob-docs", "carol"])
        self.counted()

    def test_a_removal_of_a_read_only_agents_key_is_answered_like_any_entry(self):
        """R5.40, R4.23, R4.24: its serial is the one the digest gives, and
        a requester whose digest gives a lower one is sent the removal."""
        gone = self.frolic.removal()
        self.assertEqual(self.push(entries=[gone]), (204, None))
        _, msg, answer = self.repair({"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]},
                                     {"alice-frolic": 1, "alice-grange-viz": 3})
        self.assertEqual(msg.read_only_digest, {"alice-frolic": 2, "alice-grange-viz": 3})
        self.assertEqual(msg.key_entries, (gone,))
        self.assertEqual(answer["group"]["key_entries"], [gone.to_json()])
        self.assertIsNone(answer["group"]["key_entries"][0]["signed"]["public_key"])
        _, msg, _ = self.repair({"alice-web": [1, 12], "bob-docs": [2, 40], "carol": [1, 0]},
                                {"alice-frolic": 2, "alice-grange-viz": 3})
        self.assertEqual(msg.key_entries, ())

    def test_what_is_sent_is_as_it_was_signed(self):
        """5.3: nothing added."""
        _, _, answer = self.repair({"bob-docs": [2, 40], "carol": [1, 0]}, {"alice-grange-viz": 3})
        self.assertEqual(answer["group"]["key_entries"], [self.lead.entry.to_json(), self.frolic.entry.to_json()])
        self.assertEqual(answer["group"]["lead_agent_statements"], [self.alice_12.to_json()])

    def test_the_answer_sends_no_statement_that_has_expired_by_this_granges_clock(self):
        """R5.40. The serials of it stay in the digest (R4.19)."""
        self.clock.advance(60)                              # the time `bob-docs` signed: 60 seconds on
        _, msg, _ = self.repair({})
        self.assertEqual([s.lead_agent for s in msg.statements], ["alice-web"])
        self.assertEqual(msg.digest["bob-docs"], (2, 40))
        self.assertEqual(len(msg.key_entries), 5)

    def test_a_repair_changes_no_board(self):
        """R5.6: what a grange learns of another grange moves no cursor."""
        cursor = self.store.cursor
        self.repair({})
        self.repair({"alice-web": [1, 99]})
        self.assertEqual(self.store.cursor, cursor)

    def test_a_repair_about_one_group_answers_about_that_group_alone(self):
        """R5.39."""
        status, answer = self.post(self.message("staging", granges={"alice": [5, 1, False]}, **REPAIR))
        msg = parse_gossip(answer)
        self.assertEqual((status, msg.group, msg.superuser_hash), (200, "staging", keys.key_hash(self.second.public)))
        self.assertEqual((sorted(msg.granges), msg.digest, msg.read_only_digest, msg.key_entries, msg.statements),
                         (["alice", "djp3"], {}, {}, (), ()))
        self.assertEqual(listed(self.store, "default"), {"bob"})


class RefusalListTest(Endpoint):
    """R5.25: the incoming requests refused and counted, by reason, source, and group."""
    groups = (("default", KEY), ("staging", ""))

    def wrong_proto(self) -> dict:
        body = self.message()
        body["proto"] = 2
        return body

    def test_one_entry_for_each_pair_of_reason_and_source(self):
        """R5.25: the fields of an entry, and the newest first."""
        self.post(self.wrong_proto())
        self.clock.advance(10)
        self.post(self.message(name="other"))
        self.clock.advance(10)
        self.post(self.message(), source=STRANGER_IP)
        self.clock.advance(5)
        self.post(self.wrong_proto(), source=BOB_IP)
        self.clock.advance(1.5)
        rows = self.app.refusals("default")
        for row in rows:
            self.assertEqual(sorted(row), ["address", "count", "kind", "last_age_s", "note", "source", "status"])
        self.assertEqual([(r["source"], r["kind"], r["status"], r["count"], r["last_age_s"]) for r in rows],
                         [(BOB_IP, "proto", 409, 1, 1.5), (STRANGER_IP, "identity", 403, 1, 6.5),
                          (ALICE_IP, "group", 409, 1, 16.5), (ALICE_IP, "proto", 409, 1, 26.5)])    # newest first
        self.assertEqual([r["address"] for r in rows], [None] * 4)       # no discovered address is known here

    def test_a_pair_refused_again_is_counted_and_comes_first(self):
        """R5.25: `count` and `last_age_s`."""
        self.post(self.wrong_proto())
        self.clock.advance(100)
        self.post(self.message(name="other"))
        self.clock.advance(100)
        self.post(self.wrong_proto())
        self.clock.advance(15)
        self.post(self.wrong_proto())
        self.clock.advance(815)
        rows = self.app.refusals("default")
        self.assertEqual([(r["kind"], r["count"], r["last_age_s"]) for r in rows],
                         [("proto", 3, 815.0), ("group", 1, 930.0)])

    def test_the_note_is_the_error_text_of_the_last_one(self):
        """R5.25: `note`, and the `status` answered."""
        status, first = self.post(self.message(group_superuser_public_key_hash="sha256:" + "0" * 64))
        self.assertEqual(self.app.refusals("default")[0]["note"], first["error"])
        self.clock.advance(1)
        status, second = self.post(self.message(group_superuser_public_key_hash="sha256:" + "1" * 64))
        self.assertNotEqual(first["error"], second["error"])
        self.assertEqual([(r["note"], r["count"], r["status"]) for r in self.app.refusals("default")],
                         [(second["error"], 2, status)])

    def test_the_kind_is_the_counter_it_was_counted_under(self):
        """R5.14, R5.25: one of each, and the counts agree."""
        self.post(self.wrong_proto())
        self.post(self.message(name="other"))
        self.post(self.message(group_superuser_public_key_hash=None))
        self.post(self.message(), source=STRANGER_IP)
        self.post(self.message(), source=LAN_IP)
        self.post(b" " * (MIB + 1))
        self.post(self.message(granges={f"g{i}": [1, 1, False] for i in range(1001)}))
        rows = self.app.refusals("default")
        totals = dict(NO_REJECTIONS)
        for row in rows:
            totals[row["kind"]] += row["count"]
        self.assertEqual(totals, self.rejected())
        self.assertEqual(totals, {"proto": 1, "group": 1, "superuser": 1, "identity": 2, "key": 0, "statement": 0,
                                  "overflow": 2})
        self.assertEqual({(r["kind"], r["status"]) for r in rows},
                         {("proto", 409), ("group", 409), ("superuser", 409), ("identity", 403), ("overflow", 413)})

    def test_a_refusal_that_no_counter_is_for_is_not_listed(self):
        """R5.25 lists what is counted under `rejected`; a malformed body is counted under nothing."""
        for body in (b"{", {"proto": 5}, self.message(sending_grange="Not An Id"),
                     self.message(**REPAIR, key_entries=[ENTRY]), self.message(lead_agent_digest={}),
                     self.message(key_entries=[{"signed": {**ENTRY["signed"], "read_only_agent": "alice-frolic"},
                                                "sig": ENTRY["sig"]}])):
            self.assertEqual(self.post(body)[0], 400)
        self.assertEqual(self.app.refusals("default"), [])
        self.counted()

    def test_at_most_256_pairs_are_kept_and_the_one_refused_longest_ago_is_dropped(self):
        """R5.25, with the 256 of section 7."""
        def source(i: int) -> str:
            return f"10.0.{i // 250}.{i % 250 + 1}"
        for i in range(256):
            self.post(self.message(), source=source(i))
            self.clock.advance(1)
        rows = self.app.refusals("default")
        self.assertEqual(len(rows), 256)
        self.assertEqual((rows[0]["source"], rows[-1]["source"]), (source(255), source(0)))

        self.post(self.message(), source=source(256))        # a new pair: the oldest goes
        self.clock.advance(1)
        rows = self.app.refusals("default")
        self.assertEqual(len(rows), 256)
        self.assertEqual((rows[0]["source"], rows[-1]["source"]), (source(256), source(1)))
        self.assertNotIn(source(0), {r["source"] for r in rows})

        self.post(self.message(), source=source(1))          # refused again: no longer the oldest
        self.clock.advance(1)
        self.post(self.wrong_proto())                        # another reason from a tailnet source: a new pair
        self.clock.advance(1)
        rows = self.app.refusals("default")
        self.assertEqual(len(rows), 256)
        self.assertEqual([(r["source"], r["kind"], r["count"]) for r in rows[:2]],
                         [(ALICE_IP, "proto", 1), (source(1), "identity", 2)])
        self.assertNotIn(source(2), {r["source"] for r in rows})
        self.assertEqual(rows[-1]["source"], source(3))
        self.assertEqual(self.rejected()["identity"], 258)   # the count is of all of them, kept or not

    def test_the_same_source_under_two_reasons_is_two_pairs(self):
        """R5.25: kept by reason, source, and group."""
        self.post(self.wrong_proto())
        self.post(self.message(name="other"))
        self.post(self.wrong_proto())
        self.assertEqual(sorted((r["kind"], r["count"]) for r in self.app.refusals("default")), [("group", 1), ("proto", 2)])

    def test_the_address_is_the_discovered_address_the_source_is_or_null(self):
        """R5.25 and example 4 of 5.5: `100.64.0.40` is no discovered address."""
        self.app = self.endpoint(discovered_core(self))
        self.post(self.wrong_proto())
        self.clock.advance(1)
        self.post(self.message(), source=STRANGER_IP)
        self.clock.advance(815)
        rows = self.app.refusals("default")
        self.assertEqual([(r["source"], r["address"], r["kind"], r["status"], r["count"], r["last_age_s"])
                          for r in rows],
                         [(STRANGER_IP, None, "identity", 403, 1, 815.0),
                          (ALICE_IP, "100.64.0.6:7789", "proto", 409, 1, 816.0)])


@needs_openssl
class SignatureRefusalsInTheListTest(Signed):
    def test_a_key_entry_and_a_statement_that_do_not_check_are_listed_under_their_counters(self):
        """R5.14, R5.25: `key` and `statement`, each with the 403 answered."""
        self.push(entries=[self.outsider.entry("bob-docs")])
        self.clock.advance(1)
        self.push(entries=[self.lead.entry])
        forged = self.outsider.statement("alice-web", 1, self.later(), [])
        _, answer = self.push(statements=[forged], source=BOB_IP)
        rows = self.app.refusals("default")
        self.assertEqual([(r["source"], r["kind"], r["status"], r["count"]) for r in rows],
                         [(BOB_IP, "statement", 403, 1), (ALICE_IP, "key", 403, 1)])
        self.assertEqual(rows[0]["note"], answer["error"])
        self.assertEqual(self.rejected(), {**NO_REJECTIONS, "key": 1, "statement": 1})


class Discovery:
    """Alice's address is discovered and online, and Bob's is discovered and offline."""
    hostnames = {}

    def peers(self) -> dict:
        return {"100.64.0.6:7789": True, "100.64.0.7:7789": False}


class Transport:
    def send(self, addr, msg, expect_reply, done) -> None:
        raise AssertionError("nothing is sent because a request came in and was refused")


def discovered_core(case: Endpoint) -> Core:
    """The gossip core of the endpoint's grange, at `100.64.0.5`, after one discovery refresh."""
    core = Core(case.store, case.store.cfg, case.clock, Transport(), Discovery(), "100.64.0.5:7789", stats=case.stats)
    core.refresh_discovery()
    return core


class LedgerOfRefusedRequestsTest(Endpoint):
    """R5.22, the part of it that is this endpoint's to report: a request
    this grange refused counts in the ledger of the address it came from. It
    is the most recent request between the two, so `last_status` is the
    refusal's status, and `bytes_in` and `bytes_out` count the body read and
    the refusal answered."""

    def setUp(self):
        super().setUp()
        self.core = discovered_core(self)
        self.app = self.endpoint(self.core)
        self.untagged = set()
        self.app.identity = lambda ip: ip not in self.untagged

    def ledger(self) -> tuple:
        peer = {p["address"]: p for p in self.core.mesh_view("default")["peers"]}["100.64.0.6:7789"]
        return peer["last_status"], peer["bytes_in"], peer["bytes_out"]

    def refuse(self, body, status: int) -> None:
        """One request from Alice's address, refused with `status`, and in her ledger."""
        raw = encode_json(body)
        _, bytes_in, bytes_out = self.ledger()
        got, answer = self.app.handle(ALICE_IP, raw)
        self.assertEqual(got, status)
        self.assertEqual(self.ledger(), (status, bytes_in + len(raw), bytes_out + json_size(answer)))

    def test_an_accepted_push_is_the_most_recent_request(self):
        """R5.22: `last_status` 204 for a push, and the body read."""
        raw = encode_json(self.message(granges={"alice": [1763323200123, 418, False]}))
        self.assertEqual(self.app.handle(ALICE_IP, raw), (204, None))
        self.assertEqual(self.ledger(), (204, len(raw), 0))

    def test_a_refusal_that_is_counted_is_in_the_ledger(self):
        """Another super user key, 409; over a cap, 413; without the tag, 403."""
        self.post(self.message(granges={"alice": [1763323200123, 418, False]}))
        self.refuse(self.message(group_superuser_public_key_hash=None), 409)
        self.refuse(self.message(granges={f"g{i}": [1, 1, False] for i in range(1001)}), 413)
        self.untagged.add(ALICE_IP)
        self.refuse(self.message(granges={"alice": [1763323200123, 419, False]}), 403)

    def test_a_malformed_message_about_a_group_carried_is_in_the_ledger_too(self):
        """R5.22: whatever its outcome. A 400 is a refusal's status as much as
        a 409 is, though no counter of R5.14 is for it."""
        self.post(self.message(granges={"alice": [1763323200123, 418, False]}))
        with self.subTest("an entry in `granges` of the wrong shape"):
            self.refuse(self.message(granges={"bob": [1, 1]}), 400)
        with self.subTest("an id that breaks the rule"):
            self.refuse(self.message(granges={"bob\x1b[2J": [1, 1, False]}), 400)
        with self.subTest("a repair request that also carries key entries"):
            self.refuse(self.message(**REPAIR, key_entries=[ENTRY]), 400)
        with self.subTest("a message with one digest and not the other"):
            self.refuse(self.message(lead_agent_digest={}), 400)


class LedgersOfTwoGroupsTest(Endpoint):
    """R5.22, for a grange that carries two groups, each with a ledger of its
    own for Alice's address. A request refused before this grange read which
    group it was about is entered in the ledger of every group: `last_status`,
    and the bytes read and answered. One refused after that is in its group's
    ledger alone, and one about a group this grange does not carry is in none."""
    groups = (("default", KEY), ("staging", ""))

    def setUp(self):
        super().setUp()
        self.core = discovered_core(self)
        self.app = self.endpoint(self.core)
        self.untagged = set()
        self.app.identity = lambda ip: ip not in self.untagged
        # one push about each group, so that each ledger has something a refusal would change
        self.assertEqual(self.post(self.message("default", granges={"alice": [1763323200123, 418, False]})),
                         (204, None))
        self.assertEqual(self.post(self.message("staging", granges={"alice": [1763323200123, 418, False]})),
                         (204, None))

    def ledgers(self) -> dict:
        """group -> (last_status, bytes_in, bytes_out) for Alice's address."""
        out = {}
        for name in ("default", "staging"):
            peer = {p["address"]: p for p in self.core.mesh_view(name)["peers"]}["100.64.0.6:7789"]
            out[name] = (peer["last_status"], peer["bytes_in"], peer["bytes_out"])
        return out

    def refuse(self, body, status: int, entered_in: tuple) -> None:
        """One request from Alice's address, refused with `status`, and
        entered in the ledgers of the groups named and in no other."""
        raw = body if isinstance(body, bytes) else encode_json(body)
        before = self.ledgers()
        got, answer = self.app.handle(ALICE_IP, raw)
        self.assertEqual(got, status, answer)
        want = dict(before)
        for name in entered_in:
            _, bytes_in, bytes_out = before[name]
            want[name] = (status, bytes_in + len(raw), bytes_out + json_size(answer))
        self.assertEqual(self.ledgers(), want)

    def test_each_group_has_a_ledger_of_its_own(self):
        """R5.22, R5.39: the two pushes of the set-up, one in each."""
        ledgers = self.ledgers()
        self.assertEqual((ledgers["default"][0], ledgers["staging"][0]), (204, 204))
        self.assertGreater(ledgers["default"][1], 0)
        self.assertGreater(ledgers["staging"][1], 0)
        self.assertNotEqual(ledgers["default"][1], ledgers["staging"][1])        # each its own message's bytes

    def test_a_device_without_the_tag_is_in_the_ledger_of_every_group(self):
        """R5.22 with R5.13: 403 before anything it sent was read, whichever group that named."""
        self.untagged.add(ALICE_IP)
        for body in (self.message("default", granges={"alice": [1763323200123, 419, False]}),
                     self.message("staging"), self.message("other"), b"{", {"proto": 2}):
            with self.subTest(repr(body)[:60]):
                self.refuse(body, 403, ("default", "staging"))

    def test_a_body_over_the_cap_is_in_the_ledger_of_every_group(self):
        """R5.22 with R5.17: 413."""
        good = encode_json(self.message("staging", granges={"alice": [1763323200123, 419, False]}))
        self.refuse(good + b" " * (MIB + 1 - len(good)), 413, ("default", "staging"))

    def test_a_body_that_is_not_json_is_in_the_ledger_of_every_group(self):
        """R5.22 with R9.10: 400, though no counter of R5.14 is for it."""
        for raw in (b"{", b"", b"NaN", b'{"proto": 5, "group": {"name": "staging"'):
            with self.subTest(raw):
                self.refuse(raw, 400, ("default", "staging"))
        self.counted()

    def test_a_message_with_no_group_object_to_read_is_in_the_ledger_of_every_group(self):
        """R5.22 with R5.39: 400. No group was read, so it is about none of them more than another."""
        for body in ({"proto": 5}, {"proto": 5, "group": "staging"}, {"proto": 5, "group": [{"name": "staging"}]},
                     {"proto": 5, "group": {"sending_grange": "alice"}}, {"proto": 5, "group": {"name": "Not A Name"}},
                     []):
            with self.subTest(repr(body)):
                self.refuse(body, 400, ("default", "staging"))
        self.counted()

    def test_another_proto_is_in_the_ledger_of_every_group(self):
        """R5.22 with R5.11: 409, a message with no `proto` at all included."""
        old_form = self.message("staging")
        old_form["proto"] = 2
        no_proto = self.message("default")
        del no_proto["proto"]
        for body in (old_form, no_proto, {"proto": 2, "group": "default", "from": "alice", "records": []}):
            with self.subTest(repr(body)[:60]):
                self.refuse(body, 409, ("default", "staging"))

    def test_a_refusal_about_a_group_not_carried_is_in_no_ledger(self):
        """R5.22 with R5.11: 409 with the groups carried, and neither ledger moves."""
        for name in ("other", "default-2"):
            self.refuse(self.message(name, granges={"alice": [1763323200123, 419, False]}), 409, ())
        self.assertEqual(self.rejected()["group"], 2)
        self.assertEqual([status for status, _, _ in self.ledgers().values()], [204, 204])

    def test_a_refusal_after_the_group_was_read_is_in_that_groups_ledger_alone(self):
        """R5.22: a ledger is kept for each group by itself. Another super user
        key, 409; over a cap, 413; a malformed message, 400."""
        too_many = {f"g{i}": [1, 1, False] for i in range(1001)}
        self.refuse(self.message("default", group_superuser_public_key_hash=None), 409, ("default",))
        self.refuse(self.message("staging", group_superuser_public_key_hash=KEY_HASH), 409, ("staging",))
        self.refuse(self.message("default", granges=too_many), 413, ("default",))
        self.refuse(self.message("staging", granges={"bob": [1, 1]}), 400, ("staging",))
        self.refuse(self.message("default", **REPAIR, key_entries=[ENTRY]), 400, ("default",))
        self.assertEqual([status for status, _, _ in self.ledgers().values()], [400, 400])

    def test_a_refusal_from_a_source_that_is_no_discovered_address_is_in_no_ledger(self):
        """R5.22: a ledger is kept for a discovered address. Example 4 of 5.5: the stranger is in no `peers`."""
        before = self.ledgers()
        self.untagged.add(STRANGER_IP)
        for body in (self.message("default"), b"{", {"proto": 2}):
            self.assertEqual(self.app.handle(STRANGER_IP, body if isinstance(body, bytes) else encode_json(body))[0],
                             403)
        self.assertEqual(self.ledgers(), before)
        for name in ("default", "staging"):
            self.assertEqual([p["address"] for p in self.core.mesh_view(name)["peers"]],
                             ["100.64.0.6:7789", "100.64.0.7:7789"])


class Http(unittest.TestCase):
    """The same endpoint behind its HTTP handler, on loopback and a port the system picks."""
    groups = (("default", KEY),)

    def setUp(self):
        self.clock = FakeClock()
        self.store = make_store("djp3", self.clock, groups=self.groups)
        self.stats = Stats(self.clock)
        self.allowed, self.tagged = True, True
        self.app = GossipApp(self.store, None, self.stats, self.store.cfg, allow_source=lambda ip: self.allowed,
                             identity=lambda ip: self.tagged)
        self.fresh_cfg = freshness.Config.from_env({"GIT_COMMIT": "a" * 40, "GIT_REPO": "o/r",
                                                    "CHECK_TAG": "agent-grange-latest"})
        self.fresh_state = FreshnessState(30)
        self.server = Server(("127.0.0.1", 0), make_handler(self.app, self.fresh_cfg, self.fresh_state))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def message(self, **fields) -> dict:
        group = {"name": "default", "group_superuser_public_key_hash": KEY_HASH, "sending_grange": "alice",
                 "granges": {"alice": [1763323200123, 418, False]}, "key_entries": [], "lead_agent_statements": []}
        group.update(fields)
        return {"proto": 5, "group": group}

    def post(self, body=None, raw=None, declare=None) -> tuple:
        """POST /v1/gossip. With `declare`, that many bytes are declared and none is sent."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            if declare is not None:
                conn.putrequest("POST", "/v1/gossip")
                conn.putheader("Content-Length", str(declare))
                conn.endheaders()
            else:
                conn.request("POST", "/v1/gossip", body=raw if raw is not None else encode_json(body))
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)

    def post_without_a_length(self, chunked: bool = False) -> tuple:
        """POST /v1/gossip with no Content-Length, or with a chunked body."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", "/v1/gossip")
            if chunked:
                conn.putheader("Transfer-Encoding", "chunked")
            conn.endheaders()
            if chunked:
                conn.send(b"2\r\n{}\r\n0\r\n\r\n")
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)


class OverHttpTest(Http):
    """What is decided before a body is read, and the 503 of a stale image."""

    def test_a_push_is_204_with_no_body_and_a_repair_is_200_with_the_answer(self):
        """R5.10."""
        self.assertEqual(self.post(self.message()), (204, None))
        self.assertEqual(listed(self.store), {"alice"})
        status, answer = self.post(self.message(**REPAIR))
        self.assertEqual(status, 200)
        msg = parse_gossip(answer)
        self.assertEqual((msg.sender, sorted(msg.granges), msg.digest, msg.read_only_digest),
                         ("djp3", ["alice", "djp3"], {}, {}))
        self.assertEqual(self.post(self.message(lead_agent_digest={}))[0], 400)       # one digest alone is neither

    def test_a_body_over_1_mib_is_413_before_it_is_read(self):
        """R5.17, counted as `overflow` (R5.14)."""
        status, answer = self.post(declare=(1 << 20) + 1)
        self.assertEqual(status, 413)
        self.assertIsInstance(answer["error"], str)
        self.assertEqual(self.stats.snapshot()["rejected"], {**NO_REJECTIONS, "overflow": 1})
        self.assertEqual([(r["kind"], r["status"], r["count"]) for r in self.app.refusals("default")], [("overflow", 413, 1)])

    def test_a_source_that_is_no_grange_address_is_403_before_anything_is_read(self):
        """R5.12, counted as `identity`: whatever it declares, and whatever it sends."""
        self.allowed = False
        self.assertEqual(self.post(declare=(1 << 20) + 1)[0], 403)
        self.assertEqual(self.post(self.message())[0], 403)
        self.assertEqual(self.post(raw=b"{")[0], 403)
        self.assertEqual(self.stats.snapshot()["rejected"], {**NO_REJECTIONS, "identity": 3})
        self.assertEqual(listed(self.store), set())

    def test_a_device_without_the_tag_is_403_whatever_it_sent(self):
        """R5.13, counted as `identity`: the same answer each time, and nothing merged."""
        self.tagged = False
        other_proto = self.message()
        other_proto["proto"] = 2
        answers = [self.post(self.message()), self.post(self.message(name="other")), self.post(other_proto),
                   self.post(self.message(group_superuser_public_key_hash=None)), self.post(raw=b"{"),
                   self.post(raw=b"")]
        self.assertEqual(answers[0][0], 403)
        self.assertEqual(answers, [answers[0]] * 6)
        self.assertEqual(self.stats.snapshot()["rejected"], {**NO_REJECTIONS, "identity": 6})
        self.assertEqual(listed(self.store), set())

    def test_its_size_is_read_before_the_tag_is_asked_about(self):
        """R5.13, R5.17: over 1 MiB is 413 before the body is read, for any source on the tailnet."""
        self.tagged = False
        self.assertEqual(self.post(declare=(1 << 20) + 1)[0], 413)
        self.assertEqual(self.stats.snapshot()["rejected"], {**NO_REJECTIONS, "overflow": 1})

    def ask(self, method: str, path: str, body: bytes = None) -> tuple:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(data) if data else None)

    def test_a_device_without_the_tag_gets_the_same_403_whatever_it_asks_for(self):
        """R5.13: whatever it sent, so it learns nothing from the answer: not whether a body can be read,
        nor whether a path or a method is one the port has."""
        self.tagged = False
        good = encode_json(self.message())
        answers = [self.post(raw=good), self.post(raw=b"{"), self.post_without_a_length(),
                   self.post_without_a_length(chunked=True), self.ask("POST", "/v1/other", good),
                   self.ask("POST", "/v1/other"), self.ask("GET", "/v1/gossip"), self.ask("PUT", "/v1/gossip", good),
                   self.ask("DELETE", "/nowhere"), self.ask("PATCH", "/v1/gossip", b"{}")]
        self.assertEqual([status for status, _ in answers], [403] * len(answers))
        self.assertEqual(len({json.dumps(answer, sort_keys=True) for _, answer in answers}), 1)
        self.assertEqual(self.stats.snapshot()["rejected"], {**NO_REJECTIONS, "identity": len(answers)})
        self.assertEqual(listed(self.store), set())

    def test_a_source_that_is_no_grange_address_is_403_before_the_path_and_the_method(self):
        """R5.12: before anything is read, and before the tag is asked about."""
        self.allowed, self.tagged = False, False
        for status, _ in (self.ask("POST", "/v1/other"), self.ask("GET", "/v1/gossip"), self.post_without_a_length()):
            self.assertEqual(status, 403)
        self.assertEqual(len(self.app.refusals("default")), 1)
        self.assertEqual(self.app.refusals("default")[0]["note"], "source is not a grange address")

    def test_a_grange_is_still_told_of_a_wrong_path_a_wrong_method_and_a_missing_length(self):
        """R5.13 changes nothing for a device with the tag."""
        good = encode_json(self.message())
        self.assertEqual(self.ask("POST", "/v1/other", good)[0], 404)
        self.assertEqual(self.ask("GET", "/v1/gossip")[0], 405)
        self.assertEqual(self.ask("PUT", "/v1/gossip", good)[0], 405)
        self.assertEqual(self.post_without_a_length()[0], 400)
        self.assertEqual(self.post_without_a_length(chunked=True)[0], 400)
        self.assertEqual(self.stats.snapshot()["rejected"], NO_REJECTIONS)
        self.assertEqual(listed(self.store), set())
        self.assertEqual(self.post(raw=good)[0], 204)
        self.assertEqual(listed(self.store), {"alice"})

    def test_a_body_that_is_not_json_is_400(self):
        """R9.10."""
        for raw in (b"{", b"NaN", b"[]"):
            status, answer = self.post(raw=raw)
            self.assertEqual(status, 400)
            self.assertIsInstance(answer["error"], str)
        self.assertEqual(self.stats.snapshot()["rejected"], NO_REJECTIONS)

    def test_while_the_image_is_stale_gossip_is_503_and_nothing_is_merged(self):
        """R5.16: every route including `/v1/gossip`, so a stale grange drops out of every mesh it was in."""
        stale = freshness.Result(freshness.Verdict.STALE, "image is 2 commit(s) behind", ["x"], "b" * 40)
        self.fresh_state.update(stale, changed=True)
        for body in (self.message(), self.message(**REPAIR)):
            status, answer = self.post(body)
            self.assertEqual((status, answer["tag_commit"]), (503, "b" * 40))
        self.assertEqual(listed(self.store), set())
        self.assertEqual(self.stats.snapshot()["rejected"], NO_REJECTIONS)       # refused for the image, not counted
        self.assertIsNone(self.stats.snapshot()["last_gossip_age_s"])


class LoopbackDiscovery:
    """The one discovered address is the loopback address the test's requests come from."""
    hostnames = {}

    def peers(self) -> dict:
        return {"127.0.0.1:7789": True}


class OverHttpLedgersTest(Http):
    """R5.22 over HTTP, for a grange that carries two groups: what is refused
    before its group is read is in both ledgers of the address it came from."""
    groups = (("default", KEY), ("staging", ""))

    def setUp(self):
        super().setUp()
        self.core = Core(self.store, self.store.cfg, self.clock, Transport(), LoopbackDiscovery(), "127.0.0.2:7789",
                         stats=self.stats)
        self.core.refresh_discovery()
        self.app.core = self.core

    def ledgers(self) -> list:
        """(last_status, bytes_in, bytes_out) for the address, in each group."""
        out = []
        for name in ("default", "staging"):
            peer = self.core.mesh_view(name)["peers"][0]
            self.assertEqual(peer["address"], "127.0.0.1:7789")
            out.append((peer["last_status"], peer["bytes_in"], peer["bytes_out"]))
        return out

    def test_a_body_over_the_cap_is_refused_unread_and_is_in_both_ledgers(self):
        """R5.22 with R5.17: the refusal answered is counted, and no body, since none was read."""
        status, answer = self.post(declare=(1 << 20) + 1)
        self.assertEqual(status, 413)
        self.assertEqual(self.ledgers(), [(413, 0, json_size(answer))] * 2)

    def test_the_other_refusals_before_the_group_is_read_are_in_both_ledgers(self):
        """R5.22: not JSON, 400; another `proto`, 409; without the tag, 403."""
        other_proto = encode_json({"proto": 2, "group": "default"})
        good = encode_json(self.message())
        bytes_in = bytes_out = 0
        for raw, status in ((b"{", 400), (other_proto, 409)):
            got, answer = self.post(raw=raw)
            self.assertEqual(got, status)
            bytes_in, bytes_out = bytes_in + len(raw), bytes_out + json_size(answer)
            self.assertEqual(self.ledgers(), [(status, bytes_in, bytes_out)] * 2)
        self.tagged = False
        got, answer = self.post(raw=good)
        self.assertEqual(got, 403)
        self.assertEqual(self.ledgers(), [(403, bytes_in + len(good), bytes_out + json_size(answer))] * 2)

    def test_a_request_refused_for_having_no_length_is_in_both_ledgers_as_well(self):
        """R5.22: `last_status` is the status of the most recent gossip request
        between the two, whatever its outcome. One with no Content-Length, or
        with a chunked body, is refused with 400 before any group is read."""
        self.assertEqual(self.post(self.message())[0], 204)
        self.assertEqual(self.post(self.message(name="staging", group_superuser_public_key_hash=None))[0], 204)
        for what, chunked in (("no Content-Length", False), ("a chunked body", True)):
            with self.subTest(what):
                before = self.ledgers()
                status, answer = self.post_without_a_length(chunked)
                self.assertEqual(status, 400)
                self.assertEqual(self.ledgers(), [(400, bytes_in, bytes_out + json_size(answer))
                                                  for _, bytes_in, bytes_out in before])

    def test_a_group_not_carried_is_in_neither_and_a_push_in_its_own(self):
        """R5.22: one about a group this grange does not carry is in none."""
        self.assertEqual(self.post(self.message(name="other"))[0], 409)
        self.assertEqual(self.ledgers(), [(None, 0, 0)] * 2)
        raw = encode_json(self.message())
        self.assertEqual(self.post(raw=raw), (204, None))
        self.assertEqual(self.ledgers(), [(204, len(raw), 0), (None, 0, 0)])


class ParseReplyTest(unittest.TestCase):
    """What a requester makes of a repair answer: validated as strictly as a
    request, and not used when anything is wrong with it (R5.10, R5.28, R5.34)."""
    cfg = Config(grange_id="djp3", groups=(("default", KEY), ("staging", "")))

    def answer(self, name="default", **fields) -> dict:
        group = {"name": name, "group_superuser_public_key_hash": self.cfg.superuser_hash(name),
                 "sending_grange": "alice", "granges": {"alice": [1763323200123, 418, False]},
                 "lead_agent_digest": {"alice-web": [1, 12]}, "read_only_agent_digest": {"alice-frolic": 1},
                 "key_entries": [], "lead_agent_statements": []}
        group.update(fields)
        return {"proto": 5, "group": group}

    def parsed(self, body, group="default"):
        return parse_reply(body if isinstance(body, bytes) else encode_json(body), self.cfg, group)

    def test_a_good_answer(self):
        """R5.10: the answerer's list, its two digests, and what the requester lacks."""
        msg = self.parsed(self.answer(key_entries=[ENTRY, read_only(ENTRY)], lead_agent_statements=[STATEMENT]))
        self.assertEqual((msg.group, msg.sender, msg.superuser_hash), ("default", "alice", KEY_HASH))
        self.assertEqual(msg.granges, {"alice": GrangeEntry(1763323200123, 418, False)})
        self.assertEqual(msg.digest, {"alice-web": (1, 12)})
        self.assertEqual(msg.read_only_digest, {"alice-frolic": 1})
        self.assertEqual((len(msg.key_entries), len(msg.statements)), (2, 1))
        self.assertEqual([(e.kind, e.agent_id) for e in msg.key_entries],
                         [(keys.LEAD_AGENT, "alice-web"), (READ_ONLY, "alice-frolic")])
        self.assertTrue(msg.is_repair)

    def test_an_answer_from_a_store_is_read_back_whole(self):
        """R5.10, for each group carried (R5.39)."""
        clock = FakeClock()
        alice = make_store("alice", clock, groups=self.cfg.groups)
        djp3 = make_store("djp3", clock, groups=self.cfg.groups)
        for name in ("default", "staging"):
            answer = alice.answer_repair(djp3.repair_request(name), source="100.64.0.5:7789")
            self.assertEqual(self.parsed(answer.to_json(), name), answer)
            self.assertEqual((answer.digest, answer.read_only_digest), ({}, {}))

    def test_an_answer_with_empty_digests_is_still_an_answer(self):
        """R5.40: the digests of a grange that remembers no lead agent, or no read-only agent, or neither."""
        self.assertEqual(self.parsed(self.answer(lead_agent_digest={})).digest, {})
        self.assertEqual(self.parsed(self.answer(read_only_agent_digest={})).read_only_digest, {})
        msg = self.parsed(self.answer(**REPAIR))
        self.assertEqual((msg.digest, msg.read_only_digest, msg.is_repair), ({}, {}, True))

    def test_what_is_not_json_is_not_used(self):
        """R9.10, on the requester's side."""
        for raw in (b"", b"{", b"NaN", b"\xff", b"[]", b"null", b'"ok"'):
            self.assertIsNone(self.parsed(raw), raw)

    def test_an_answer_with_another_proto_is_not_used(self):
        """R5.11, on the requester's side."""
        for proto in (2, 3, 4, 6, "5", None):
            body = self.answer()
            body["proto"] = proto
            self.assertIsNone(self.parsed(body), proto)
        old = self.answer()                                  # the answer of a grange built before read-only agents
        old["proto"] = 4
        del old["group"]["read_only_agent_digest"]
        self.assertIsNone(self.parsed(old))

    def test_an_answer_about_another_group_than_the_one_asked_is_not_used(self):
        """R5.39: each group sends its own messages."""
        self.assertIsNone(self.parsed(self.answer("staging"), "default"))
        self.assertIsNone(self.parsed(self.answer("default"), "staging"))
        self.assertIsNone(self.parsed(self.answer("other"), "default"))
        self.assertIsNotNone(self.parsed(self.answer("staging"), "staging"))

    def test_an_answer_with_another_super_user_key_is_not_used(self):
        """R5.34: a repair answer that differs is not used, and the exchange counts as failed."""
        for theirs in (keys.key_hash(OTHER_KEY), None, "sha256:" + "0" * 64, "not a hash", 7):
            self.assertIsNone(self.parsed(self.answer(group_superuser_public_key_hash=theirs)), theirs)
        self.assertIsNone(self.parsed(self.answer("staging", group_superuser_public_key_hash=KEY_HASH), "staging"))

    def test_an_answer_with_an_id_that_breaks_the_rule_is_not_used(self):
        """R5.28: in any of the places a message has one."""
        for bad in ("bob\x1b[2J", "Bob", "", "b" * 57):
            entry, statement = copy.deepcopy(ENTRY), copy.deepcopy(STATEMENT)
            entry["signed"]["lead_agent"] = statement["signed"]["lead_agent"] = bad
            for fields in ({"sending_grange": bad}, {"granges": {"alice": [1, 1, False], bad: [1, 1, False]}},
                           {"lead_agent_digest": {bad: [1, 1]}}, {"read_only_agent_digest": {bad: 1}},
                           {"key_entries": [entry]}, {"key_entries": [read_only(ENTRY, bad)]},
                           {"lead_agent_statements": [statement]}):
                self.assertIsNone(self.parsed(self.answer(**fields)), (bad, list(fields)))
        self.assertIsNotNone(self.parsed(self.answer(key_entries=[ENTRY, read_only(ENTRY)])))

    def test_a_malformed_answer_is_not_used(self):
        """R5.41: with a key entry or a statement that is not well formed, or is for another group."""
        elsewhere, stated_elsewhere = copy.deepcopy(ENTRY), copy.deepcopy(STATEMENT)
        elsewhere["signed"]["group"] = stated_elsewhere["signed"]["group"] = "staging"
        missing = self.answer()
        del missing["group"]["granges"]
        for body in (self.answer(key_entries=[{}]), self.answer(lead_agent_statements=[{}]),
                     self.answer(key_entries=[{**ENTRY, "sig": ""}]), self.answer(key_entries=[elsewhere]),
                     self.answer(lead_agent_statements=[stated_elsewhere]), self.answer(granges=[]),
                     self.answer(granges={"alice": [1, 1]}), self.answer(lead_agent_digest={"alice-web": [1]}),
                     self.answer(lead_agent_digest=[]), missing, {"proto": 5}, {"proto": 5, "group": "default"},
                     self.answer(read_only_agent_digest=[]),
                     self.answer(read_only_agent_digest={"alice-frolic": [1, 0]}),
                     self.answer(read_only_agent_digest={"alice-frolic": 0}),
                     self.answer(read_only_agent_digest={"alice-frolic": "1"}),
                     self.answer(key_entries=[{"signed": {**ENTRY["signed"], "read_only_agent": "alice-frolic"},
                                               "sig": ENTRY["sig"]}]),
                     self.answer(key_entries=[{**read_only(ENTRY), "sig": ""}])):
            self.assertIsNone(self.parsed(body))

    def test_an_answer_over_a_cap_is_not_used(self):
        """R5.17."""
        for fields in ({"granges": {f"g{i}": [1, 1, False] for i in range(1001)}},
                       {"lead_agent_digest": {f"lead-{i}": [1, 0] for i in range(1001)}},
                       {"read_only_agent_digest": {f"reader-{i}": 1 for i in range(1001)}},
                       {"key_entries": [ENTRY] * 201}, {"key_entries": [ENTRY] * 100 + [read_only(ENTRY)] * 101},
                       {"lead_agent_statements": [STATEMENT] * 201}):
            self.assertIsNone(self.parsed(self.answer(**fields)))
        at_the_caps = self.parsed(self.answer(lead_agent_digest={f"lead-{i}": [1, 0] for i in range(1000)},
                                              read_only_agent_digest={f"reader-{i}": 1 for i in range(1000)}))
        self.assertEqual((len(at_the_caps.digest), len(at_the_caps.read_only_digest)), (1000, 1000))

    def test_a_message_without_its_two_digests_is_no_answer_to_a_repair(self):
        """R5.10: the answer has the answerer's own two digests. With
        neither it is a push, and with one alone it is malformed."""
        for names in (("lead_agent_digest",), ("read_only_agent_digest",),
                      ("lead_agent_digest", "read_only_agent_digest")):
            body = self.answer()
            for name in names:
                del body["group"][name]
            self.assertIsNone(self.parsed(body), names)
        self.assertIsNotNone(self.parsed(self.answer()))


if __name__ == "__main__":
    unittest.main()
