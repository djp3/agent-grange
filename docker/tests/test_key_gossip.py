"""One super user key for a mesh, and key entries from other granges (R5.32, R5.34)."""
import unittest

from grange.api_gossip import GossipApp, parse_reply
from grange.clock import FakeClock
from grange.config import Config
from grange.model import encode_json
from grange.state import Store
from grange.stats import Stats

from keysupport import Signer, needs_openssl

BOB, EVE = "100.64.0.2", "100.64.0.9"


def quiet(msg):
    pass


@needs_openssl
class KeyGossipTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.boss, cls.other = Signer(), Signer()

    def setUp(self):
        self.clock = FakeClock()
        self.logs = []
        self.alice, self.stats, self.app = self.grange("alice", self.boss.public, log=self.logs.append)
        self.bob = Store(Config(grange_id="bob", superuser_key=self.boss.public), self.clock, log=quiet)

    def grange(self, gid, superuser_key="", log=quiet):
        cfg = Config(grange_id=gid, superuser_key=superuser_key)
        store, stats = Store(cfg, self.clock, log=quiet), Stats(self.clock)
        return store, stats, GossipApp(store, None, stats, cfg, allow_source=lambda ip: ip.startswith("100."), log=log)

    def send(self, msg, source=BOB, app=None):
        return (app or self.app).handle(source, encode_json(msg if isinstance(msg, dict) else msg.to_json()))

    def board(self, store=None):
        return {g["grange"]: g["key"] for g in (store or self.alice).picture()["granges"]}

    # ------------------------------------------------------- the same super user
    def test_a_signed_entry_travels_with_its_record(self):
        entry = self.boss.entry("bob")
        self.assertTrue(self.bob.set_key(entry))
        self.assertEqual(self.send(self.bob.push_message([self.bob.own_body()])), (204, None))
        self.assertEqual(self.board(), {"alice": None, "bob": entry.to_json()})
        self.assertTrue(self.alice.mesh_view()["records"]["bob"]["key"])
        # and alice hands it on, as it came, to a third grange
        carol = Store(Config(grange_id="carol", superuser_key=self.boss.public), self.clock, log=quiet)
        status, body = self.send(carol.repair_request(), source="100.64.0.3")
        reply = parse_reply(encode_json(body), carol.cfg)
        self.assertEqual((status, [r.key for r in reply.records if r.grange == "bob"]), (200, [entry]))

    def test_a_record_with_no_entry_is_taken_as_before(self):
        self.assertEqual(self.send(self.bob.push_message([self.bob.own_body()]))[0], 204)
        self.assertEqual(self.board(), {"alice": None, "bob": None})

    # ---------------------------------------------------- another super user key
    def test_another_super_user_key_is_409_counted_and_logged_once(self):
        """R5.34, as with another group."""
        eve = Store(Config(grange_id="eve", superuser_key=self.other.public), self.clock, log=quiet)
        for msg in (eve.repair_request(), eve.push_message([eve.own_body()]), eve.repair_request()):
            status, body = self.send(msg, source=EVE)
            self.assertEqual(status, 409)
        self.assertEqual((self.stats.rejected["superuser"], self.stats.rejected["group"]), (3, 0))
        self.assertEqual(len([m for m in self.logs if "super user" in m]), 1)
        self.assertEqual(self.alice.peer_ids(), [])
        self.assertIn(eve.cfg.superuser_hash[:19], body["error"])
        self.assertIn(self.alice.cfg.superuser_hash[:19], body["error"])
        self.assertEqual([(r["kind"], r["status"], r["count"]) for r in self.app.refusals()], [("superuser", 409, 3)])

    def test_a_key_against_none_is_409_in_both_directions(self):
        plain, plain_stats, plain_app = self.grange("dave")
        self.assertEqual(self.send(plain.repair_request(), source=EVE)[0], 409)
        self.assertEqual(self.send(self.bob.repair_request(), app=plain_app)[0], 409)
        self.assertEqual((self.stats.rejected["superuser"], plain_stats.rejected["superuser"]), (1, 1))
        self.assertEqual((self.alice.peer_ids(), plain.peer_ids()), ([], []))

    def test_none_equals_none(self):
        """A mesh in which no grange has a super user key runs as it did."""
        one, _, app = self.grange("dave")
        two = Store(Config(grange_id="erin"), self.clock, log=quiet)
        self.assertEqual(self.send(two.push_message([two.own_body()]), app=app), (204, None))
        self.assertEqual(one.peer_ids(), ["erin"])

    def test_what_is_sent_in_place_of_a_hash_is_never_repeated(self):
        msg = self.bob.repair_request().to_json()
        for value in ("\x1b[2J", ["x"], 0, "sha256:" + "z" * 64):
            status, body = self.send({**msg, "superuser_public_key_hash": value})
            self.assertEqual(status, 409, value)
            self.assertIn("something that is not a hash", body["error"])
        del msg["superuser_public_key_hash"]
        status, body = self.send(msg)
        self.assertEqual((status, "super user key none" in body["error"]), (409, True))

    def test_a_reply_from_another_super_user_key_is_not_used(self):
        status, body = self.send(self.bob.repair_request())
        raw = encode_json(body)
        self.assertIsNotNone(parse_reply(raw, self.bob.cfg))
        self.assertIsNone(parse_reply(raw, Config(grange_id="bob", superuser_key=self.other.public)))
        self.assertIsNone(parse_reply(raw, Config(grange_id="bob")))

    # ------------------------------------------------- an entry that is not signed
    def with_entry(self, gid, entry):
        """Bob's own record, as another grange's, carrying `entry`."""
        return {**self.bob.own_body().to_json(), "grange": gid, "key": entry.to_json()}

    def test_an_entry_the_super_user_did_not_sign_refuses_the_whole_message(self):
        """R5.32: the good body beside it is not merged either."""
        push = self.bob.push_message([self.bob.own_body()]).to_json()
        push["records"].append(self.with_entry("carol", self.other.entry("carol")))
        status, body = self.send(push)
        self.assertEqual((status, self.stats.rejected["key"]), (403, 1))
        self.assertIn("carol", body["error"])
        self.assertEqual(self.alice.peer_ids(), [])
        self.assertEqual([(r["kind"], r["status"]) for r in self.app.refusals()], [("key", 403)])
        push["records"][1] = self.with_entry("carol", self.boss.entry("carol"))
        self.assertEqual(self.send(push)[0], 204)
        self.assertEqual(self.alice.peer_ids(), ["bob", "carol"])

    def test_a_signed_entry_moved_to_another_record_is_400(self):
        """R4.13: well formed and signed, but for someone else, or for another mesh."""
        push = self.bob.push_message([]).to_json()
        for record in (self.with_entry("carol", self.boss.entry("bob")),
                       self.with_entry("bob", self.boss.entry("bob", group="other"))):
            self.assertEqual(self.send({**push, "records": [record]})[0], 400)
        self.assertEqual((self.alice.peer_ids(), self.stats.rejected["key"]), ([], 0))

    def test_a_grange_with_no_super_user_key_refuses_every_entry(self):
        plain, stats, app = self.grange("dave")
        erin = Store(Config(grange_id="erin"), self.clock, log=quiet)
        push = erin.push_message([]).to_json()
        push["records"] = [{**erin.own_body().to_json(), "key": self.boss.entry("erin").to_json()}]
        self.assertEqual((self.send(push, app=app)[0], stats.rejected["key"], plain.peer_ids()), (403, 1, []))

    def test_a_reply_with_an_unsigned_entry_is_not_used(self):
        self.bob.set_key(self.boss.entry("bob"))
        self.send(self.bob.push_message([self.bob.own_body()]))
        carol = Store(Config(grange_id="carol", superuser_key=self.boss.public), self.clock, log=quiet)
        _, body = self.send(carol.repair_request(), source="100.64.0.3")
        self.assertEqual(len(parse_reply(encode_json(body), carol.cfg).records), 2)
        held = next(r for r in body["records"] if r["grange"] == "bob")
        held["key"] = self.other.entry("bob").to_json()
        self.assertIsNone(parse_reply(encode_json(body), carol.cfg))

    def test_the_identity_check_comes_before_the_signatures(self):
        self.app.identity = lambda ip: False
        push = self.bob.push_message([]).to_json()
        push["records"] = [self.with_entry("carol", self.other.entry("carol"))]
        self.assertEqual(self.send(push)[0], 403)
        self.assertEqual((self.stats.rejected["identity"], self.stats.rejected["key"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
