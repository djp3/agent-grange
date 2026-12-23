"""PUT /v1/key on an in-process server (R5.29 to R5.31, R5.33)."""
import http.client
import json
import threading
import unittest

from grange import keys
from grange.api_local import LocalApp, make_handler
from grange.clock import SystemClock
from grange.config import Config
from grange.httpbase import Server
from grange.state import LOCAL, Store
from grange.stats import Stats

from keysupport import EXAMPLE, Signer, needs_openssl


class Route(unittest.TestCase):
    superuser_key = ""
    grange_id, group = "djp3", "default"

    def setUp(self):
        cfg = Config(grange_id=self.grange_id, group=self.group, superuser_key=self.superuser_key)
        self.store = Store(cfg, SystemClock(), log=lambda m: None)
        self.events = []
        self.store.subscribe(self.events.append)
        build = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
        self.server = Server(("127.0.0.1", 0), make_handler(LocalApp(self.store, Stats(self.store.clock), build)))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, body=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        payload = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        conn.request(method, path, body=payload)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None)

    def put(self, entry):
        return self.request("PUT", "/v1/key", entry if isinstance(entry, dict) else entry.to_json())

    def own(self):
        return self.request("GET", "/v1/agents")[1]["granges"][0]["key"]


@needs_openssl
class KeyRouteTest(Route):
    @classmethod
    def setUpClass(cls):
        cls.boss, cls.other = Signer(), Signer()
        cls.superuser_key = cls.boss.public

    def test_a_signed_entry_is_204_shows_on_the_board_and_is_a_content_change(self):
        """R5.30."""
        entry = self.boss.entry("djp3")
        before = self.request("GET", "/v1/agents")[1]
        self.assertIsNone(before["granges"][0]["key"])
        self.assertEqual(self.put(entry), (204, None))
        after = self.request("GET", "/v1/agents")[1]
        self.assertEqual(after["granges"][0]["key"], entry.to_json())
        self.assertNotEqual(after["cursor"], before["cursor"])
        self.assertEqual((self.store.rev, self.store.counter), (2, 2))
        self.assertEqual([(e.kind, e.record.key, e.record.rev) for e in self.events], [(LOCAL, entry, 2)])

    def test_the_same_entry_again_changes_nothing_and_a_new_one_replaces_it(self):
        entry = self.boss.entry("djp3")
        self.put(entry)
        cursor = self.store.cursor
        self.assertEqual(self.put(entry), (204, None))
        self.assertEqual((self.store.rev, self.store.cursor, len(self.events)), (2, cursor, 1))
        newer = self.boss.entry("djp3")
        self.assertEqual(self.put(newer), (204, None))
        self.assertEqual((self.store.rev, self.own(), len(self.events)), (3, newer.to_json(), 2))

    def test_what_is_refused_and_with_what(self):
        """R5.29, in its order. Nothing refused changes anything."""
        good = self.boss.entry("djp3").to_json()
        cases = [
            (400, b"{"), (400, b"[]"), (400, {"sig": good["sig"]}),
            (400, {**good, "signed": {**good["signed"], "format_version": 2}}),
            (400, {**good, "signed": {**good["signed"], "key_serial": 0}}),
            (400, {**good, "sig": good["sig"][:-4]}),
            (413, b" " * 8193),
            (409, self.boss.entry("djp3", group="other")),
            (409, self.boss.entry("alice", group="other")),
            (403, self.other.entry("djp3")),
            (403, self.other.entry("alice")),
            (403, {**good, "signed": {**good["signed"], "public_key": self.other.public}}),
            (403, {**good, "signed": {**good["signed"], "key_serial": 2}}),    # a serial is under the signature
        ]
        for want, body in cases:
            status, answer = self.request("PUT", "/v1/key", raw=body) if isinstance(body, bytes) else self.put(body)
            self.assertEqual(status, want, str(body)[:60])
            self.assertLess(len(answer["error"]), 200)
        self.assertEqual((self.own(), self.store.rev, self.events), (None, 1, []))
        self.assertEqual(self.put(good), (204, None))                  # 8192 bytes is room enough
        self.assertEqual(self.request("PUT", "/v1/key", raw=json.dumps(good, indent=8).encode())[0], 204)

    def test_an_entry_for_another_grange_is_taken_and_remembered(self):
        """R5.29, R5.30: which grange it is for does not matter. Nothing of this grange's own changes."""
        hers = self.boss.entry("alice", key_serial=2)
        before = self.request("GET", "/v1/agents")[1]
        self.assertEqual(self.put(hers), (204, None))
        self.assertEqual(self.request("GET", "/v1/agents")[1], before)          # her record is what will show it
        self.assertEqual((self.own(), self.store.rev), (None, 1))
        mesh = self.request("GET", "/v1/mesh")[1]
        self.assertEqual((mesh["key"], mesh["key_entries"]),
                         (False, [{"grange": "alice", "key_serial": 2, "in_record": False}]))
        self.assertEqual(self.put(hers), (204, None))                           # the same again: nothing
        status, answer = self.put(self.boss.entry("alice", key_serial=1))
        self.assertEqual((status, answer["error"]),
                         (409, "the entry has serial 1, and this grange remembers serial 2 for alice"))
        self.assertEqual(self.put(self.boss.entry("djp3"))[0], 204)              # its own is still its own
        self.assertEqual([(e["grange"], e["in_record"]) for e in self.request("GET", "/v1/mesh")[1]["key_entries"]],
                         [("alice", False), ("djp3", True)])

    def test_an_entry_with_a_lower_serial_than_one_taken_is_409(self):
        """R4.14, the last check of R5.29. An equal serial is not lower."""
        second = self.boss.entry("djp3", key_serial=2)
        self.assertEqual(self.put(self.boss.entry("djp3", key_serial=1)), (204, None))
        self.assertEqual(self.put(second), (204, None))
        rev, cursor = self.store.rev, self.store.cursor
        status, answer = self.put(self.boss.entry("djp3", key_serial=1))
        self.assertEqual((status, answer["error"]),
                         (409, "the entry has serial 1, and this grange remembers serial 2 for djp3"))
        self.assertEqual((self.own(), self.store.rev, self.store.cursor, len(self.events)),
                         (second.to_json(), rev, cursor, 2))
        self.assertEqual(self.put(second), (204, None))                           # the one it holds: nothing
        self.assertEqual((self.store.rev, len(self.events)), (rev, 2))
        twin = self.boss.entry("djp3", key_serial=2)                               # equal, another key
        self.assertEqual((self.put(twin), self.own()), ((204, None), twin.to_json()))
        self.assertEqual(self.put(self.boss.entry("djp3", key_serial=7))[0], 204)
        self.assertEqual(self.put(second)[0], 409)
        self.assertEqual(self.own()["signed"]["key_serial"], 7)

    def test_a_lower_serial_is_looked_at_only_in_an_entry_that_is_verified(self):
        """R5.29's order: an entry another key signed is 403, whatever its serial."""
        self.put(self.boss.entry("djp3", key_serial=5))
        self.assertEqual(self.put(self.other.entry("djp3", key_serial=1))[0], 403)
        self.assertEqual(self.put(self.other.entry("djp3", key_serial=9))[0], 403)
        self.assertEqual(self.put(self.boss.entry("djp3", key_serial=6))[0], 204)   # 9 raised nothing

    def test_a_restart_forgets_the_serial(self):
        """R5.31: a new Store, as after a restart, takes the older entry."""
        self.put(self.boss.entry("djp3", key_serial=2))
        again = Store(self.store.cfg, self.store.clock, log=lambda m: None)
        self.assertTrue(again.set_key(self.boss.entry("djp3", key_serial=1)))

    def test_the_mesh_view_says_whether_and_with_which_key(self):
        """R5.33."""
        mesh = self.request("GET", "/v1/mesh")[1]
        self.assertEqual((mesh["key"], mesh["superuser_public_key_hash"], mesh["proto"]),
                         (False, keys.key_hash(self.boss.public), 2))
        self.put(self.boss.entry("djp3"))
        self.assertTrue(self.request("GET", "/v1/mesh")[1]["key"])

    def test_only_put(self):
        for method in ("GET", "POST", "DELETE"):
            self.assertEqual(self.request(method, "/v1/key")[0], 405, method)

    def test_an_entry_does_not_outlive_the_process(self):
        """R5.31: a new Store, as after a restart, has none."""
        self.put(self.boss.entry("djp3"))
        self.assertIsNone(Store(self.store.cfg, self.store.clock, log=lambda m: None).picture()["granges"][0]["key"])

    def test_a_grange_that_is_leaving_takes_no_entry(self):
        self.store.leave()
        rev = self.store.rev
        self.assertEqual(self.put(self.boss.entry("djp3")), (204, None))
        self.assertEqual((self.store.rev, self.store.key), (rev, None))


@needs_openssl
class TheExampleTest(Route):
    superuser_key = EXAMPLE["superuser_public_key"]

    def test_the_example_of_the_requirements_is_taken(self):
        self.assertEqual(self.put(EXAMPLE["entry"]), (204, None))
        self.assertEqual(self.own(), EXAMPLE["entry"])


class NoSuperUserTest(Route):
    def test_a_grange_with_no_super_user_key_takes_no_entry(self):
        status, answer = self.put(EXAMPLE["entry"])
        self.assertEqual(status, 409)
        self.assertIn("GRANGE_SUPERUSER_PUBLIC_KEY", answer["error"])
        self.assertIsNone(self.own())
        mesh = self.request("GET", "/v1/mesh")[1]
        self.assertEqual((mesh["key"], mesh["superuser_public_key_hash"]), (False, None))


if __name__ == "__main__":
    unittest.main()
