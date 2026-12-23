"""The super user's tool (R8.16, R10.8): `make new-key` and `make reload-key`.

These run where the tool is used: on a host with the `openssl` command at 3.5
or later. The image does not hold the tool, and CI's hosts have an older
openssl, so there they are skipped. Passphrases are given to openssl through
its own `env:` source, which is how the tool runs with nobody at a terminal.
"""
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from grange.api_local import LocalApp, make_handler
from grange.clock import SystemClock
from grange.config import Config
from grange.httpbase import Server
from grange.model import KeyEntry, parse_key_entry
from grange.state import Store
from grange.stats import Stats

import keysupport

TOOLS = Path(__file__).resolve().parent.parent / "tools"
REPO = TOOLS.parent.parent


def openssl_command():
    path = shutil.which("openssl")
    if path is None:
        return None
    said = subprocess.run([path, "version"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
    match = re.match(r"OpenSSL (\d+)\.(\d+)", said)
    return path if match and (int(match.group(1)), int(match.group(2))) >= (3, 5) else None


OPENSSL = openssl_command()
READY = (TOOLS / "grange_key.py").is_file() and OPENSSL is not None and keysupport.available()
if READY:
    sys.path.insert(0, str(TOOLS))
    import grange_key

PASSPHRASES = {"GK_SUPERUSER": "the super user's passphrase", "GK_GRANGE": "a grange key's passphrase",
               "GK_WRONG": "not anybody's passphrase"}


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@unittest.skipUnless(READY, "the key tool needs the openssl command at 3.5 or later, on the host")
class KeyToolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = {name: os.environ.get(name) for name in PASSPHRASES}
        os.environ.update(PASSPHRASES)
        cls.tmp = Path(tempfile.mkdtemp(prefix="grange-key-test-"))
        cls.superuser, cls.superuser_public = cls.made("superuser")
        cls.another, _ = cls.made("another")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        for name, value in cls.before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    @classmethod
    def made(cls, name: str):
        """A super user's key pair, as the super user makes one by hand."""
        private, public = cls.tmp / f"{name}-private.pem", cls.tmp / f"{name}-public.pem"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ML-DSA-44", "-aes256", "-pass", "env:GK_SUPERUSER",
                        "-out", str(private), "-outpubkey", str(public)], check=True, stdin=subprocess.DEVNULL,
                       capture_output=True)
        return private, grange_key.public_line(public.read_text())

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=self.tmp))
        self.out = self.dir / "keys"
        self.store = self.grange()
        self.env = self.dir / ".env"
        self.env.write_text(f"# a grange's settings\nGRANGE_ID=djp3\nGRANGE_GROUP=\n"
                            f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def grange(self) -> Store:
        """An in-process grange, as this machine's own would answer."""
        cfg = Config(grange_id="djp3", superuser_key=self.superuser_public)
        store = Store(cfg, SystemClock(), log=lambda m: None)
        build = {"repo": "o/r", "branch": "main", "commit": "a" * 40, "dirty": False}
        self.server = Server(("127.0.0.1", 0), make_handler(LocalApp(store, Stats(store.clock), build)))
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return store

    def tool(self, command: str, gid: str, *more: str, superuser=None, passphrase="env:GK_SUPERUSER", url=None,
             out=None):
        """(exit code, everything it printed)."""
        argv = [command, f"--id={gid}", "--superuser-private-key", str(superuser or self.superuser),
                "--superuser-passphrase-from", passphrase, "--env-file", str(self.env),
                "--grange-url", url or self.url, "--out", str(out or self.out), *more]
        if "--wait" not in more:
            argv += ["--wait", "0"]                    # another grange's record is not coming, in these tests
        if command == "new-key":
            argv += ["--new-passphrase-from", "env:GK_GRANGE"]
        elif "--passphrase-from" not in more:
            argv += ["--passphrase-from", "env:GK_GRANGE"]
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            code = grange_key.main(argv)
        return code, printed.getvalue()

    def entry(self, gid: str, serial: int) -> dict:
        return json.loads((self.out / gid / f"{gid}-entry-{serial}.json").read_text())

    def remembered(self) -> list:
        return [(e["grange"], e["key_serial"], e["in_record"]) for e in self.store.mesh_view()["key_entries"]]

    def files(self, gid: str) -> list:
        return sorted(p.name for p in (self.out / gid).iterdir())

    # ------------------------------------------------------------------ new-key
    def test_new_key_makes_a_pair_and_an_entry_and_the_grange_takes_it(self):
        code, printed = self.tool("new-key", "alice")
        self.assertEqual(code, 0, printed)
        self.assertEqual(self.files("alice"), ["alice-entry-1.json", "alice-private.pem"])
        entry = parse_key_entry(self.entry("alice", 1))
        self.assertEqual((entry.grange, entry.group, entry.key_serial), ("alice", "default", 1))
        self.assertTrue(entry.verified_by(self.superuser_public))                 # grange's own check (R4.12)
        self.assertEqual(self.remembered(), [("alice", 1, False)])
        self.assertIn("took the entry (204)", printed)
        self.assertIn("does not show it yet", printed)                             # alice's grange is not here
        self.assertIn(str(self.out / "alice" / "alice-private.pem"), printed)

    def test_the_files_are_their_owners_alone_and_the_private_key_has_a_passphrase(self):
        self.tool("new-key", "alice")
        private = self.out / "alice" / "alice-private.pem"
        self.assertEqual((mode(self.out / "alice"), mode(private)), (0o700, 0o600))
        self.assertEqual(mode(self.out / "alice" / "alice-entry-1.json") & 0o077, 0)
        self.assertTrue(private.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        unlocked = subprocess.run([OPENSSL, "pkey", "-in", str(private), "-passin", "env:GK_WRONG", "-noout"],
                                  stdin=subprocess.DEVNULL, capture_output=True)
        self.assertNotEqual(unlocked.returncode, 0)

    def test_nothing_it_prints_is_a_secret(self):
        code, printed = self.tool("new-key", "alice")
        more = self.tool("reload-key", "alice", "--private-key", str(self.out / "alice" / "alice-private.pem"))[1]
        for text in (printed, more):
            for secret in PASSPHRASES.values():
                self.assertNotIn(secret, text)
            self.assertNotIn("PRIVATE KEY", text)
            self.assertNotIn("GK_", text)

    def test_its_own_granges_key_is_on_the_board_at_once(self):
        code, printed = self.tool("new-key", "djp3", "--wait", "5")
        self.assertEqual((code, self.remembered()), (0, [("djp3", 1, True)]))
        self.assertEqual(self.store.key.to_json(), self.entry("djp3", 1))
        self.assertIn("djp3's record shows it", printed)

    def test_it_does_not_write_over_a_private_key(self):
        self.tool("new-key", "alice")
        private = self.out / "alice" / "alice-private.pem"
        before = private.read_bytes()
        code, printed = self.tool("new-key", "alice")
        self.assertEqual((code, private.read_bytes()), (1, before))
        self.assertIn("already there", printed)
        self.assertEqual((self.files("alice"), self.remembered()),
                         (["alice-entry-1.json", "alice-private.pem"], [("alice", 1, False)]))

    # --------------------------------------------------------------- reload-key
    def test_reload_key_makes_the_entry_again_with_the_next_serial(self):
        """R8.16: the same public key, a higher serial, so every grange takes it as the newer."""
        self.tool("new-key", "alice")
        private = self.out / "alice" / "alice-private.pem"
        kept = self.dir / "brought-back.pem"
        shutil.copy(private, kept)
        code, printed = self.tool("reload-key", "alice", "--private-key", str(kept))
        self.assertEqual(code, 0, printed)
        first, second = parse_key_entry(self.entry("alice", 1)), parse_key_entry(self.entry("alice", 2))
        self.assertEqual((second.public_key, second.key_serial), (first.public_key, 2))
        self.assertTrue(second.verified_by(self.superuser_public))
        self.assertEqual(self.remembered(), [("alice", 2, False)])
        self.assertTrue(kept.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))   # only read
        self.assertIn("was only read", printed)

    def test_reload_key_after_every_grange_has_restarted(self):
        """R5.31: nobody remembers the entry, and the private key is all that was kept."""
        self.tool("new-key", "alice")
        kept = self.dir / "from-the-password-manager.pem"
        shutil.move(self.out / "alice" / "alice-private.pem", kept)
        shutil.rmtree(self.out)                                       # the entry files were not kept either
        self.tearDown()
        self.store = self.grange()                                    # a grange that remembers nothing
        self.assertEqual(self.remembered(), [])
        code, printed = self.tool("reload-key", "alice", "--private-key", str(kept))
        self.assertEqual((code, self.remembered()), (0, [("alice", 1, False)]))
        self.assertEqual(self.files("alice"), ["alice-entry-1.json"])

    def test_reload_key_stops_at_a_key_the_board_does_not_show(self):
        """The wrong file, or a new key: and a new key is said with REPLACE=1."""
        self.tool("new-key", "djp3")
        self.tool("new-key", "bob")
        bobs = self.out / "bob" / "bob-private.pem"
        shown = self.store.key
        code, printed = self.tool("reload-key", "djp3", "--private-key", str(bobs))
        self.assertEqual((code, self.store.key), (1, shown))
        self.assertIn("the board shows another key for djp3", printed)
        self.assertEqual(self.files("djp3"), ["djp3-entry-1.json", "djp3-private.pem"])
        code, printed = self.tool("reload-key", "djp3", "--private-key", str(bobs), "--replace")
        self.assertEqual(code, 0, printed)
        self.assertEqual((self.store.key.public_key, self.store.key.key_serial),
                         (parse_key_entry(self.entry("bob", 1)).public_key, 2))

    # --------------------------------------------------------------- the serial
    def test_the_serial_given_and_the_serial_worked_out(self):
        self.assertEqual(self.tool("new-key", "alice", "--serial", "7")[0], 0)
        self.assertEqual(self.remembered(), [("alice", 7, False)])
        alice = str(self.out / "alice" / "alice-private.pem")
        self.assertEqual(self.tool("reload-key", "alice", "--private-key", alice)[0], 0)      # what it remembers
        self.assertEqual(self.files("alice"), ["alice-entry-7.json", "alice-entry-8.json", "alice-private.pem"])
        entry = parse_key_entry(self.entry("alice", 8))
        self.store.set_key(KeyEntry(group="default", grange="alice", key_serial=20, public_key=entry.public_key,
                                    sig=entry.sig))                    # the grange has seen a later one
        self.assertEqual(self.tool("reload-key", "alice", "--private-key", alice)[0], 0)
        self.assertEqual(self.remembered(), [("alice", 21, False)])
        self.tearDown()
        self.store = self.grange()                                    # and one that has forgotten: the files say
        self.assertEqual(self.tool("reload-key", "alice", "--private-key", alice)[0], 0)
        self.assertEqual(self.remembered(), [("alice", 22, False)])
        for bad in ("0", "-1", str(1 << 53)):
            code, printed = self.tool("reload-key", "alice", "--private-key", alice, "--serial", bad)
            self.assertEqual(code, 1, bad)
            self.assertIn("is not a serial", printed)

    def test_an_older_serial_is_refused_by_the_grange_and_said(self):
        self.tool("new-key", "alice", "--serial", "5")
        alice = str(self.out / "alice" / "alice-private.pem")
        code, printed = self.tool("reload-key", "alice", "--private-key", alice, "--serial", "2")
        self.assertEqual(code, 1)
        self.assertIn("refused the entry with 409: the entry has serial 2, and this grange remembers serial 5", printed)

    # ---------------------------------------------------------------- stopping
    def test_a_super_user_key_that_is_not_the_one_in_env_stops_it_with_nothing_left(self):
        code, printed = self.tool("new-key", "alice", superuser=self.another)
        self.assertEqual((code, self.remembered(), self.files("alice")), (1, [], []))
        self.assertIn("is not that key's other half", printed)
        self.tool("new-key", "bob")
        bobs = self.out / "bob" / "bob-private.pem"
        code, printed = self.tool("reload-key", "bob", "--private-key", str(bobs), superuser=self.another)
        self.assertEqual((code, self.remembered()), (1, [("bob", 1, False)]))
        self.assertEqual(self.files("bob"), ["bob-entry-1.json", "bob-private.pem"])        # his key is not touched

    def test_a_mistyped_passphrase_keeps_the_new_key_and_says_how_to_go_on(self):
        code, printed = self.tool("new-key", "alice", passphrase="env:GK_WRONG")
        self.assertEqual((code, self.remembered(), self.files("alice")), (1, [], ["alice-private.pem"]))
        self.assertIn("Nothing was put. The new key is kept", printed)
        self.assertIn("make reload-key", printed)
        alice = str(self.out / "alice" / "alice-private.pem")
        self.assertEqual(self.tool("reload-key", "alice", "--private-key", alice)[0], 0)
        code, printed = self.tool("reload-key", "alice", "--private-key", alice, "--passphrase-from", "env:GK_WRONG")
        self.assertEqual(code, 1)
        self.assertEqual(self.files("alice"), ["alice-entry-1.json", "alice-private.pem"])

    def test_a_directory_inside_the_checkout_is_refused(self):
        inside = REPO / "docker" / "keys-made-by-a-test"
        code, printed = self.tool("new-key", "alice", out=inside)
        self.assertEqual((code, inside.exists(), self.remembered()), (1, False, []))
        self.assertIn("inside the repository's checkout", printed)

    def test_a_link_that_leads_into_the_checkout_is_refused_too(self):
        """R8.16: where the directory really is is what counts."""
        inside = REPO / "docker" / "keys-made-by-a-test"
        self.out.mkdir()
        (self.out / "alice").symlink_to(inside, target_is_directory=True)       # the id's own directory is a link
        code, printed = self.tool("new-key", "alice")
        self.assertEqual((code, inside.exists(), self.remembered()), (1, False, []))
        self.assertIn("inside the repository's checkout, or leads there", printed)
        linked = self.dir / "a-link"
        linked.symlink_to(REPO / "docker", target_is_directory=True)             # and so is the one given as OUT
        code, printed = self.tool("new-key", "keys-made-by-a-test", out=linked)
        self.assertEqual((code, inside.exists()), (1, False))
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        (self.out / "bob").symlink_to(elsewhere, target_is_directory=True)       # a link to a place outside is fine
        self.assertEqual(self.tool("new-key", "bob")[0], 0)
        self.assertEqual(sorted(p.name for p in elsewhere.iterdir()), ["bob-entry-1.json", "bob-private.pem"])

    def test_one_run_for_an_id_at_a_time(self):
        """Two at once could choose one serial, or one could clean up what the other made."""
        self.assertEqual(self.tool("new-key", "alice")[0], 0)
        alice = self.out / "alice"
        with grange_key.one_at_a_time(alice, "alice"):
            code, printed = self.tool("reload-key", "alice", "--private-key", str(alice / "alice-private.pem"))
            self.assertEqual(code, 1)
            self.assertIn("another run for alice is going on", printed)
            self.assertEqual(self.tool("new-key", "bob")[0], 0)                  # another id is not held up
        self.assertEqual(self.files("alice"), ["alice-entry-1.json", "alice-private.pem"])
        self.assertEqual(self.tool("reload-key", "alice", "--private-key", str(alice / "alice-private.pem"))[0], 0)

    def test_the_name_of_a_new_private_key_is_taken_in_one_step(self):
        """A file that appears between the look and the write is not written over."""
        alice = self.out / "alice"
        alice.mkdir(parents=True)
        (alice / "alice-private.pem").write_text("somebody else's, made a moment ago\n")
        code, printed = self.tool("new-key", "alice")
        self.assertEqual((code, (alice / "alice-private.pem").read_text()), (1, "somebody else's, made a moment ago\n"))
        self.assertIn("already there", printed)

    def test_replace_is_asked_for_with_one_and_nothing_else(self):
        """The make target passes --replace for REPLACE=1 alone."""
        def passed(*settings):
            done = subprocess.run(["make", "-n", "-C", str(TOOLS.parent), "reload-key", "ID=alice", "PRIVATE_KEY=a.pem",
                                   "SUPERUSER_PRIVATE_KEY=s.pem", *settings], capture_output=True, text=True)
            line = [text for text in done.stdout.splitlines() if "grange_key.py" in text][-1]
            return "--replace" in line
        self.assertEqual([passed(), passed("REPLACE=0"), passed("REPLACE="), passed("REPLACE=no"), passed("REPLACE=1")],
                         [False, False, False, False, True])

    def test_the_env_file_is_read_as_compose_reads_it(self):
        """A comment after a value is not part of it; a `#` inside quotes is."""
        for text, value in (("team", "team"), ("team # the mesh's name", "team"), ("team\t# x", "team"),
                            ("team#one", "team#one"), ('"team # one"', "team # one"),
                            ("'team # one' # note", "team # one"), ('"team" # note', "team"), ("", ""),
                            ("  spaced  ", "spaced"), ("# only a comment", "# only a comment")):
            self.assertEqual(grange_key.env_value(text), value, text)
        self.env.write_text(f"GRANGE_GROUP=default # the mesh's name\n"
                            f"GRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public} # public, not a secret\n"
                            f"GRANGE_PORT=   # empty means the default\n")
        code, printed = self.tool("new-key", "alice")
        self.assertEqual((code, parse_key_entry(self.entry("alice", 1)).group), (0, "default"))
        self.assertEqual(grange_key.read_env(self.env)["GRANGE_PORT"], "")

    def test_a_grange_that_does_not_answer(self):
        code, printed = self.tool("new-key", "alice", url="http://127.0.0.1:9")
        self.assertEqual((code, self.files("alice")), (1, ["alice-entry-1.json", "alice-private.pem"]))
        self.assertIn("did not answer, so the entry was not put", printed)
        self.assertIn("The private key is", printed)

    def test_what_it_is_told_is_checked_before_anything_is_made(self):
        for gid in ("Alice", "", "alice.b", "-alice"):
            code, printed = self.tool("new-key", gid)
            self.assertEqual(code, 1, gid)
            self.assertIn("is not a grange id", printed)
        code, printed = self.tool("new-key", "alice", superuser=self.dir / "nowhere.pem")
        self.assertEqual(code, 1)
        self.assertIn("SUPERUSER_PRIVATE_KEY=", printed)
        code, printed = self.tool("reload-key", "alice", "--private-key", str(self.dir / "nowhere.pem"))
        self.assertEqual(code, 1)
        self.assertIn("PRIVATE_KEY=", printed)
        for env, said in (("GRANGE_ID=djp3\n", "GRANGE_SUPERUSER_PUBLIC_KEY is not set"),
                          ("GRANGE_SUPERUSER_PUBLIC_KEY=ml-dsa-44:AAAA\n", "is not a key")):
            self.env.write_text(env)
            code, printed = self.tool("new-key", "alice")
            self.assertEqual((code, self.remembered()), (1, []))
            self.assertIn(said, printed)
        self.assertFalse(self.out.exists())                           # no key was made for any of these

    def test_no_put_writes_the_entry_and_puts_nothing(self):
        code, printed = self.tool("new-key", "alice", "--no-put")
        self.assertEqual((code, self.remembered(), self.files("alice")),
                         (0, [], ["alice-entry-1.json", "alice-private.pem"]))

    def test_the_group_comes_from_the_env_file(self):
        self.env.write_text(f"GRANGE_GROUP='another-mesh'\nGRANGE_SUPERUSER_PUBLIC_KEY={self.superuser_public}\n")
        code, printed = self.tool("new-key", "alice")
        self.assertEqual(parse_key_entry(self.entry("alice", 1)).group, "another-mesh")
        self.assertEqual(code, 1)                                     # and this grange is in `default`
        self.assertIn("refused the entry with 409: the entry is for another group", printed)

    def test_a_public_key_line_and_the_form_openssl_reads(self):
        self.assertEqual(grange_key.public_line(grange_key.public_pem(self.superuser_public)), self.superuser_public)
        self.assertEqual(len(self.superuser_public), 1762)
        with self.assertRaises(grange_key.Stop):
            grange_key.public_line("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
        with self.assertRaises(grange_key.Stop):
            grange_key.public_pem("ml-dsa-44:AAAA")


if __name__ == "__main__":
    unittest.main()
