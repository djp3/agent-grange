#!/usr/bin/env python3
"""The super user's tool (R8.16): a grange's key, and the entry that carries it.

  make new-key ID=<grange id> SUPERUSER_PRIVATE_KEY=<file>
      makes an ML-DSA-44 key pair for the grange, signs an entry for it, and
      puts the entry to the local grange

  make reload-key ID=<grange id> PRIVATE_KEY=<file> SUPERUSER_PRIVATE_KEY=<file>
      makes an entry again from a grange's private key that already exists,
      and puts it

Gossip takes the entry from the local grange to the grange it is for (R5.30).

Every private key file has a passphrase. `openssl` reads and writes those
files and asks for the passphrases at the terminal; this program never sees a
passphrase or the inside of a private key, keeps neither, and prints neither.
It talks to no password manager: moving a new private key to where secrets
are kept, and deleting it here, is for the super user to do.

Host-side, Python 3.9 or later, the standard library and the `openssl`
command, version 3.5 or later (R8.8). Nothing of it is in the image.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent.parent           # docker/
REPO = HERE.parent
sys.path.insert(0, str(HERE / "content"))
from grange import keys  # noqa: E402
from grange.config import is_grange_id  # noqa: E402
from grange.model import KeyEntry, ValidationError, parse_key_entry  # noqa: E402

DEFAULT_OUT = Path("~/agent-grange-keys")
DEFAULT_PORT = 7788
OPENSSL_NEEDED = (3, 5)
# What stands before the 1312 bytes of an ML-DSA-44 public key in the form `openssl` writes it.
SPKI_HEAD = bytes.fromhex("30820532300b06096086480165030403110382052100")


class Stop(Exception):
    """A reason to stop, said in one or two lines. Nothing is put after one."""


def say(text: str = "") -> None:
    print(text, flush=True)


# ---------------------------------------------------------------------- settings

def env_value(text: str) -> str:
    """What compose takes a `.env` value to be, since compose is what hands
    the grange its settings. A value in quotes ends at the closing quote, and
    a `#` inside it is part of it. A bare value ends where a comment begins,
    and a comment begins at a `#` that has a space before it."""
    quoted = text.strip()
    if quoted[:1] in ("'", '"'):
        end = quoted.find(quoted[0], 1)
        if end > 0:
            return quoted[1:end]
    comment = re.search(r"\s#", text)                   # in the text as written: `KEY=  # note` is empty
    return (text[:comment.start()] if comment else text).strip()


def read_env(path: Path) -> dict:
    """KEY=VALUE lines of a `.env`, as compose reads them."""
    if not path.is_file():
        raise Stop(f"{path} is not there; the tool reads GRANGE_SUPERUSER_PUBLIC_KEY and GRANGE_GROUP from it")
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = env_value(value)
    return out


def find_openssl() -> str:
    path = shutil.which("openssl")
    if path is None:
        raise Stop("no `openssl` command was found; version 3.5 or later is needed")
    said = subprocess.run([path, "version"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    match = re.match(r"OpenSSL (\d+)\.(\d+)", said)
    if match is None or (int(match.group(1)), int(match.group(2))) < OPENSSL_NEEDED:
        raise Stop(f"`openssl` here is {said or 'unknown'} ({path}); ML-DSA-44 needs OpenSSL 3.5 or later")
    return path


class OpenSSL:
    """Runs `openssl`. A passphrase is asked for at the terminal, by openssl
    itself, unless a source for it is given (`env:NAME`, `file:path`): that is
    openssl's own way of being told where to read one, and it is for running
    unattended. Either way the passphrase does not pass through here."""

    def __init__(self, path: str):
        self.path = path

    def run(self, *args: str, passphrase_from: Optional[str] = None, option: str = "-passin") -> None:
        cmd = [self.path, *args]
        stdin = None                                    # the terminal, for openssl's own prompt
        if passphrase_from is not None:
            cmd += [option, passphrase_from]
            # With no terminal and a socket for stdin, openssl fails before it uses the source it was given.
            stdin = subprocess.DEVNULL
        done = subprocess.run(cmd, stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if done.returncode != 0:
            why = (done.stderr.strip().splitlines() or ["no reason given"])[0]
            if "Could not find private key" in why or "Verify failure" in done.stderr:
                why += " (most often a mistyped passphrase)"       # openssl's own words do not say so
            raise Stop(f"openssl {args[0]} did not finish: {why}")


# -------------------------------------------------------------------------- keys

def public_line(pem_text: str) -> str:
    """`ml-dsa-44:` and the key in base64, as an entry writes it (R4.11), from
    the public key file `openssl` wrote."""
    body = "".join(line for line in pem_text.splitlines() if line and not line.startswith("-----"))
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError:
        raise Stop("openssl wrote a public key this tool cannot read") from None
    if len(der) != len(SPKI_HEAD) + keys.KEY_BYTES or not der.startswith(SPKI_HEAD):
        raise Stop("that is not an ML-DSA-44 key")
    return keys.KEY_PREFIX + base64.b64encode(der[len(SPKI_HEAD):]).decode("ascii")


def public_pem(line: str) -> str:
    """The other way: a public key as `openssl` reads it, from a line of `.env`."""
    raw = keys.key_bytes(line)
    if raw is None:
        raise Stop("GRANGE_SUPERUSER_PUBLIC_KEY in the .env file is not a key: ml-dsa-44: and 1312 bytes in base64")
    body = base64.b64encode(SPKI_HEAD + raw).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


# ------------------------------------------------------------------------ grange

class Grange:
    """The local grange's API, as far as the tool needs it."""

    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def _ask(self, method: str, path: str, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.url + path, data=data, method=method,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:
                raw = answer.read()
                return answer.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, None
        except (OSError, ValueError):
            return None, None

    def remembered(self, gid: str):
        """(serial, shown by that grange's record) for the entry it remembers
        for an id; (None, False) when it remembers none or does not answer."""
        status, mesh = self._ask("GET", "/v1/mesh")
        if status != 200 or not isinstance(mesh, dict):
            return None, False
        for item in mesh.get("key_entries", []):
            if item.get("grange") == gid:
                return item.get("key_serial"), bool(item.get("in_record"))
        return None, False

    def shown_key(self, gid: str) -> Optional[str]:
        """The public key the board shows for an id, or None."""
        status, picture = self._ask("GET", "/v1/agents")
        if status != 200 or not isinstance(picture, dict):
            return None
        for grange in picture.get("granges", []):
            if grange.get("grange") == gid and isinstance(grange.get("key"), dict):
                return grange["key"].get("signed", {}).get("public_key")
        return None

    def put(self, entry: dict):
        return self._ask("PUT", "/v1/key", entry)


# -------------------------------------------------------------------- the files

def key_directory(out: Path, gid: str) -> Path:
    """The id's own directory under `out`, made if need be, for its owner
    alone. Where it really is is what counts: a link is followed before it is
    asked whether the place is inside the checkout, and nothing is made or
    changed until it is known not to be."""
    directory = (out.expanduser() / gid).resolve()
    if directory == REPO or REPO in directory.parents:
        raise Stop(f"{out.expanduser() / gid} is inside the repository's checkout, or leads there; "
                   "give OUT= a directory outside it")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    return directory


@contextlib.contextmanager
def one_at_a_time(directory: Path, gid: str):
    """One run for an id at a time. Two at once could choose the same serial,
    and the cleaning up of one could remove what the other had made. The lock
    is on the directory itself, so it leaves no file behind."""
    lock = os.open(directory, os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Stop(f"another run for {gid} is going on in {directory}; let it finish") from None
        yield
    finally:
        os.close(lock)


def serials_on_file(directory: Path, gid: str) -> list:
    """The serials of the entry files for this id already in its directory."""
    found = []
    for path in directory.glob(f"{gid}-entry-*.json"):
        try:
            entry = parse_key_entry(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, ValidationError):
            continue
        if entry.grange == gid:
            found.append(entry.key_serial)
    return found


def next_serial(given: Optional[int], grange: Grange, directory: Path, gid: str) -> int:
    """R8.16: the one given, or one more than the highest that can be found."""
    if given is not None:
        if not 1 <= given < keys.SERIAL_LIMIT:
            raise Stop(f"SERIAL={given} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")
        return given
    remembered, _ = grange.remembered(gid)
    found = serials_on_file(directory, gid) + ([remembered] if isinstance(remembered, int) else [])
    return max(found) + 1 if found else 1


# ---------------------------------------------------------------- sign, and put

def sign_and_put(args, openssl: OpenSSL, env: dict, grange: Grange, directory: Path, public_key: str,
                 undo=lambda: None, if_not_signed: str = "") -> int:
    """From a public key on: the serial, the signature, the check, the entry
    file, and the put. `undo` is run when the super user's private key turns
    out not to be the one `.env` names. `if_not_signed` is what to say when
    openssl could not sign at all, a mistyped passphrase for one. Returns the
    exit code."""
    superuser_public = env["GRANGE_SUPERUSER_PUBLIC_KEY"]
    group = env.get("GRANGE_GROUP") or "default"
    serial = next_serial(args.serial, grange, directory, args.id)
    text = keys.signed_text(keys.FORMAT_VERSION, group, args.id, serial, public_key)
    text_file, sig_file, pub_file = (directory / name for name in (".signed-text", ".signature", ".superuser-public"))
    try:
        text_file.write_bytes(text)
        pub_file.write_text(public_pem(superuser_public), encoding="ascii")
        say(f"signing an entry for {args.id}, serial {serial}, in group {group!r}; "
            "openssl asks for the super user key's passphrase")
        try:
            openssl.run("pkeyutl", "-sign", "-inkey", str(args.superuser_private_key), "-in", str(text_file),
                        "-out", str(sig_file), passphrase_from=args.superuser_passphrase_from)
        except Stop as stop:
            raise Stop(f"{stop}. Nothing was put.{if_not_signed}") from None
        try:
            openssl.run("pkeyutl", "-verify", "-pubin", "-inkey", str(pub_file), "-in", str(text_file),
                        "-sigfile", str(sig_file))
        except Stop:
            undo()
            raise Stop("the signature does not check against GRANGE_SUPERUSER_PUBLIC_KEY in the .env file: "
                       f"{args.superuser_private_key} is not that key's other half. Nothing was put.") from None
        signature = base64.b64encode(sig_file.read_bytes()).decode("ascii")
    finally:
        for path in (text_file, sig_file, pub_file):
            path.unlink(missing_ok=True)

    entry = KeyEntry(group=group, grange=args.id, key_serial=serial, public_key=public_key, sig=signature).to_json()
    parse_key_entry(entry)                              # what any grange will ask of it (R4.11)
    entry_file = directory / f"{args.id}-entry-{serial}.json"
    entry_file.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    say(f"wrote {entry_file}")
    if args.no_put:
        say("not put to any grange, as asked")
        return 0
    return put(grange, entry, args.id, serial, args.wait)


def put(grange: Grange, entry: dict, gid: str, serial: int, wait: float) -> int:
    status, answer = grange.put(entry)
    if status is None:
        say(f"the grange at {grange.url} did not answer, so the entry was not put. "
            f"Start it and run `make reload-key` for {gid}.")
        return 1
    if status != 204:
        why = answer.get("error") if isinstance(answer, dict) else None
        say(f"the grange at {grange.url} refused the entry with {status}: {why or 'no reason given'}")
        return 1
    say(f"the grange at {grange.url} took the entry (204)")
    deadline = time.monotonic() + wait
    while True:
        remembered, shown = grange.remembered(gid)
        if (remembered == serial and shown) or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    if remembered == serial and shown:
        say(f"{gid}'s record shows it: it is on the boards")
    else:
        say(f"{gid}'s record does not show it yet. Gossip carries it there when that grange is reached.")
    return 0


# ------------------------------------------------------------------ the commands

def new_key(args, openssl: OpenSSL, env: dict, grange: Grange) -> int:
    directory = args.directory
    private_file = directory / f"{args.id}-private.pem"
    public_file = directory / ".new-public"
    try:                                                # the name is taken in one step, or not at all
        os.close(os.open(private_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        raise Stop(f"{private_file} is already there, and this tool does not write over a private key. "
                   "Move it to where you keep secrets first, or use `make reload-key` to make its entry "
                   "again.") from None
    say(f"making a key pair for {args.id}; openssl asks for a new passphrase for its private key, twice")
    try:
        openssl.run("genpkey", "-algorithm", "ML-DSA-44", "-aes256", "-out", str(private_file),
                    "-outpubkey", str(public_file), passphrase_from=args.new_passphrase_from, option="-pass")
        public_key = public_line(public_file.read_text(encoding="ascii"))
    except (Stop, OSError):
        private_file.unlink(missing_ok=True)
        raise
    finally:
        public_file.unlink(missing_ok=True)
    os.chmod(private_file, 0o600)
    code = sign_and_put(args, openssl, env, grange, directory, public_key,
                        undo=lambda: private_file.unlink(missing_ok=True),
                        if_not_signed=f" The new key is kept, at {private_file}: run `make reload-key` with it "
                                      "as PRIVATE_KEY= to make its entry.")
    say()
    say(f"The private key is {private_file}")
    say("It is the only secret here. Move it to where you keep secrets, a password manager for one, with its")
    say("passphrase, and delete this file. To make its entry again later, bring it back and run `make reload-key`.")
    return code


def reload_key(args, openssl: OpenSSL, env: dict, grange: Grange) -> int:
    private_file = Path(args.private_key).expanduser()
    directory = args.directory
    public_file = directory / ".reload-public"
    say(f"reading the public half of {private_file}; openssl asks for that key's passphrase")
    try:
        openssl.run("pkey", "-in", str(private_file), "-pubout", "-out", str(public_file),
                    passphrase_from=args.passphrase_from)
        public_key = public_line(public_file.read_text(encoding="ascii"))
    finally:
        public_file.unlink(missing_ok=True)
    shown = grange.shown_key(args.id)
    if shown is not None and shown != public_key and not args.replace:
        raise Stop(f"the board shows another key for {args.id} than the one in {private_file}. If this is the wrong "
                   "file, nothing has been changed. If it is a new key for that grange, say so with REPLACE=1.")
    code = sign_and_put(args, openssl, env, grange, directory, public_key)
    say()
    say(f"{private_file} was only read. If you brought it out of where you keep secrets for this, delete it now.")
    return code


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="grange_key.py", description="A grange's key and its entry (R8.16).")
    commands = top.add_subparsers(dest="command", required=True)
    for name, about in (("new-key", "make a key pair and its entry, and put the entry"),
                        ("reload-key", "make an entry again from a private key file, and put it")):
        p = commands.add_parser(name, help=about)
        p.add_argument("--id", required=True, help="the grange the key is for")
        p.add_argument("--superuser-private-key", required=True, type=Path,
                       help="the super user's private key file, which has a passphrase")
        p.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"where the files go (default {DEFAULT_OUT})")
        p.add_argument("--serial", type=int, help="the entry's serial, in place of the next one")
        p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the grange's .env")
        p.add_argument("--grange-url", help="the local grange's API (default: 127.0.0.1 and GRANGE_PORT)")
        p.add_argument("--no-put", action="store_true", help="write the entry file and put nothing")
        p.add_argument("--wait", type=float, default=5.0, metavar="SECONDS",
                       help="how long to look for the entry in its grange's record after the put (default 5)")
        p.add_argument("--superuser-passphrase-from", metavar="SOURCE",
                       help="for running unattended: where openssl reads that passphrase, as env:NAME or file:PATH")
        if name == "new-key":
            p.add_argument("--new-passphrase-from", metavar="SOURCE", help="the same, for the new key's passphrase")
        else:
            p.add_argument("--private-key", required=True, help="the grange's private key file")
            p.add_argument("--passphrase-from", metavar="SOURCE", help="the same, for that key's passphrase")
            p.add_argument("--replace", action="store_true", help="this key is to replace the one the board shows")
    return top


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)                            # whatever is written here is its owner's alone
    try:
        if not is_grange_id(args.id):
            raise Stop(f"ID={args.id!r} is not a grange id: 1 to 56 lowercase letters, digits, or hyphens, "
                       "not starting or ending with a hyphen")
        if not Path(args.superuser_private_key).expanduser().is_file():
            raise Stop(f"{args.superuser_private_key} is not there; SUPERUSER_PRIVATE_KEY= is the super user's "
                       "private key file")
        args.superuser_private_key = Path(args.superuser_private_key).expanduser()
        if args.command == "reload-key" and not Path(args.private_key).expanduser().is_file():
            raise Stop(f"{args.private_key} is not there; PRIVATE_KEY= is the grange's private key file")
        env = read_env(args.env_file)
        if not env.get("GRANGE_SUPERUSER_PUBLIC_KEY"):
            raise Stop(f"GRANGE_SUPERUSER_PUBLIC_KEY is not set in {args.env_file}, so no grange here would take "
                       "an entry and there is nothing to check a signature against")
        public_pem(env["GRANGE_SUPERUSER_PUBLIC_KEY"])              # and it is a key: said now, not after a key is made
        openssl = OpenSSL(find_openssl())
        port = env.get("GRANGE_PORT") or DEFAULT_PORT
        grange = Grange(args.grange_url or f"http://127.0.0.1:{port}")
        args.directory = key_directory(args.out, args.id)
        with one_at_a_time(args.directory, args.id):
            return (new_key if args.command == "new-key" else reload_key)(args, openssl, env, grange)
    except Stop as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
