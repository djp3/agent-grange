#!/usr/bin/env python3
"""The super user's tool (R8.16): a lead agent's key, and the entry that carries it.

  make new-key ID=<lead agent id> SUPERUSER_PRIVATE_KEY=<file>
      makes an ML-DSA-44 key pair for the lead agent, signs an entry for it,
      and puts the entry to the local grange

  make reload-key ID=<lead agent id> PRIVATE_KEY=<file> SUPERUSER_PRIVATE_KEY=<file>
      makes an entry again from a lead agent's private key that already
      exists, and puts it

  make remove-key ID=<lead agent id> SUPERUSER_PRIVATE_KEY=<file>
      signs a removal of the lead agent's key (R4.23): an entry with no key
      and the next serial, sent to the local grange with DELETE /v1/key. It
      makes no key, reads none of the lead agent's, and deletes nothing

GROUP=<name> says which group the entry is for; it may be left out when the
local grange carries one group. Gossip takes the entry from the local grange
to every grange of the group (R5.30).

Every private key file has a passphrase. `openssl` reads and writes those
files and asks for the passphrases at the terminal; this program never sees a
passphrase or the inside of a private key, keeps neither, and prints neither.
It talks to no password manager: getting a new private key to the lead
agent's user, and deleting it here, is for the super user to do.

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
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent.parent           # docker/
REPO = HERE.parent
sys.path.insert(0, str(HERE / "content"))
from grange import keys  # noqa: E402
from grange.config import ConfigError, is_grange_id, parse_groups  # noqa: E402
from grange.model import KeyEntry, ValidationError, parse_key_entry  # noqa: E402

DEFAULT_OUT = Path("~/agent-grange-keys")
DEFAULT_PORT = 7788
OPENSSL_NEEDED = (3, 5)
# R8.16: what the local grange remembers counts when it has heard from the rest of the group this lately,
# and the tool waits this long for that before it stops.
HEARD_SECONDS = 30.0
GROUP_WAIT_SECONDS = 15.0
GROUP_POLL_SECONDS = 0.5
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
    a `#` inside it is part of it; in double quotes `\\n`, `\\r` and `\\t` are
    a newline, a return and a tab, and a backslash before anything else keeps
    it. A bare value ends where a comment begins, and a comment begins at a
    `#` that has a space before it: a tab before one does not begin a comment."""
    quoted = text.strip()
    if quoted[:1] == "'":
        end = quoted.find("'", 1)
        if end > 0:
            return quoted[1:end]
    if quoted[:1] == '"':                               # in double quotes a backslash escapes the next character
        out, i = [], 1
        while i < len(quoted) and quoted[i] != '"':
            if quoted[i] == "\\" and i + 1 < len(quoted):
                i += 1
                out.append({"n": "\n", "r": "\r", "t": "\t"}.get(quoted[i], quoted[i]))
            else:
                out.append(quoted[i])
            i += 1
        if i < len(quoted):
            return "".join(out)
    comment = text.find(" #")                           # in the text as written: `KEY=  # note` is empty
    return (text[:comment] if comment >= 0 else text).strip(" ")


def read_env(path: Path) -> dict:
    """KEY=VALUE lines of a `.env`, as compose reads them."""
    if not path.is_file():
        raise Stop(f"{path} is not there; the tool reads the groups and their super user keys from it")
    out = {}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Stop(f"{path} could not be read as text: {e}") from None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = env_value(value)
    return out


def groups_of(env: dict, where) -> dict:
    """group name -> its super user's public key, or "" for none, as the
    grange itself reads them (R5.39): GRANGE_GROUPS, or GRANGE_GROUP with
    GRANGE_SUPERUSER_PUBLIC_KEY when that is empty."""
    raw = env.get("GRANGE_GROUPS") or ""
    if raw:
        try:
            return dict(parse_groups(raw))
        except ConfigError as e:
            raise Stop(f"{where}: {e}") from None
    group = env.get("GRANGE_GROUP") or "default"
    if not is_grange_id(group):
        raise Stop(f"{where}: GRANGE_GROUP={group!r} is not a group's name: 1 to 56 lowercase letters, digits, or "
                   "hyphens, not starting or ending with a hyphen")
    return {group: env.get("GRANGE_SUPERUSER_PUBLIC_KEY") or ""}


def group_for(given: Optional[str], groups: dict, where) -> str:
    """The group an entry or a statement is for: the one given, or the one
    group the grange carries."""
    if given:
        if given not in groups:
            raise Stop(f"GROUP={given!r} is not a group in {where}; it has {', '.join(groups)}")
        return given
    if len(groups) != 1:
        raise Stop(f"the grange carries several groups ({', '.join(groups)}); say which with GROUP=")
    return next(iter(groups))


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
        try:
            request = urllib.request.Request(self.url + path, data=data, method=method,
                                             headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=5) as answer:
                raw = answer.read()
                return answer.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            with e:
                raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, None
        except (OSError, ValueError):
            return None, None

    def remembered(self, group: str, lead: str) -> Optional[dict]:
        """What the grange lists for a lead agent in `lead_agents` of
        /v1/mesh: its key serial and the statement serial it has taken. None
        when it remembers no entry for it, or does not answer."""
        status, mesh = self._ask("GET", "/v1/mesh?group=" + urllib.parse.quote(group, safe=""))
        if status != 200 or not isinstance(mesh, dict):
            return None
        for item in mesh.get("lead_agents", []):
            if isinstance(item, dict) and item.get("lead_agent") == lead:
                return item
        return None

    def out_of_touch(self, group: str) -> Optional[str]:
        """R8.16: why what the grange remembers of a group cannot be counted
        on yet, in words that follow "the grange at <url>", or None when it
        can. It can when the grange has had a successful exchange about the
        group in the last HEARD_SECONDS (`last_ok_age_s` in /v1/mesh), or when
        no peer it knows of may carry the group (every `carries` false, or no
        peer). None too when it does not answer: then nothing is put either,
        and the tool says so when it tries."""
        status, mesh = self._ask("GET", "/v1/mesh?group=" + urllib.parse.quote(group, safe=""))
        if status != 200 or not isinstance(mesh, dict):
            return None
        gossip = mesh.get("gossip") if isinstance(mesh.get("gossip"), dict) else {}
        age = gossip.get("last_ok_age_s")
        if isinstance(age, (int, float)) and not isinstance(age, bool) and age <= HEARD_SECONDS:
            return None
        peers = mesh.get("peers") if isinstance(mesh.get("peers"), list) else []
        if not any(isinstance(p, dict) and p.get("carries") is not False for p in peers):
            return None
        if isinstance(age, (int, float)) and not isinstance(age, bool):
            return f"last heard from another grange of {group!r} {age:.0f} seconds ago"
        return f"has not heard from another grange of {group!r} since it started"

    def remembered_entry(self, group: str, lead: str) -> Optional[KeyEntry]:
        """The key entry the grange remembers for a lead agent, whole, from
        /v1/mesh/gossip (R5.36). None when it remembers none, or does not answer."""
        query = urllib.parse.urlencode({"group": group, "lead_agent": lead})
        status, message = self._ask("GET", "/v1/mesh/gossip?" + query)
        entries = message.get("group", {}).get("key_entries", []) if status == 200 and isinstance(message, dict) else []
        for item in entries:
            try:
                entry = parse_key_entry(item)
            except ValidationError:
                continue
            if entry.lead_agent == lead and entry.group == group:
                return entry
        return None

    def put(self, entry: dict):
        return self._ask("PUT", "/v1/key", entry)

    def remove(self, removal: dict):
        return self._ask("DELETE", "/v1/key", removal)

    def put_statement(self, statement: dict):
        return self._ask("PUT", "/v1/statement", statement)


# -------------------------------------------------------------------- the files

def key_directory(out: Path, group: str, lead: str) -> Path:
    """The lead agent's own directory, under its group's, under `out`, made
    if need be, for its owner alone. Where it really is is what counts: a link
    is followed before it is asked whether the place is inside the checkout,
    and nothing is made or changed until it is known not to be."""
    wanted = out.expanduser() / group / lead
    directory = wanted.resolve()
    if directory == REPO or REPO in directory.parents:
        raise Stop(f"{wanted} is inside the repository's checkout, or leads there; "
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


def entries_on_file(directory: Path, group: str, lead: str) -> list:
    """The entry files for this lead agent already in its directory, and the
    removal files, each of which is an entry with no key (R4.23)."""
    found = []
    for path in sorted([*directory.glob(f"{lead}-entry-*.json"), *directory.glob(f"{lead}-removal-*.json")]):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            signed = value.get("signed") if isinstance(value, dict) else None
            if isinstance(signed, dict) and "lead_agent" not in signed and "grange" in signed:
                # An entry made with release 1.1.0 names its id as `grange`. Its signed text is the same.
                value = dict(value, signed={("lead_agent" if k == "grange" else k): v for k, v in signed.items()})
            entry = parse_key_entry(value)
        except (OSError, ValueError, ValidationError):
            continue
        if entry.lead_agent == lead and entry.group == group:
            found.append(entry)
    return found


def wait_for_the_group(grange: Grange, group: str, lead: str) -> None:
    """R8.16: before a serial is worked out from what the local grange
    remembers, that grange has to have heard from the rest of the group, or
    it may not know the newest entry, and a serial worked out from it could
    be one the other granges already hold, which they would pass over (R4.14).
    Waits up to GROUP_WAIT_SECONDS for that, and stops when it does not come."""
    why = grange.out_of_touch(group)
    if why is None:
        return
    say(f"the grange at {grange.url} {why}; waiting up to {GROUP_WAIT_SECONDS:g} seconds for it to hear from "
        "the group, so that it knows the newest entry")
    deadline = time.monotonic() + GROUP_WAIT_SECONDS
    while time.monotonic() < deadline:
        time.sleep(max(0.0, min(GROUP_POLL_SECONDS, deadline - time.monotonic())))
        why = grange.out_of_touch(group)
        if why is None:
            say("it has heard from the group; going on")
            return
    raise Stop(f"the grange at {grange.url} {why}, so it may not know the newest entry for {lead}, and a serial "
               f"worked out from it could be one the other granges of {group!r} already hold, which they would "
               "pass over. Nothing was made or signed. Run it again once the grange is back in touch with the "
               f"group (`last_ok_age_s` under `gossip` in /v1/mesh), or give SERIAL=, higher than any serial "
               f"{lead} has had.")


def serial_for(given: Optional[int], grange: Grange, directory: Path, group: str, lead: str,
               public_key: Optional[str]) -> int:
    """R8.16: the one given. Otherwise the serial of the newest entry there
    is for the lead agent, in what the local grange remembers and in the entry
    and removal files, when that entry has the key being signed: an entry made
    again for a key that has not changed keeps its serial, since a lead agent
    names its key's serial in every statement (R4.17). One more when that
    entry has another key, which is a new key. 1 when there is none.

    `public_key` is None for a removal, which is an entry with no key (R4.23).
    So a removal made again keeps its serial, a removal after a key has the
    next one, and so has a key after a removal, whichever key it is. With no
    entry anywhere there is nothing whose serial a removal could follow, and
    the serial has to be given."""
    if given is not None and not 1 <= given < keys.SERIAL_LIMIT:
        raise Stop(f"SERIAL={given} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")
    found = entries_on_file(directory, group, lead)
    remembered = grange.remembered_entry(group, lead)
    if remembered is not None:
        found.append(remembered)
    if given is not None:
        if any(e.key_serial == given and e.public_key != public_key for e in found):
            raise Stop(f"SERIAL={given} is the serial of another entry of {lead} in {group}. Two entries must not "
                       "share a serial (R4.14); leave SERIAL= out, or give one no entry has had.")
        return given
    if not found:
        if public_key is None:
            raise Stop(f"there is no entry for {lead} in {group}: the grange at {grange.url} remembers none, and "
                       f"there is no entry file in {directory}. If other granges remember a key for it, say which "
                       "serial the removal is to have with SERIAL=, one higher than the key's.")
        return 1
    newest = max(found, key=lambda e: e.key_serial)
    serial = newest.key_serial if newest.public_key == public_key else newest.key_serial + 1
    if serial >= keys.SERIAL_LIMIT:
        raise Stop(f"{lead} in {group} has had serial {newest.key_serial}, the last there is; no new key can follow it")
    return serial


# ---------------------------------------------------------------- sign, and put

def sign_and_put(args, openssl: OpenSSL, env: dict, grange: Grange, directory: Path, public_key: Optional[str],
                 undo=lambda: None, if_not_signed: str = "") -> int:
    """From a public key on: the serial, the signature, the check, the entry
    file, and the put. `undo` is run when the super user's private key turns
    out not to be the one `.env` names. `if_not_signed` is what to say when
    openssl could not sign at all, a mistyped passphrase for one. Returns the
    exit code. With no public key what is made is a removal (R4.23): its own
    signed text, a removal file, and DELETE /v1/key in place of the put."""
    group, superuser_public = args.group, args.superuser_public
    removal = public_key is None
    what = "removal" if removal else "entry"
    serial = serial_for(args.serial, grange, directory, group, args.id, public_key)
    text = (keys.removal_text(keys.FORMAT_VERSION, group, args.id, serial) if removal
            else keys.signed_text(keys.FORMAT_VERSION, group, args.id, serial, public_key))
    text_file, sig_file, pub_file = (directory / name for name in (".signed-text", ".signature", ".superuser-public"))
    try:
        text_file.write_bytes(text)
        pub_file.write_text(public_pem(superuser_public), encoding="ascii")
        say(f"signing {'a removal of the key of' if removal else 'an entry for'} {args.id}, serial {serial}, in "
            f"group {group!r}; openssl asks for the super user key's passphrase")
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
            raise Stop(f"the signature does not check against the super user key of {group!r} in the .env file: "
                       f"{args.superuser_private_key} is not that key's other half. Nothing was put.") from None
        signature = base64.b64encode(sig_file.read_bytes()).decode("ascii")
    finally:
        for path in (text_file, sig_file, pub_file):
            path.unlink(missing_ok=True)

    entry = KeyEntry(group=group, lead_agent=args.id, key_serial=serial, public_key=public_key,
                     sig=signature).to_json()
    try:
        parse_key_entry(entry)                          # what any grange will ask of it (R4.11)
    except ValidationError as e:
        undo()
        raise Stop(f"the {what} made is not one a grange would take: {e.message}. Nothing was put.") from None
    entry_file = directory / f"{args.id}-{what}-{serial}.json"
    entry_file.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    say(f"wrote {entry_file}")
    if args.no_put:
        say("not put to any grange, as asked")
        return 0
    return put(grange, entry, group, args.id, serial, args.wait, removal)


def put(grange: Grange, entry: dict, group: str, lead: str, serial: int, wait: float, removal: bool = False) -> int:
    """Send what was made to the local grange, a removal with DELETE /v1/key
    (R5.43) and an entry with PUT /v1/key, and say what it answered."""
    what, again = ("removal", "remove-key") if removal else ("entry", "reload-key")
    status, answer = grange.remove(entry) if removal else grange.put(entry)
    if status is None:
        say(f"the grange at {grange.url} did not answer, so the {what} was not {'sent' if removal else 'put'}. "
            f"Start it and run `make {again}` for {lead}.")
        return 1
    if status != 204:
        why = answer.get("error") if isinstance(answer, dict) else None
        say(f"the grange at {grange.url} refused the {what} with {status}: {why or 'no reason given'}")
        return 1
    say(f"the grange at {grange.url} took the {what} (204)")
    deadline = time.monotonic() + wait
    while True:
        item = grange.remembered(group, lead)
        if item is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    if item is None:
        say(f"it does not list {lead} yet; look at `lead_agents` in /v1/mesh")
    elif removal:
        say(f"it now remembers serial {item.get('key_serial')} for {lead} in {group}, with no key, "
            "and gossip takes the removal to the other granges of the group")
    else:
        say(f"it now remembers key serial {item.get('key_serial')} for {lead} in {group}, "
            "and gossip takes the entry to the other granges of the group")
    return 0


# ------------------------------------------------------------------ the commands

def new_key(args, openssl: OpenSSL, env: dict, grange: Grange) -> int:
    directory = args.directory
    private_file = directory / f"{args.id}-private.pem"
    public_file = directory / ".new-public"
    # A new key matches no entry there is, so whether a serial can be given is known now, before a key is made.
    serial_for(args.serial, grange, directory, args.group, args.id, public_key="")
    try:                                                # the name is taken in one step, or not at all
        os.close(os.open(private_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        raise Stop(f"{private_file} is already there, and this tool does not write over a private key. "
                   "Move it to where you keep secrets first, or use `make reload-key` to make its entry "
                   "again.") from None
    say(f"making a key pair for the lead agent {args.id}; openssl asks for a new passphrase for its private key, "
        "twice")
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
    say("It is the only secret here. Get it, and its passphrase, to the lead agent's user over a channel you")
    say("trust with secrets, and delete this file or move it to where you keep secrets. To make its entry again")
    say("later, bring the file back and run `make reload-key`.")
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
    remembered = grange.remembered_entry(args.group, args.id)
    if (remembered is not None and not remembered.removed and remembered.public_key != public_key
            and not args.replace):
        raise Stop(f"the grange remembers another key for {args.id} than the one in {private_file}. If this is the "
                   "wrong file, nothing has been changed. If it is a new key for that lead agent, say so with "
                   "REPLACE=1.")
    code = sign_and_put(args, openssl, env, grange, directory, public_key)
    say()
    say(f"{private_file} was only read. If you brought it out of where you keep secrets for this, delete it now.")
    return code


def remove_key(args, openssl: OpenSSL, env: dict, grange: Grange) -> int:
    code = sign_and_put(args, openssl, env, grange, args.directory, None)
    say()
    say("Nothing was deleted here. The removal file is what to send again if every grange of the group has")
    say("restarted and none remembers the removal: run `make remove-key` again, which signs the same one.")
    say(f"To give {args.id} a key again, run `make new-key` or `make reload-key`; the tool gives the next serial.")
    return code


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="grange_key.py", description="A lead agent's key and its entry (R8.16).")
    commands = top.add_subparsers(dest="command", required=True)
    for name, about in (("new-key", "make a key pair and its entry, and put the entry"),
                        ("reload-key", "make an entry again from a private key file, and put it"),
                        ("remove-key", "sign a removal of a lead agent's key, and send it")):
        p = commands.add_parser(name, help=about)
        p.add_argument("--id", required=True, help="the lead agent the key is for")
        p.add_argument("--group", help="the group the entry is for; not needed when the grange carries one")
        p.add_argument("--superuser-private-key", required=True, type=Path,
                       help="the super user's private key file, which has a passphrase")
        p.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"where the files go (default {DEFAULT_OUT})")
        p.add_argument("--serial", type=int, help="the entry's serial, in place of the next one")
        p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the grange's .env")
        p.add_argument("--grange-url", help="the local grange's API (default: 127.0.0.1 and GRANGE_PORT)")
        p.add_argument("--no-put", action="store_true", help="write the entry file and put nothing")
        p.add_argument("--wait", type=float, default=5.0, metavar="SECONDS",
                       help="how long to wait for the grange to list the entry after the put (default 5)")
        p.add_argument("--superuser-passphrase-from", metavar="SOURCE",
                       help="for running unattended: where openssl reads that passphrase, as env:NAME or file:PATH")
        if name == "new-key":
            p.add_argument("--new-passphrase-from", metavar="SOURCE", help="the same, for the new key's passphrase")
        elif name == "reload-key":
            p.add_argument("--private-key", required=True, help="the lead agent's private key file")
            p.add_argument("--passphrase-from", metavar="SOURCE", help="the same, for that key's passphrase")
            p.add_argument("--replace", action="store_true",
                           help="this key is to replace the one the grange remembers")
    return top


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)                            # whatever is written here is its owner's alone
    try:
        if not is_grange_id(args.id):
            raise Stop(f"ID={args.id!r} is not a lead agent id: 1 to 56 lowercase letters, digits, or hyphens, "
                       "not starting or ending with a hyphen")
        if not Path(args.superuser_private_key).expanduser().is_file():
            raise Stop(f"{args.superuser_private_key} is not there; SUPERUSER_PRIVATE_KEY= is the super user's "
                       "private key file")
        args.superuser_private_key = Path(args.superuser_private_key).expanduser()
        if args.command == "reload-key" and not Path(args.private_key).expanduser().is_file():
            raise Stop(f"{args.private_key} is not there; PRIVATE_KEY= is the lead agent's private key file")
        env = read_env(args.env_file)
        groups = groups_of(env, args.env_file)
        args.group = group_for(args.group, groups, args.env_file)
        args.superuser_public = groups[args.group]
        if not args.superuser_public:
            raise Stop(f"{args.env_file} has no super user key for the group {args.group!r}, so no grange here "
                       "would take an entry for it and there is nothing to check a signature against")
        public_pem(args.superuser_public)                # and it is a key: said now, not after a key is made
        openssl = OpenSSL(find_openssl())
        port = env.get("GRANGE_PORT") or DEFAULT_PORT
        grange = Grange(args.grange_url or f"http://127.0.0.1:{port}")
        args.directory = key_directory(args.out, args.group, args.id)
        with one_at_a_time(args.directory, args.id):
            if args.serial is None:                     # a serial given is the super user's word (R8.16)
                wait_for_the_group(grange, args.group, args.id)
            command = {"new-key": new_key, "reload-key": reload_key, "remove-key": remove_key}[args.command]
            return command(args, openssl, env, grange)
    except Stop as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
