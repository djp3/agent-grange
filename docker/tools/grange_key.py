#!/usr/bin/env python3
"""The super user's tool (R8.16): a lead agent's key or a read-only agent's,
and the entry that carries it.

  make new-key ID=<id> SUPERUSER_PRIVATE_KEY=<file>
      makes an ML-DSA-44 key pair for the lead agent, signs an entry for it,
      and puts the entry to the local grange

  make reload-key ID=<id> PRIVATE_KEY=<file> SUPERUSER_PRIVATE_KEY=<file>
      makes an entry again from a private key that already exists, and puts it

  make remove-key ID=<id> SUPERUSER_PRIVATE_KEY=<file>
      signs a removal of the key (R4.23): an entry with no key and the next
      serial, sent to the local grange with DELETE /v1/key. It makes no key,
      reads none of the agent's, and deletes nothing

READ_ONLY=1 says that ID is a read-only agent's (R4.24): a program that reads
a grange and puts nothing on a board. The key is the same kind of key; the
entry says which kind it is for. GROUP=<name> says which group the entry is
for; it may be left out when the local grange carries one group. Gossip takes
the entry from the local grange to every grange of the group (R5.30).

Every call to a grange is signed (R5.44), and the tool signs its two with the
super user's key: one that reads what the local grange remembers, and one that
puts what was made. With the entry itself that is three signatures in a run.

Every private key file has a passphrase. `openssl` reads and writes those
files and asks for the passphrases at the terminal; this program never sees a
passphrase or the inside of a private key, keeps neither, and prints neither.
It talks to no password manager: getting a new private key and its entry file
to the agent's user, and deleting the key here, is for the super user to do.

The local grange's port is encrypted (R3.15). The first time the tool
reaches it, it asks the super user at the terminal to confirm the grange's TLS
key, and keeps it in ~/.agent-grange/known_granges (R5.52, R8.20).

Host-side, Python 3.9 or later built on OpenSSL 3.5 or later, the standard
library, and the `openssl` command, version 3.5 or later (R8.8). Nothing of it
is in the image.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent.parent           # docker/
REPO = HERE.parent
sys.path.insert(0, str(HERE / "content"))
from grange import calls, keys, tls  # noqa: E402
from grange.calls import Caller  # noqa: E402
from grange.config import SIGNED_AT_WINDOW_MS, ConfigError, is_grange_id, parse_groups  # noqa: E402
from grange.model import KeyEntry, ValidationError, parse_key_entry  # noqa: E402
from known_granges import Holder, Unconfirmed, address_of  # noqa: E402

DEFAULT_OUT = Path("~/agent-grange-keys")
DEFAULT_PORT = 7788
OPENSSL_NEEDED = (3, 5)
# R8.16: what the local grange remembers counts when it has heard from the rest of the group this lately,
# and the tool waits this long for that before it stops.
HEARD_SECONDS = 30.0
GROUP_WAIT_SECONDS = 15.0
GROUP_POLL_SECONDS = 0.5
# R5.46: a grange takes a call for 60 seconds from when it was signed. A passphrase typed slowly uses
# that time up, so a call whose signing took longer than this is signed again before it is sent. What
# is left covers the wait above, in which one signed call is sent again, and clocks that differ.
SIGNING_SECONDS = 30.0
SIGNING_TRIES = 3
KIND_WORDS = {keys.LEAD_AGENT: "lead agent", keys.READ_ONLY_AGENT: "read-only agent"}
# What stands before the 1312 bytes of an ML-DSA-44 public key in the form `openssl` writes it.
SPKI_HEAD = bytes.fromhex("30820532300b06096086480165030403110382052100")


class Stop(Exception):
    """A reason to stop, said in one or two lines. Nothing is put after one."""


class Refused(Stop):
    """A grange refused a call the tool cannot go on without. `status` and
    `answer` are what it answered, for a program that reads the code (R5.42)."""

    def __init__(self, message: str, status: int, answer):
        super().__init__(message)
        self.status, self.answer = status, answer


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


def sign_text(openssl: OpenSSL, private_key: Path, text: bytes, passphrase_from: Optional[str]) -> str:
    """The signature of `private_key` over `text`, in base64. The text and
    the signature pass through a directory of their own that is gone when
    this returns."""
    with tempfile.TemporaryDirectory(prefix="grange-sign-") as scratch:
        text_file, sig_file = Path(scratch) / "text", Path(scratch) / "sig"
        text_file.write_bytes(text)
        openssl.run("pkeyutl", "-sign", "-inkey", str(private_key), "-in", str(text_file), "-out", str(sig_file),
                    passphrase_from=passphrase_from)
        return base64.b64encode(sig_file.read_bytes()).decode("ascii")


class Signing:
    """How a tool signs its calls to a grange (R5.44, R5.45): with which
    private key, and as which caller. `whose` names the key for the line
    printed before openssl asks for its passphrase."""

    def __init__(self, openssl: OpenSSL, private_key: Path, passphrase_from: Optional[str], caller: Caller,
                 whose: str):
        self.openssl, self.private_key, self.passphrase_from = openssl, private_key, passphrase_from
        self.caller, self.whose = caller, whose

    def headers(self, method: str, target: str, body: bytes = b"", why: Optional[str] = "") -> dict:
        """The six headers of one call, or the four of a super user's, signed
        now over what is about to be sent. The time of signing is read before
        openssl asks for the passphrase, so a passphrase that took too long is
        asked for again and the call signed afresh. `why` says what the call
        is for in the line printed before openssl asks, so that a person at
        the terminal knows what each prompt is for; nothing is printed when
        openssl is told where to read the passphrase, or when `why` is None."""
        caller = self.caller
        for _ in range(SIGNING_TRIES):
            signed_at = int(time.time() * 1000)
            text = keys.call_text(caller.group, caller.kind, caller.agent_id, caller.key_serial, signed_at, method,
                                  target, body)
            if why is not None and self.passphrase_from is None:
                say(f"signing the call {why or method + ' ' + target}; openssl asks for {self.whose} passphrase")
            signature = sign_text(self.openssl, self.private_key, text, self.passphrase_from)
            took = time.time() - signed_at / 1000
            if took <= SIGNING_SECONDS:
                out = {calls.GROUP_HEADER: caller.group, calls.KIND_HEADER: caller.kind}
                if caller.kind != keys.SUPERUSER:
                    out[calls.ID_HEADER] = caller.agent_id
                    out[calls.SERIAL_HEADER] = str(caller.key_serial)
                out[calls.SIGNED_AT_HEADER] = str(signed_at)
                out[calls.SIGNATURE_HEADER] = signature
                return out
            print(f"that took {took:.0f} seconds, and a grange takes a call for {SIGNED_AT_WINDOW_MS // 1000} "
                  "seconds from when it is signed; signing it again", file=sys.stderr, flush=True)
        raise Stop(f"the call could not be signed within {SIGNING_SECONDS:g} seconds of being written, in "
                   f"{SIGNING_TRIES} tries. Nothing was sent.")


def refusal_words(answer) -> str:
    """Why a grange refused, in its own words, with its code when it gave one (R5.42)."""
    if not isinstance(answer, dict):
        return "no reason given"
    words = answer.get("error") or answer.get("summary") or "no reason given"
    code = answer.get("refusal_reason")
    return f"{words} ({code})" if code else words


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

class Known:
    """What is known of one entry of an agent: its serial, and the hash of
    its key as /v1/mesh writes it (R5.20), which is None for a removal."""

    def __init__(self, key_serial: int, key_hash: Optional[str]):
        self.key_serial, self.key_hash = key_serial, key_hash

    @property
    def removed(self) -> bool:
        return self.key_hash is None

    @classmethod
    def of(cls, entry: KeyEntry) -> "Known":
        return cls(entry.key_serial, entry.public_key_hash())


class Grange:
    """A grange's local API, as far as the tools need it. Every call is
    signed (R5.44), with the key `signing` names, on one connection kept open
    from call to call (R5.53) and held to the grange's TLS key as `holder`
    says (R5.52)."""

    def __init__(self, url: str, signing: Optional[Signing] = None, holder: Optional[Holder] = None):
        self.url = url.rstrip("/")
        try:
            self.host, self.port, self.address = address_of(self.url)
        except Unconfirmed as e:
            raise Stop(str(e)) from None
        self.signing = signing
        self.holder = holder if holder is not None else Holder()
        self.answered = False               # whether it answered the read of read()
        self.mesh: Optional[dict] = None    # its /v1/mesh for the group, from the last read
        self._read: Optional[tuple] = None  # (target, headers) of that read, to send again
        self._connection: Optional[tls.HeldConnection] = None

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def meet(self) -> None:
        """Have the grange's TLS key confirmed when none is yet for its
        address (R5.52), before anything is signed: one connection to see the
        key, closed before a person is asked, so that however long they take
        to compare the hash neither a connection nor a signature waits on
        them. The next connection is held to the key they confirmed. A grange
        that does not answer is left for the call to find."""
        try:
            if self.holder.knows(self.address):
                return
            look = tls.HeldConnection(self.host, self.port, lambda shown: None, timeout=5)
            try:
                look.connect()
            except tls.KeyRefused as e:
                raise self._no_grange(e) from None
            except OSError as e:
                self._no_connection(e)
                return
            finally:
                look.close()
            self.holder.check(self.address, look.shown_hash)
        except Unconfirmed as e:
            raise Stop(str(e)) from None

    def _no_grange(self, e: tls.KeyRefused) -> Stop:
        return Stop(f"{e}, which every grange has (R5.51), so it is no grange; nothing was sent. Check the address, "
                    f"{self.url}")

    def _no_connection(self, e: Exception) -> None:
        """Stops the tool when a connection failed for a reason a person can
        mend. Any other failure is a grange that does not answer, and so is a
        connection taken and closed in the handshake with no word, as
        Docker's port proxy does while the grange behind it is starting or
        has stopped."""
        if isinstance(e, ssl.SSLError) and not isinstance(e, ssl.SSLEOFError):
            raise Stop(f"the grange at {self.url} did not make an encrypted connection ({e}). A grange of "
                       f"release 1.4.0 or earlier serves plain HTTP, and this tool needs one of 1.5.0 or "
                       f"later; and this Python is built on {ssl.OPENSSL_VERSION}, where OpenSSL 3.5 or "
                       f"later is needed for its key exchange (R5.50)") from None

    def send(self, method: str, target: str, data: Optional[bytes] = None, headers: Optional[dict] = None,
             timeout: float = 5):
        """(status, the JSON answered or None), or (None, None) when nothing
        answers within `timeout` seconds. A grange whose key the tool may not
        send to stops the tool."""
        sent = dict(headers or {})
        if data is not None:
            sent["Content-Type"] = "application/json"
        for attempt in (1, 2):
            kept = self._connection is not None
            if not kept:
                self._connection = tls.HeldConnection(self.host, self.port, self.holder.check_for(self.address),
                                                      timeout=timeout)
            else:                                       # a kept connection waits as long as this call may
                self._connection.timeout = timeout
                if self._connection.sock is not None:
                    self._connection.sock.settimeout(timeout)
            try:
                self._connection.request(method, target, body=data, headers=sent)
                answer = self._connection.getresponse()
                raw = answer.read()
                if answer.will_close:
                    self.close()
            except Unconfirmed as e:
                self.close()
                raise Stop(str(e)) from None
            except tls.KeyRefused as e:
                self.close()
                raise self._no_grange(e) from None
            except (OSError, http.client.HTTPException) as e:
                self.close()
                if kept and attempt == 1:
                    continue                    # the grange closed a kept connection: once more on a new one
                self._no_connection(e)
                return None, None
            try:
                return answer.status, (json.loads(raw) if raw else None)
            except ValueError:
                return answer.status, None
        return None, None

    def call(self, method: str, target: str, body=None, why: str = ""):
        """One signed call: (status, answer). `body` is JSON to send, or None."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        self.meet()
        return self.send(method, target, data, self.signing.headers(method, target, data or b"", why))

    def read(self, group: str, why: str) -> None:
        """The one read a tool makes of the grange (R8.16): /v1/mesh for the
        group, signed once. It says whether the grange has heard from the
        group, and what it remembers for every lead agent and read-only agent:
        the serial, and the hash of the key. A grange that does not answer is
        noted and not asked again. One that refuses stops the tool here."""
        target = "/v1/mesh?group=" + urllib.parse.quote(group, safe="")
        self.meet()
        try:
            self._read = (target, self.signing.headers("GET", target, b"", why))
        except Stop as stop:                            # a mistyped passphrase, most often: nothing has been done yet
            raise Stop(f"{stop}. That was the call that reads what the grange remembers, the first thing signed; "
                       "nothing was made, signed, or sent.") from None
        self.read_again()

    def read_again(self) -> None:
        """The same signed call sent again, which a grange answers for as
        long as its time of signing is within 60 seconds (R5.46)."""
        target, headers = self._read
        status, answer = self.send("GET", target, None, headers)
        if status is None:
            self.answered, self.mesh = False, None
            return
        if status != 200 or not isinstance(answer, dict):
            hint = ""
            if isinstance(answer, dict) and answer.get("refusal_reason") == "signature_invalid":
                hint = (" The private key that signed the call is not the other half of the key this grange has "
                        "for the signer.")
            raise Refused(f"the grange at {self.url} refused the call that reads what it remembers, with {status}: "
                          f"{refusal_words(answer)}.{hint} Nothing was made or signed after that.", status, answer)
        self.answered, self.mesh = True, answer

    def listed(self, agent_id: str, kind: str = keys.LEAD_AGENT) -> Optional[dict]:
        """What the grange lists for a lead agent in `lead_agents` of
        /v1/mesh, or for a read-only agent in `read_only_agents`. None when
        it remembers no entry for it, or did not answer."""
        rows = (self.mesh or {}).get(kind + "s")
        for item in rows if isinstance(rows, list) else []:
            if isinstance(item, dict) and item.get(kind) == agent_id:
                return item
        return None

    def remembered(self, agent_id: str, kind: str = keys.LEAD_AGENT) -> Optional[Known]:
        """The entry the grange remembers for an agent of one kind, as far as
        /v1/mesh shows it, or None."""
        item = self.listed(agent_id, kind)
        serial = item.get("key_serial") if item is not None else None
        if not isinstance(serial, int) or isinstance(serial, bool):
            return None
        key_hash = item.get("public_key_hash")
        return Known(serial, key_hash if isinstance(key_hash, str) else None)

    def out_of_touch(self, group: str) -> Optional[str]:
        """R8.16: why what the grange remembers of a group cannot be counted
        on yet, in words that follow "the grange at <url>", or None when it
        can. It can when the grange has had a successful exchange about the
        group in the last HEARD_SECONDS (`last_ok_age_s` in /v1/mesh), or when
        no peer it knows of may carry the group (every `carries` false, or no
        peer). None too when it does not answer: then nothing is put either,
        and the tool says so when it ends."""
        mesh = self.mesh
        if not isinstance(mesh, dict):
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


def entries_on_file(directory: Path, group: str, agent_id: str, kind: str = keys.LEAD_AGENT) -> list:
    """What is known from the entry files for this agent already in its
    directory, and from the removal files, each of which is an entry with no
    key (R4.23). An id is given to one kind (R4.24): a file there for the
    same id under the other kind stops the tool."""
    found = []
    for path in sorted([*directory.glob(f"{agent_id}-entry-*.json"), *directory.glob(f"{agent_id}-removal-*.json")]):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            signed = value.get("signed") if isinstance(value, dict) else None
            if (isinstance(signed, dict) and "lead_agent" not in signed and "read_only_agent" not in signed
                    and "grange" in signed):
                # An entry made with release 1.1.0 names its id as `grange`. Its signed text is the same.
                value = dict(value, signed={("lead_agent" if k == "grange" else k): v for k, v in signed.items()})
            entry = parse_key_entry(value)
        except (OSError, ValueError, ValidationError):
            continue
        if entry.agent_id != agent_id or entry.group != group:
            continue
        if entry.kind != kind:
            raise Stop(f"{path} is an entry for {agent_id} as a {KIND_WORDS[entry.kind]}, and this run is for a "
                       f"{KIND_WORDS[kind]}. An id is given to one kind (R4.24): choose another id, or run it "
                       f"{'without' if kind == keys.READ_ONLY_AGENT else 'with'} READ_ONLY=1.")
        found.append(Known.of(entry))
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
        grange.read_again()                             # the same signed call, sent again (R5.46)
        why = grange.out_of_touch(group)
        if why is None:
            say("it has heard from the group; going on")
            return
    raise Stop(f"the grange at {grange.url} {why}, so it may not know the newest entry for {lead}, and a serial "
               f"worked out from it could be one the other granges of {group!r} already hold, which they would "
               "pass over. Nothing was made or signed. Run it again once the grange is back in touch with the "
               f"group (`last_ok_age_s` under `gossip` in /v1/mesh), or give SERIAL=, higher than any serial "
               f"{lead} has had.")


NO_ENTRY_HAS_IT = ""                                    # the hash of a key that is in no entry yet: a new key's


def key_hash_of(public_key: Optional[str]) -> Optional[str]:
    """The hash /v1/mesh would show for a key (R5.20), and None for no key, which is a removal."""
    return None if public_key is None else keys.key_hash(public_key)


def serial_for(given: Optional[int], grange: Grange, directory: Path, group: str, agent_id: str, kind: str,
               key_hash: Optional[str]) -> int:
    """R8.16: the one given. Otherwise the serial of the newest entry there
    is for the agent, in what the local grange remembers and in the entry
    and removal files, when that entry has the key being signed: an entry made
    again for a key that has not changed keeps its serial, since a lead agent
    names its key's serial in every statement (R4.17) and every caller in
    every call (R5.44). One more when that entry has another key, which is a
    new key. 1 when there is none.

    `key_hash` is that of the key being signed, as /v1/mesh writes one, and
    None for a removal, which is an entry with no key (R4.23). So a removal
    made again keeps its serial, a removal after a key has the next one, and
    so has a key after a removal, whichever key it is. With no entry anywhere
    there is nothing whose serial a removal could follow, and the serial has
    to be given."""
    if given is not None and not 1 <= given < keys.SERIAL_LIMIT:
        raise Stop(f"SERIAL={given} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")
    other = keys.READ_ONLY_AGENT if kind == keys.LEAD_AGENT else keys.LEAD_AGENT
    if grange.listed(agent_id, other) is not None:
        raise Stop(f"the grange at {grange.url} remembers an entry for {agent_id} as a {KIND_WORDS[other]}, and "
                   f"this run is for a {KIND_WORDS[kind]}. An id is given to one kind (R4.24): choose another id.")
    found = entries_on_file(directory, group, agent_id, kind)
    remembered = grange.remembered(agent_id, kind)
    if remembered is not None:
        found.append(remembered)
    if given is not None:
        if any(e.key_serial == given and e.key_hash != key_hash for e in found):
            raise Stop(f"SERIAL={given} is the serial of another entry of {agent_id} in {group}. Two entries must "
                       "not share a serial (R4.14); leave SERIAL= out, or give one no entry has had.")
        return given
    if not found:
        if key_hash is None:
            raise Stop(f"there is no entry for {agent_id} in {group}: the grange at {grange.url} remembers none, "
                       f"and there is no entry file in {directory}. If other granges remember a key for it, say "
                       "which serial the removal is to have with SERIAL=, one higher than the key's.")
        return 1
    newest = max(found, key=lambda e: e.key_serial)
    serial = newest.key_serial if newest.key_hash == key_hash else newest.key_serial + 1
    if serial >= keys.SERIAL_LIMIT:
        raise Stop(f"{agent_id} in {group} has had serial {newest.key_serial}, the last there is; no new key can "
                   "follow it")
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
    group, superuser_public, kind = args.group, args.superuser_public, args.kind
    removal = public_key is None
    what = "removal" if removal else "entry"
    serial = serial_for(args.serial, grange, directory, group, args.id, kind, key_hash_of(public_key))
    text = (keys.removal_text(keys.FORMAT_VERSION, group, args.id, serial, kind) if removal
            else keys.signed_text(keys.FORMAT_VERSION, group, args.id, serial, public_key, kind))
    text_file, sig_file, pub_file = (directory / name for name in (".signed-text", ".signature", ".superuser-public"))
    try:
        text_file.write_bytes(text)
        pub_file.write_text(public_pem(superuser_public), encoding="ascii")
        say(f"signing {'a removal of the key of' if removal else 'an entry for'} the {KIND_WORDS[kind]} {args.id}, "
            f"serial {serial}, in group {group!r}; openssl asks for the super user key's passphrase")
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

    entry = KeyEntry(group=group, agent_id=args.id, key_serial=serial, public_key=public_key,
                     sig=signature, kind=kind).to_json()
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
    return put(grange, entry, group, args.id, serial, removal)


def put(grange: Grange, entry: dict, group: str, agent_id: str, serial: int, removal: bool = False) -> int:
    """Send what was made to the local grange, a removal with DELETE /v1/key
    (R5.43) and an entry with PUT /v1/key, in a call signed just before it is
    sent, and say what the grange answered. A 204 is the grange's word that
    it remembers what was sent (R5.30). A grange that did not answer the
    read is not asked again, and no call is signed for it (R8.16)."""
    what, again = ("removal", "remove-key") if removal else ("entry", "reload-key")
    sent = "sent" if removal else "put"
    if not grange.answered:
        say(f"the grange at {grange.url} did not answer, so the {what} was not {sent}. "
            f"Start it and run `make {again}` for {agent_id}.")
        return 1
    method = "DELETE" if removal else "PUT"
    try:
        status, answer = grange.call(method, "/v1/key", entry,
                                     why=f"that {'sends the removal' if removal else 'puts the entry'}")
    except Stop as stop:                                # a mistyped passphrase, most often: the file is written by now
        say(f"{stop}. The {what} was made and signed, and not {sent}: run `make {again}` for {agent_id}.")
        return 1
    if status is None:
        say(f"the grange at {grange.url} did not answer, so the {what} was not {sent}. "
            f"Start it and run `make {again}` for {agent_id}.")
        return 1
    if status != 204:
        say(f"the grange at {grange.url} refused the {what} with {status}: {refusal_words(answer)}")
        return 1
    if removal:
        say(f"the grange at {grange.url} took the removal (204): it remembers serial {serial} for {agent_id} in "
            f"{group}, with no key, and gossip takes the removal to the other granges of the group")
    else:
        say(f"the grange at {grange.url} took the entry (204): it remembers key serial {serial} for {agent_id} in "
            f"{group}, and gossip takes the entry to the other granges of the group")
    return 0


# ------------------------------------------------------------------ the commands

def new_key(args, openssl: OpenSSL, env: dict, grange: Grange) -> int:
    directory = args.directory
    private_file = directory / f"{args.id}-private.pem"
    public_file = directory / ".new-public"
    # A new key matches no entry there is, so whether a serial can be given is known now, before a key is made.
    serial_for(args.serial, grange, directory, args.group, args.id, args.kind, NO_ENTRY_HAS_IT)
    try:                                                # the name is taken in one step, or not at all
        os.close(os.open(private_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        raise Stop(f"{private_file} is already there, and this tool does not write over a private key. "
                   "Move it to where you keep secrets first, or use `make reload-key` to make its entry "
                   "again.") from None
    say(f"making a key pair for the {KIND_WORDS[args.kind]} {args.id}; openssl asks for a new passphrase for its "
        "private key, twice")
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
    say(f"It is the only secret here. Get it, and its passphrase, to the {KIND_WORDS[args.kind]}'s user over a")
    say("channel you trust with secrets, and delete this file or move it to where you keep secrets. The entry file")
    say("beside it goes with the key: it is no secret, and it says the group, the kind of key, the id, and the")
    say("serial that a program signs its calls under. To make the entry again later, bring the private key file")
    say("back and run `make reload-key`.")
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
    remembered = grange.remembered(args.id, args.kind)
    if (remembered is not None and not remembered.removed and remembered.key_hash != keys.key_hash(public_key)
            and not args.replace):
        raise Stop(f"the grange remembers another key for {args.id} than the one in {private_file}. If this is the "
                   f"wrong file, nothing has been changed. If it is a new key for that {KIND_WORDS[args.kind]}, "
                   "say so with REPLACE=1.")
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
    top = argparse.ArgumentParser(prog="grange_key.py",
                                  description="A lead agent's key or a read-only agent's, and its entry (R8.16).")
    commands = top.add_subparsers(dest="command", required=True)
    for name, about in (("new-key", "make a key pair and its entry, and put the entry"),
                        ("reload-key", "make an entry again from a private key file, and put it"),
                        ("remove-key", "sign a removal of a key, and send it")):
        p = commands.add_parser(name, help=about)
        p.add_argument("--id", required=True, help="the lead agent the key is for, or the read-only agent")
        p.add_argument("--read-only", action="store_true",
                       help="the id is a read-only agent's: a program that reads a grange and puts nothing (R4.24)")
        p.add_argument("--group", help="the group the entry is for; not needed when the grange carries one")
        p.add_argument("--superuser-private-key", required=True, type=Path,
                       help="the super user's private key file, which has a passphrase")
        p.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"where the files go (default {DEFAULT_OUT})")
        p.add_argument("--serial", type=int, help="the entry's serial, in place of the next one")
        p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the grange's .env")
        p.add_argument("--grange-url", help="the local grange's API (default: https://127.0.0.1 and GRANGE_PORT)")
        p.add_argument("--tls-key-hash", metavar="HASH",
                       help="the hash of the grange's TLS key to hold it to, in place of the one confirmed (R5.52)")
        p.add_argument("--no-put", action="store_true", help="write the entry file and put nothing")
        p.add_argument("--superuser-passphrase-from", metavar="SOURCE",
                       help="for running unattended: where openssl reads that passphrase, as env:NAME or file:PATH")
        if name == "new-key":
            p.add_argument("--new-passphrase-from", metavar="SOURCE", help="the same, for the new key's passphrase")
        elif name == "reload-key":
            p.add_argument("--private-key", required=True, help="the agent's private key file")
            p.add_argument("--passphrase-from", metavar="SOURCE", help="the same, for that key's passphrase")
            p.add_argument("--replace", action="store_true",
                           help="this key is to replace the one the grange remembers")
    return top


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)                            # whatever is written here is its owner's alone
    try:
        args.kind = keys.READ_ONLY_AGENT if args.read_only else keys.LEAD_AGENT
        if not is_grange_id(args.id):
            raise Stop(f"ID={args.id!r} is not a {KIND_WORDS[args.kind]} id: 1 to 56 lowercase letters, digits, or "
                       "hyphens, not starting or ending with a hyphen")
        if not Path(args.superuser_private_key).expanduser().is_file():
            raise Stop(f"{args.superuser_private_key} is not there; SUPERUSER_PRIVATE_KEY= is the super user's "
                       "private key file")
        args.superuser_private_key = Path(args.superuser_private_key).expanduser()
        if args.command == "reload-key" and not Path(args.private_key).expanduser().is_file():
            raise Stop(f"{args.private_key} is not there; PRIVATE_KEY= is the {KIND_WORDS[args.kind]}'s private "
                       "key file")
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
        # R5.47: the super user's key alone puts an entry, so it is the key the tool's calls are signed with.
        signing = Signing(openssl, args.superuser_private_key, args.superuser_passphrase_from,
                          Caller(args.group, keys.SUPERUSER), "the super user key's")
        grange = Grange(args.grange_url or f"https://127.0.0.1:{port}", signing, Holder(args.tls_key_hash))
        args.directory = key_directory(args.out, args.group, args.id)
        try:
            with one_at_a_time(args.directory, args.id):
                grange.read(args.group, why=f"that reads what the grange at {grange.url} remembers")
                if args.serial is None:                 # a serial given is the super user's word (R8.16)
                    wait_for_the_group(grange, args.group, args.id)
                command = {"new-key": new_key, "reload-key": reload_key, "remove-key": remove_key}[args.command]
                return command(args, openssl, env, grange)
        finally:
            grange.close()
    except Unconfirmed as e:
        print(f"stopped: {e}", file=sys.stderr, flush=True)
        return 1
    except Stop as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
