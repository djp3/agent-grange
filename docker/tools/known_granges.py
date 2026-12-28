"""The TLS keys the tools confirmed (R5.52, R8.20).

Every connection to a grange's port is encrypted, and the grange proves it
holds a TLS key of its own (R5.50, R5.51). A tool holds each address it calls
to one such key, as `ssh` holds a host to its key: the first time, a person
compares the hash the grange shows with the one its user sent, or, for the
machine's own grange, the one `make up` printed, and confirms it; from then on
the tool asks nobody, and refuses any other key at that address.

What was confirmed is kept in one file, `~/.agent-grange/known_granges`, one
line for each address: the address as a tool was given it, and the key's
hash. Only its owner may read or write it, since whoever can write it can
point the tools at another key. A person removes a line to tell the tools
that a grange's key is new.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

from grange import keys


class Unconfirmed(Exception):
    """The tool cannot hold the grange to a key it may send to; nothing was sent."""


def known_file() -> Path:
    return Path.home() / ".agent-grange" / "known_granges"


def address_of(url: str) -> tuple:
    """(host, port, the address as the tools write it) of a grange's URL."""
    parts = urlsplit(url)
    if parts.scheme == "http":
        raise Unconfirmed(f"{url} is plain HTTP; a grange's port speaks HTTPS since release 1.5.0 (R3.15), "
                          f"so give https://{parts.netloc}")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "https" or not parts.hostname or port is None or parts.path not in ("", "/") \
            or parts.query or parts.fragment or parts.username or parts.password:
        raise Unconfirmed(f"{url!r} is not a grange's address: https://, a host, and a port, such as "
                          "https://127.0.0.1:7788")
    host = parts.hostname
    return host, port, (f"[{host}]" if ":" in host else host) + f":{port}"


def _check_owned(path: Path, what: str, mask: int) -> None:
    status = path.stat()
    if status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) & mask:
        raise Unconfirmed(f"{path} is {what} others than its owner can change, so a key confirmed in it may be "
                          f"anyone's; the tools stop, as ssh does. `chmod {'600' if mask == 0o077 else '700'} "
                          f"{path}` if it is yours (R8.20)")


def read_known(path: Path) -> dict:
    """address -> the hash confirmed for it. A file others may read or
    write, or a line that is not an address and a hash, stops the tool."""
    try:
        if not path.exists():
            return {}
        _check_owned(path.parent, "a directory", 0o022)
        _check_owned(path, "a file", 0o077)
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:           # not a silent grange, which an OSError would pass for
        raise Unconfirmed(f"{path}, which holds the TLS keys confirmed, could not be read: {e}. "
                          f"Nothing was sent (R8.20)") from None
    known = {}
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if len(words) != 2 or not keys.is_key_hash(words[1]):
            raise Unconfirmed(f"line {number} of {path} is not an address and a hash, such as "
                              "`127.0.0.1:7788 sha256:<64 hexadecimal digits>`")
        known[words[0]] = words[1]
    return known


def remember(path: Path, address: str, hashed: str) -> None:
    """One more line, in a file and a directory only their owner can open."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _check_owned(path.parent, "a directory", 0o022)
        ended = True                                    # a line added by hand may have no line break after it
        if path.exists():
            _check_owned(path, "a file", 0o077)
            ended = path.read_bytes()[-1:] in (b"", b"\n")
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as out:
            out.write(f"{'' if ended else chr(10)}{address} {hashed}\n")
    except OSError as e:
        raise Unconfirmed(f"the TLS key confirmed for {address} could not be kept in {path}: {e}. Nothing was sent. "
                          f"Mend that and run this again, or give --tls-key-hash {hashed} (R8.20)") from None


def changed(address: str, shown: str, confirmed: str, path: Path) -> Unconfirmed:
    return Unconfirmed(
        f"the grange at {address} shows the TLS key {shown}, and the key confirmed for that address in {path} is "
        f"{confirmed}. Either the grange has a new key or something else answers there, and this tool cannot tell "
        f"which, so nothing was sent. If the grange's user says its key is new, remove the line for {address} from "
        f"{path} and run this again (R5.52)")


class Holder:
    """How a tool holds a grange to a TLS key (R5.52). With `given`, to that
    hash and no other, and nothing is kept. Otherwise to the one confirmed for
    the address in the file of R8.20; with none there, a person at the
    terminal is asked when `may_ask`, and the program of R8.17, which runs
    with nobody there, stops and says how to confirm the key."""

    def __init__(self, given: Optional[str] = None, may_ask: bool = True, path: Optional[Path] = None):
        if given is not None and not keys.is_key_hash(given):
            raise Unconfirmed(f"--tls-key-hash {given!r} is not a key's hash: sha256: and 64 hexadecimal digits")
        self.given, self.may_ask, self._path = given, may_ask, path

    @property
    def path(self) -> Path:
        return self._path if self._path is not None else known_file()

    def check_for(self, address: str) -> Callable[[str], None]:
        """The check of a connection a call is about to go out on. It asks
        nobody: the grange closes a connection that sends nothing for 40
        seconds (R5.53), and a person takes longer than that to compare two
        hashes. Grange.meet asks, before anything is signed."""
        return lambda shown: self.check(address, shown, ask=False)

    def knows(self, address: str) -> bool:
        """Whether there is a key to hold the address to, given or confirmed."""
        return self.given is not None or address in read_known(self.path)

    def check(self, address: str, shown: str, ask: bool = True) -> None:
        if self.given is not None:
            if shown != self.given:
                raise Unconfirmed(f"the grange at {address} shows the TLS key {shown}, and --tls-key-hash says "
                                  f"{self.given}; nothing was sent (R5.52)")
            return
        path = self.path
        confirmed = read_known(path).get(address)
        if confirmed == shown:
            return
        if confirmed is not None:
            raise changed(address, shown, confirmed, path)
        if ask and self.may_ask and sys.stdin is not None and sys.stdin.isatty():
            self.ask(address, shown, path)
            return
        how = ("run this again at a terminal to be asked, or " if self.may_ask else "")
        raise Unconfirmed(
            f"no TLS key is confirmed for the grange at {address}, and nothing was sent to it. It shows {shown}. "
            f"Compare that with the hash the grange's user sent, or, for this machine's own grange, the one "
            f"`make up` printed; then {how}add the line `{address} {shown}` to {path}, or give "
            f"--tls-key-hash {shown} (R5.52)")

    @staticmethod
    def ask(address: str, shown: str, path: Path) -> None:
        sys.stderr.write(
            f"\nThe grange at {address} shows the TLS key\n\n  {shown}\n\n"
            f"No key is confirmed for that address yet. Compare this hash with the one the grange's user sent you,\n"
            f"or, for this machine's own grange, the one `make up` printed. Only a hash that came by a way nobody\n"
            f"on the network can change is worth comparing with (R5.51).\n"
            f"Is it the same? Type yes to confirm it, anything else to stop: ")
        sys.stderr.flush()
        answer = sys.stdin.readline().strip().lower()
        if answer != "yes":
            raise Unconfirmed(f"the TLS key of the grange at {address} was not confirmed, so nothing was sent to it")
        remember(path, address, shown)
        sys.stderr.write(f"confirmed: {address} {shown}, kept in {path}\n")
        sys.stderr.flush()
