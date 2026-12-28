#!/usr/bin/env python3
"""A program that signs a call to a grange and sends it (R8.19).

  python3 tools/grange_call.py --entry-file <file> --private-key <file> GET /v1/agents
  python3 tools/grange_call.py --kind superuser --private-key <file> GET /v1/mesh

Every call to a grange's local API is signed (requirements 5.7). This program
builds the signed text of R5.45 for one call, has `openssl` sign it with a
private key, sends the call with its headers (R5.44), and prints the status
and the answer. It is how a person reads a grange from a terminal, which
`curl` alone did up to release 1.2.0, and it is a worked example for whoever
writes the signing of another program.

  METHOD PATH        the call: GET /v1/mesh, PUT /v1/statement, and so on. PATH is the request
                     target, with its query, exactly as it is sent and signed.
  --private-key      the private key file that signs.
  --entry-file       the entry file that came with the private key (R8.16). It says the group, the
                     kind of key, the id, and the key serial, which are what a call is signed
                     under, so none of the four below is needed with it.
  --kind             `lead_agent`, `read_only_agent`, or `superuser`.
  --id, --key-serial the id and the key serial of a lead agent's key or a read-only agent's. A
                     super user's call has neither.
  --group            the group the call is signed for; not needed when the entry file says it, or
                     when the local grange's `.env` names one group.
  --body             a file with the body to send, or `-` for standard input. It is sent, and
                     signed, byte for byte.
  --grange-url       the grange's API (default: https://127.0.0.1 and GRANGE_PORT of the `.env`).
  --tls-key-hash     the hash of the grange's TLS key to hold it to, for a script; without it the
                     key confirmed in ~/.agent-grange/known_granges, or, the first time, the one a
                     person confirms at the terminal (R5.52, R8.20).
  --passphrase-from  where openssl reads the key's passphrase, as env:NAME or file:PATH. Without it
                     openssl asks at the terminal.
  --no-send          print the headers of the signed call as JSON, and send nothing.

What a key may ask is the grange's to say (R5.47): a read-only agent's key
reads and pings, a lead agent's also puts its own statement, and the super
user's alone puts or removes a key entry. A grange takes a call for 60
seconds from when it was signed (R5.46).

It keeps no private key and no passphrase, and prints neither. Host-side,
Python 3.9 or later built on OpenSSL 3.5 or later, the standard library, and
the `openssl` command, version 3.5 or later. Nothing of it is in the image.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent           # docker/
sys.path.insert(0, str(HERE / "content"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grange import keys  # noqa: E402
from grange.calls import Caller  # noqa: E402
from grange.config import WAIT_MAX_SECONDS, is_grange_id  # noqa: E402
from grange.model import ValidationError, parse_key_entry  # noqa: E402
from known_granges import Holder, Unconfirmed  # noqa: E402
from grange_key import (DEFAULT_PORT, Grange, OpenSSL, Signing, Stop, find_openssl, group_for,  # noqa: E402
                        groups_of, read_env)

ID_RULE = "1 to 56 lowercase letters, digits, or hyphens, not starting or ending with a hyphen"
ANSWER_SECONDS = WAIT_MAX_SECONDS + 10                  # a long poll is held for up to 30 seconds (R5.7)
WHOSE = {keys.LEAD_AGENT: "the lead agent key's", keys.READ_ONLY_AGENT: "the read-only agent key's",
         keys.SUPERUSER: "the super user key's"}


def caller_from_entry(path: Path) -> Caller:
    """Who a key makes its holder, read from the entry file that came with
    it (R8.16): the group, the kind of key, the id, and the key serial. A
    removal is the super user's word that the key is no key any more (R4.23)."""
    try:
        entry = parse_key_entry(json.loads(path.expanduser().read_text(encoding="utf-8")), "the entry file")
    except OSError as e:
        raise Stop(f"the entry file could not be read: {e}") from None
    except ValueError as e:
        raise Stop(f"{path} is not JSON: {e}") from None
    except ValidationError as e:
        raise Stop(f"{path} is not a key entry: {e.message}") from None
    if entry.removed:
        raise Stop(f"{path} is a removal: it says that {entry.agent_id} has no key from serial {entry.key_serial} "
                   "on, so no call can be signed under it")
    return Caller(entry.group, entry.kind, entry.agent_id, entry.key_serial)


def caller_from_args(args, env_file: Path) -> Caller:
    """The same from --kind, --id, --key-serial, and --group."""
    kind = args.kind
    if kind is None:
        raise Stop("say which key signs: --entry-file <the entry file that came with the key>, or --kind with "
                   "lead_agent, read_only_agent, or superuser")
    if kind == keys.SUPERUSER:
        if args.id is not None or args.key_serial is not None:
            raise Stop("a super user's call has no --id and no --key-serial: a group has one super user (R5.44)")
        agent_id = serial = None
    else:
        agent_id, serial = args.id, args.key_serial
        if agent_id is None or serial is None:
            raise Stop(f"a call signed with a {kind.replace('_', ' ')}'s key names its --id and its --key-serial "
                       "(R5.44); the entry file that came with the key says both")
        if not is_grange_id(agent_id):
            raise Stop(f"--id {agent_id!r} is not an id: {ID_RULE}")
        if not 1 <= serial < keys.SERIAL_LIMIT:
            raise Stop(f"--key-serial {serial!r} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")
    group = args.group
    if group is None:                                   # the one group of the local grange, as its .env has it
        group = group_for(None, groups_of(read_env(env_file), env_file), env_file)
    elif not is_grange_id(group):
        raise Stop(f"--group {group!r} is not a group's name: {ID_RULE}")
    return Caller(group, kind, agent_id, serial)


def read_body(source) -> bytes:
    if source is None:
        return b""
    try:
        if source != "-":
            return Path(source).expanduser().read_bytes()
        raw = getattr(sys.stdin, "buffer", None)        # the bytes as they came, where standard input has them
        return raw.read() if raw is not None else sys.stdin.read().encode("utf-8")
    except OSError as e:
        raise Stop(f"the body could not be read: {e}") from None


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="grange_call.py", description="Sign one call to a grange and send it (R8.19).")
    p.add_argument("method", help="GET, PUT, DELETE, or POST")
    p.add_argument("path", help="the request target, with its query: /v1/mesh, /v1/agents?after=7&wait=30")
    p.add_argument("--private-key", required=True, type=Path, help="the private key file that signs")
    p.add_argument("--entry-file", type=Path, help="the entry file that came with the key: group, kind, id, serial")
    p.add_argument("--kind", choices=keys.SIGNER_KINDS, help="the kind of key, when no entry file is given")
    p.add_argument("--id", help="the lead agent id or the read-only agent id the key is for")
    p.add_argument("--key-serial", type=int, help="the serial of that key's entry")
    p.add_argument("--group", help="the group the call is signed for")
    p.add_argument("--body", help="a file with the body, or - for standard input")
    p.add_argument("--passphrase-from", metavar="SOURCE",
                   help="where openssl reads the key's passphrase, as env:NAME or file:PATH")
    p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the local grange's .env")
    p.add_argument("--grange-url", help="the grange's API (default: https://127.0.0.1 and GRANGE_PORT)")
    p.add_argument("--tls-key-hash", metavar="HASH",
                   help="the hash of the grange's TLS key to hold it to, in place of the one confirmed (R5.52)")
    p.add_argument("--no-send", action="store_true", help="print the signed call's headers as JSON and send nothing")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)
    try:
        private_key = args.private_key.expanduser()
        if not private_key.is_file():
            raise Stop(f"{args.private_key} is not there; --private-key is the private key file that signs")
        method = args.method.upper()
        if re.fullmatch(r"/[!-~]*", args.path) is None or "#" in args.path:     # it is signed as it is sent (R5.45)
            raise Stop(f"{args.path!r} is not a request target: it starts with /, and has printable ASCII characters "
                       "alone, with no space and no #; write any other character as %XX")
        if args.entry_file is not None:
            if args.kind is not None or args.id is not None or args.key_serial is not None:
                raise Stop("--entry-file says the kind, the id, and the key serial; give it, or the three, not both")
            caller = caller_from_entry(args.entry_file)
            if args.group is not None and args.group != caller.group:
                raise Stop(f"{args.entry_file} is for the group {caller.group!r}, and --group says {args.group!r}; "
                           "a key is signed into one group and calls for no other (R5.47)")
        else:
            caller = caller_from_args(args, args.env_file)
        body = read_body(args.body)
        url = args.grange_url
        if url is None and not args.no_send:
            url = f"https://127.0.0.1:{read_env(args.env_file).get('GRANGE_PORT') or DEFAULT_PORT}"
        grange = None if args.no_send else Grange(url, holder=Holder(args.tls_key_hash))
        signing = Signing(OpenSSL(find_openssl()), private_key, args.passphrase_from, caller, WHOSE[caller.kind])
        if grange is not None:
            grange.meet()                               # its TLS key confirmed before the call is signed (R5.52)
        headers = signing.headers(method, args.path, body, why=None if args.no_send else f"{method} {args.path}")
        if args.no_send:
            print(json.dumps(headers, indent=2), flush=True)
            return 0
        try:
            status, answer = grange.send(method, args.path, body if args.body is not None else None, headers,
                                         timeout=ANSWER_SECONDS)
        finally:
            grange.close()
        if status is None:
            print(f"the grange at {url} did not answer", flush=True)
            return 1
        print(status, flush=True)
        if answer is not None:
            print(json.dumps(answer, indent=2), flush=True)
        return 0 if 200 <= status < 300 else 1
    except (Stop, Unconfirmed) as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
