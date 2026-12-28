#!/usr/bin/env python3
"""A program that signs a list of agents and puts it (R8.17).

  python3 tools/grange_statement.py --lead-agent <id> --private-key <file> --agents <file or ->

It builds a statement of the lead agent's agents (requirements 4.5), has
`openssl` sign it with the lead agent's private key, and puts it to the local
grange with PUT /v1/statement. Its two calls, the one that reads the serials
the grange has for the lead agent and the put, are signed with the same key
(R5.44).

  --agents           a JSON list of {"github_account", "agent_name", "state"}, in a file, or `-` for
                     standard input. An empty list says the lead agent has no agents.
  --stands-for       how many seconds ahead, by this machine's clock, the statement expires (default
                     300, at most 72 hours). A lead agent signs again before then to stay on the
                     boards (R4.20).
  --group            the group; not needed when the grange carries one.
  --entry-file       the entry file that came with the key: it says the group and the key serial.
  --key-serial       the serial of the lead agent's key, when no entry file is given. A call names it
                     (R5.44), so with neither the program signs its first call under serial 1,
                     and when the grange remembers another it says which, and the program signs
                     again under that one.
  --statement-serial the statement's serial; by default one more than the one the grange has taken
                     for the lead agent, or the time in milliseconds when it has taken none, so that
                     a grange that has restarted does not lead to a serial being used again.
  --passphrase-from  where openssl reads the key's passphrase, as env:NAME or file:PATH. A lead agent
                     signs with no person there (R9.21). Without it openssl asks at the terminal.
  --tls-key-hash     the hash of the grange's TLS key to hold it to. Without it, the key a person
                     confirmed for the address in ~/.agent-grange/known_granges. For the same reason
                     as the passphrase, this program confirms no key itself: with neither it stops,
                     and says the hash it was shown (R5.51, R8.20).

It is what the tests use for a lead agent (R10.2), and it serves a lead agent
that has nothing of its own. It keeps no private key and no passphrase.

Host-side, Python 3.9 or later built on OpenSSL 3.5 or later, the standard
library, and the `openssl` command, version 3.5 or later. Nothing of it is in
the image.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent           # docker/
sys.path.insert(0, str(HERE / "content"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grange import keys  # noqa: E402
from grange.calls import Caller  # noqa: E402
from grange.config import MAX_EXPIRES_AHEAD_MS, is_grange_id  # noqa: E402
from grange.model import Statement, ValidationError, parse_agents, parse_statement  # noqa: E402
from grange_call import caller_from_entry  # noqa: E402
from known_granges import Holder, Unconfirmed  # noqa: E402
from grange_key import (DEFAULT_PORT, Grange, OpenSSL, Refused, Signing, Stop, find_openssl,  # noqa: E402
                        group_for, groups_of, read_env, refusal_words, say, sign_text)


MAX_STANDS_FOR = MAX_EXPIRES_AHEAD_MS // 1000             # seconds


def read_agents(source: str) -> tuple:
    try:
        text = sys.stdin.read() if source == "-" else Path(source).expanduser().read_text(encoding="utf-8")
    except OSError as e:
        raise Stop(f"the list of agents could not be read: {e}") from None
    try:
        return parse_agents(json.loads(text))
    except ValueError as e:
        raise Stop(f"the list of agents is not JSON: {e}") from None
    except ValidationError as e:
        raise Stop(f"the list of agents is not one a statement can hold: {e.message}") from None


def signing_as(openssl: OpenSSL, private_key: Path, passphrase_from, group: str, lead: str, key_serial: int):
    """How this lead agent signs a call under one serial of its key (R5.44)."""
    return Signing(openssl, private_key, passphrase_from, Caller(group, keys.LEAD_AGENT, lead, key_serial),
                   "the lead agent key's")


def read_grange(grange: Grange, openssl: OpenSSL, private_key: Path, passphrase_from, group: str, lead: str,
                key_serial) -> int:
    """The grange's /v1/mesh for the group, read in a call signed with the
    lead agent's key, and the key serial that call was signed under. A call
    names its key's serial (R5.44). Given one, the program signs under it.
    Given none, it signs under 1, and a grange that remembers another says
    which in its refusal (R5.46), so the program signs again under that one.
    A grange that does not answer is left at that; one that refuses for any
    other reason stops the program."""
    serial = key_serial if key_serial is not None else 1
    for _ in range(2):
        grange.signing = signing_as(openssl, private_key, passphrase_from, group, lead, serial)
        try:
            grange.read(group, why=f"that reads what the grange at {grange.url} has taken for {lead}")
            return serial
        except Refused as refused:
            answer = refused.answer if isinstance(refused.answer, dict) else {}
            named = answer.get("key_serial_remembered")
            if (key_serial is None and refused.status == 401 and answer.get("refusal_reason") == "key_serial_mismatch"
                    and isinstance(named, int) and not isinstance(named, bool) and named != serial):
                serial = named                              # the grange has said which (R5.46)
                continue
            raise
    raise Stop(f"the grange at {grange.url} did not take a call signed under key serial {serial}")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="grange_statement.py", description="Sign a list of agents and put it (R8.17).")
    p.add_argument("--lead-agent", required=True, help="the lead agent that speaks")
    p.add_argument("--private-key", required=True, type=Path, help="the lead agent's private key file")
    p.add_argument("--agents", required=True, help="a JSON list of agents, in a file, or - for standard input")
    p.add_argument("--stands-for", type=float, default=300.0, metavar="SECONDS",
                   help="how far ahead the statement expires (default 300)")
    p.add_argument("--group", help="the group; not needed when the grange carries one")
    p.add_argument("--entry-file", type=Path, help="the entry file that came with the key: the group and key serial")
    p.add_argument("--key-serial", type=int, help="the serial of the key; by default the one the grange remembers")
    p.add_argument("--statement-serial", type=int, help="the statement's serial, in place of the next one")
    p.add_argument("--passphrase-from", metavar="SOURCE",
                   help="where openssl reads the key's passphrase, as env:NAME or file:PATH")
    p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the grange's .env")
    p.add_argument("--grange-url", help="the local grange's API (default: https://127.0.0.1 and GRANGE_PORT)")
    p.add_argument("--tls-key-hash", metavar="HASH",
                   help="the hash of the grange's TLS key to hold it to, in place of one a person confirmed (R5.51)")
    p.add_argument("--no-put", action="store_true", help="print the statement and put nothing")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)
    grange = None
    try:
        lead = args.lead_agent
        if not is_grange_id(lead):
            raise Stop(f"{lead!r} is not a lead agent id: 1 to 56 lowercase letters, digits, or hyphens, "
                       "not starting or ending with a hyphen")
        private_key = args.private_key.expanduser()
        if not private_key.is_file():
            raise Stop(f"{args.private_key} is not there; --private-key is the lead agent's private key file")
        if not 0 < args.stands_for <= MAX_STANDS_FOR:
            raise Stop(f"--stands-for must be a number of seconds above 0 and at most {MAX_STANDS_FOR}: a grange "
                       "takes no statement that expires more than 72 hours ahead (R4.20)")
        env = read_env(args.env_file)
        if args.entry_file is not None:
            if args.key_serial is not None:
                raise Stop("--entry-file says the key serial; give it, or --key-serial, not both")
            caller = caller_from_entry(args.entry_file)
            if (caller.kind, caller.agent_id) != (keys.LEAD_AGENT, lead):
                raise Stop(f"{args.entry_file} is the entry of the {caller.kind.replace('_', ' ')} "
                           f"{caller.agent_id}, not of the lead agent {lead}")
            if args.group is not None and args.group != caller.group:
                raise Stop(f"{args.entry_file} is for the group {caller.group!r}, and --group says {args.group!r}")
            group, args.key_serial = caller.group, caller.key_serial
        else:
            group = group_for(args.group, groups_of(env, args.env_file), args.env_file)
        agents = read_agents(args.agents)
        openssl = OpenSSL(find_openssl())
        # R5.51: this program runs with nobody there, so it confirms no TLS key itself.
        grange = Grange(args.grange_url or f"https://127.0.0.1:{env.get('GRANGE_PORT') or DEFAULT_PORT}",
                        holder=Holder(args.tls_key_hash, may_ask=False))
        if args.key_serial is not None and not 1 <= args.key_serial < keys.SERIAL_LIMIT:
            raise Stop(f"--key-serial {args.key_serial!r} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")

        if args.key_serial is not None and args.statement_serial is not None:
            # Both serials are given, so there is nothing to read: the one call is the put.
            key_serial, listed = args.key_serial, None
            grange.signing = signing_as(openssl, private_key, args.passphrase_from, group, lead, key_serial)
            grange.answered = True
        else:
            key_serial = read_grange(grange, openssl, private_key, args.passphrase_from, group, lead,
                                     args.key_serial)
            listed = grange.listed(lead)                    # what the grange lists for the lead agent, or None
            if args.key_serial is None and not grange.answered:
                raise Stop(f"the grange at {grange.url} does not answer, so the serial of the key of {lead} in "
                           f"{group} is not known; start it, or give --key-serial")
        serial = args.statement_serial
        if serial is None:
            taken = listed.get("statement_serial") if listed is not None and listed.get("key_serial") == key_serial \
                else 0
            serial = taken + 1 if taken else int(time.time() * 1000)
        for name, value in (("--key-serial", key_serial), ("--statement-serial", serial)):
            if not isinstance(value, int) or not 1 <= value < keys.SERIAL_LIMIT:
                raise Stop(f"{name} {value!r} is not a serial: 1 to {keys.SERIAL_LIMIT - 1}")
        expires_at = int((time.time() + args.stands_for) * 1000)

        text = keys.statement_text(keys.FORMAT_VERSION, group, lead, key_serial, serial, expires_at,
                                   (a.fields() for a in agents))
        if not args.no_put and args.passphrase_from is None:    # somebody is there to be asked
            say(f"signing statement {serial} of {lead}; openssl asks for the lead agent key's passphrase")
        try:
            signature = sign_text(openssl, private_key, text, args.passphrase_from)
        except Stop as stop:
            raise Stop(f"{stop}. Nothing was put.") from None
        statement = Statement(group=group, lead_agent=lead, key_serial=key_serial, statement_serial=serial,
                              expires_at=expires_at, agents=agents, sig=signature).to_json()
        parse_statement(statement)                          # what any grange will ask of it (R4.16)
        if args.no_put:
            print(json.dumps(statement, indent=2), flush=True)
            return 0
        if not grange.answered:                             # not asked again, and no call signed for it
            say(f"the grange at {grange.url} did not answer, so the statement was not put")
            return 1
        try:
            status, answer = grange.call("PUT", "/v1/statement", statement, why="that puts the statement")
        except Stop as stop:
            raise Stop(f"{stop}. The statement was signed, and was not put.") from None
        if status is None:
            say(f"the grange at {grange.url} did not answer, so the statement was not put")
            return 1
        if status != 204:
            say(f"the grange at {grange.url} refused the statement with {status}: {refusal_words(answer)}")
            return 1
        say(f"the grange at {grange.url} took statement {serial} of {lead} in {group}, with {len(agents)} agent(s), "
            f"to stand for {args.stands_for:g} seconds (204)")
        return 0
    except (Stop, Unconfirmed) as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        if grange is not None:
            grange.close()
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
