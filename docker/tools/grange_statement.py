#!/usr/bin/env python3
"""A program that signs a list of agents and puts it (R8.17).

  python3 tools/grange_statement.py --lead-agent <id> --private-key <file> --agents <file or ->

It builds a statement of the lead agent's agents (requirements 4.5), has
`openssl` sign it with the lead agent's private key, and puts it to the local
grange with PUT /v1/statement.

  --agents           a JSON list of {"github_account", "agent_name", "state"}, in a file, or `-` for
                     standard input. An empty list says the lead agent has no agents.
  --stands-for       how many seconds ahead, by this machine's clock, the statement expires (default
                     300, at most 72 hours). A lead agent signs again before then to stay on the
                     boards (R4.20).
  --group            the group; not needed when the grange carries one.
  --key-serial       the serial of the lead agent's key; by default the one the grange remembers.
  --statement-serial the statement's serial; by default one more than the one the grange has taken
                     for the lead agent, or the time in milliseconds when it has taken none, so that
                     a grange that has restarted does not lead to a serial being used again.
  --passphrase-from  where openssl reads the key's passphrase, as env:NAME or file:PATH. A lead agent
                     signs with no person there (R9.21). Without it openssl asks at the terminal.

It is what the tests use for a lead agent (R10.2), and it serves a lead agent
that has nothing of its own. It keeps no private key and no passphrase.

Host-side, Python 3.9 or later, the standard library and the `openssl`
command, version 3.5 or later. Nothing of it is in the image.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent           # docker/
sys.path.insert(0, str(HERE / "content"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grange import keys  # noqa: E402
from grange.config import MAX_EXPIRES_AHEAD_MS, is_grange_id  # noqa: E402
from grange.model import Statement, ValidationError, parse_agents, parse_statement  # noqa: E402
from grange_key import (DEFAULT_PORT, Grange, OpenSSL, Stop, find_openssl, group_for, groups_of,  # noqa: E402
                        read_env, say)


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


def sign(openssl: OpenSSL, private_key: Path, text: bytes, passphrase_from) -> str:
    """The signature over `text`, in base64. The text and the signature pass
    through a directory of their own that is gone when this returns."""
    with tempfile.TemporaryDirectory(prefix="grange-statement-") as scratch:
        text_file, sig_file = Path(scratch) / "text", Path(scratch) / "sig"
        text_file.write_bytes(text)
        openssl.run("pkeyutl", "-sign", "-inkey", str(private_key), "-in", str(text_file), "-out", str(sig_file),
                    passphrase_from=passphrase_from)
        return base64.b64encode(sig_file.read_bytes()).decode("ascii")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="grange_statement.py", description="Sign a list of agents and put it (R8.17).")
    p.add_argument("--lead-agent", required=True, help="the lead agent that speaks")
    p.add_argument("--private-key", required=True, type=Path, help="the lead agent's private key file")
    p.add_argument("--agents", required=True, help="a JSON list of agents, in a file, or - for standard input")
    p.add_argument("--stands-for", type=float, default=300.0, metavar="SECONDS",
                   help="how far ahead the statement expires (default 300)")
    p.add_argument("--group", help="the group; not needed when the grange carries one")
    p.add_argument("--key-serial", type=int, help="the serial of the key; by default the one the grange remembers")
    p.add_argument("--statement-serial", type=int, help="the statement's serial, in place of the next one")
    p.add_argument("--passphrase-from", metavar="SOURCE",
                   help="where openssl reads the key's passphrase, as env:NAME or file:PATH")
    p.add_argument("--env-file", type=Path, default=HERE / ".env", help="the grange's .env")
    p.add_argument("--grange-url", help="the local grange's API (default: 127.0.0.1 and GRANGE_PORT)")
    p.add_argument("--no-put", action="store_true", help="print the statement and put nothing")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    before = os.umask(0o077)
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
        group = group_for(args.group, groups_of(env, args.env_file), args.env_file)
        agents = read_agents(args.agents)
        openssl = OpenSSL(find_openssl())
        grange = Grange(args.grange_url or f"http://127.0.0.1:{env.get('GRANGE_PORT') or DEFAULT_PORT}")

        listed = grange.remembered(group, lead)             # what the grange lists for the lead agent, or None
        key_serial = args.key_serial
        if key_serial is None:
            if listed is None:
                raise Stop(f"the grange at {grange.url} remembers no key entry for {lead} in {group}, or does not "
                           "answer; put the entry first, or give --key-serial")
            key_serial = listed["key_serial"]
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
        try:
            signature = sign(openssl, private_key, text, args.passphrase_from)
        except Stop as stop:
            raise Stop(f"{stop}. Nothing was put.") from None
        statement = Statement(group=group, lead_agent=lead, key_serial=key_serial, statement_serial=serial,
                              expires_at=expires_at, agents=agents, sig=signature).to_json()
        parse_statement(statement)                          # what any grange will ask of it (R4.16)
        if args.no_put:
            print(json.dumps(statement, indent=2), flush=True)
            return 0
        status, answer = grange.put_statement(statement)
        if status is None:
            say(f"the grange at {grange.url} did not answer, so the statement was not put")
            return 1
        if status != 204:
            why = answer.get("error") if isinstance(answer, dict) else None
            say(f"the grange at {grange.url} refused the statement with {status}: {why or 'no reason given'}")
            return 1
        say(f"the grange at {grange.url} took statement {serial} of {lead} in {group}, with {len(agents)} agent(s), "
            f"to stand for {args.stands_for:g} seconds (204)")
        return 0
    except Stop as stop:
        print(f"stopped: {stop}", file=sys.stderr, flush=True)
        return 1
    finally:
        os.umask(before)


if __name__ == "__main__":
    sys.exit(main())
