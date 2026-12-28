#!/usr/bin/env python3
"""Keys and lead agents for the harness drivers (R10.2, R10.3).

A harness needs super users, lead agents, key entries, and statements signed
again and again, with keys made for the run. The drivers run on the host, and
a host's `openssl` may be too old for ML-DSA-44, as CI's is. The image has the
`openssl` a grange verifies with. So the super user's tool (R8.16) and the
program that signs statements (R8.17) are run here inside a container of the
image under test, with `docker/` mounted read-only and a directory made for
the run mounted for the keys. Those containers have no network: the tools sign
and print, and the driver puts what they print, so it knows the instant of
each put.

Every call to a grange is signed (requirements 5.7), the drivers' own too. The
program that signs a call (R8.19) is run the same way and prints the headers,
and the driver sends the call with them. A grange takes a call for 60 seconds
from when it was signed and keeps no list of the calls it has seen (R5.46), and
a key signed into a group is good at every grange of it, so one signature
serves every grange and is kept here for half a minute: a driver that asks five
granges for their boards five times a second signs once.

Every key here is made for one run and removed with it. The passphrases are
made up, and are public by being in this file.

Host-side, Python 3.9 or later, standard library only (R8.8).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent           # docker/
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grange_key import public_line  # noqa: E402

IMAGE = os.environ.get("GRANGE_IMAGE") or "agent-grange:local"
PASSPHRASES = {"HARNESS_SUPERUSER": "made up for the harness's super users",
               "HARNESS_LEAD": "made up for the harness's lead agents"}
TOOLS = "/repo/docker/tools"
NOWHERE = "https://127.0.0.1:9"                         # no grange answers there; the tools are told every serial
REUSE_SECONDS = 30.0                                    # how long one signed call is sent again (R5.46 gives it 60)


class Workshop:
    """Where one run's keys are made and used."""

    def __init__(self, image: str = IMAGE):
        self.image = image
        self.dir = Path(tempfile.mkdtemp(prefix="grange-harness-"))
        self.superusers: dict = {}                      # name -> public key line
        self.signed: dict = {}                          # (who signs, method, target, body) -> (headers, when)
        self.signatures = 0                             # calls signed in this run

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def run(self, program: str, *argv: str, stdin: str = "", network: str = "none", check: bool = True,
            timeout: float = 120):
        """One program inside a container of the image, as the user who runs
        the driver, so that what it writes is that user's."""
        cmd = ["docker", "run", "--rm", "-i", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}",
               "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1"]
        for name in PASSPHRASES:
            cmd += ["-e", name]
        cmd += ["-v", f"{HERE}:/repo/docker:ro", "-v", f"{self.dir}:/keys", "--entrypoint", program, self.image, *argv]
        res = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                             env=dict(os.environ, **PASSPHRASES))
        if check and res.returncode != 0:
            said = (res.stderr.strip() or res.stdout.strip())[-600:]
            raise RuntimeError(f"{program} {' '.join(argv[:2])} failed ({res.returncode}): {said}")
        return res

    def superuser(self, name: str) -> str:
        """A super user's key pair, made as a super user makes one by hand.
        Returns the public key as a grange's configuration holds it."""
        self.run("openssl", "genpkey", "-algorithm", "ML-DSA-44", "-aes256", "-pass", "env:HARNESS_SUPERUSER",
                 "-out", f"/keys/{name}-private.pem", "-outpubkey", f"/keys/{name}-public.pem")
        self.superusers[name] = public_line((self.dir / f"{name}-public.pem").read_text(encoding="ascii"))
        return self.superusers[name]

    def write_env(self, groups: dict, name: str = "env") -> str:
        """A `.env` for the tools: group name -> the name of its super user here."""
        value = json.dumps({group: self.superusers[who] for group, who in groups.items()})
        (self.dir / name).write_text(f"GRANGE_GROUPS='{value}'\n", encoding="utf-8")
        return name

    def call_headers(self, method: str, target: str, data: bytes = b"", group: str = "default",
                     superuser: str = None, agent: "Lead" = None) -> dict:
        """The headers of a signed call (R5.44), from the program of R8.19
        run inside the image with `--no-send`. Signed with a group's super
        user's key, which may make every call (R5.47), unless `agent` is
        given: then with that lead agent's key or read-only agent's, as its
        entry file says. A super user here is named after its group unless
        another is named. One signature is kept for REUSE_SECONDS and sent
        again in that time, to any grange."""
        who = (agent.group, agent.id, agent.key_serial) if agent is not None else (group, superuser or group)
        key = (who, method, target, data)
        kept = self.signed.get(key)
        if kept is not None and time.monotonic() - kept[1] < REUSE_SECONDS:
            return kept[0]
        if agent is not None:
            directory = f"/keys/made/{agent.group}/{agent.id}"
            signer = ["--entry-file", f"{directory}/{agent.id}-entry-{agent.key_serial}.json",
                      "--private-key", f"{directory}/{agent.id}-private.pem", "--passphrase-from", "env:HARNESS_LEAD"]
        else:
            signer = ["--kind", "superuser", "--group", group, "--private-key",
                      f"/keys/{superuser or group}-private.pem", "--passphrase-from", "env:HARNESS_SUPERUSER"]
        body = ["--body", "-"] if data else []
        res = self.run("python3", f"{TOOLS}/grange_call.py", *signer, "--no-send", *body, method, target,
                       stdin=data.decode("utf-8"))
        headers = json.loads(res.stdout)
        self.signed[key] = (headers, time.monotonic())
        self.signatures += 1
        return headers

    def key_args(self, lead: str, group: str, superuser: str, env: str) -> list:
        return ["--id", lead, "--group", group, "--superuser-private-key", f"/keys/{superuser}-private.pem",
                "--superuser-passphrase-from", "env:HARNESS_SUPERUSER", "--env-file", f"/keys/{env}",
                "--out", "/keys/made"]

    def new_key(self, lead: str, group: str, superuser: str, env: str = "env", read_only: bool = False) -> dict:
        """`new-key` for a lead agent, or with `read_only` for a read-only
        agent (R4.24): a key pair and its entry, which is returned. A key the
        agent already has here is kept beside the new one under its serial,
        so `new-key` again gives the next serial."""
        directory = self.dir / "made" / group / lead
        private = directory / f"{lead}-private.pem"
        if private.is_file():
            private.rename(directory / f"{lead}-private-{self.newest(directory, lead)['signed']['key_serial']}.pem")
        kind = ["--read-only"] if read_only else []
        self.run("python3", f"{TOOLS}/grange_key.py", "new-key", *self.key_args(lead, group, superuser, env), *kind,
                 "--new-passphrase-from", "env:HARNESS_LEAD", "--no-put", "--grange-url", NOWHERE)
        return self.newest(directory, lead)

    def remove_key(self, lead: str, group: str, superuser: str, env: str = "env", read_only: bool = False) -> dict:
        """`remove-key` for a lead agent or a read-only agent: a removal of
        its key (R4.23), with the next serial, which is returned. Its key
        files stay where they are."""
        kind = ["--read-only"] if read_only else []
        self.run("python3", f"{TOOLS}/grange_key.py", "remove-key", *self.key_args(lead, group, superuser, env), *kind,
                 "--no-put", "--grange-url", NOWHERE)
        removals = [json.loads(p.read_text(encoding="utf-8"))
                    for p in (self.dir / "made" / group / lead).glob(f"{lead}-removal-*.json")]
        return max(removals, key=lambda e: e["signed"]["key_serial"])

    @staticmethod
    def newest(directory: Path, lead: str) -> dict:
        entries = [json.loads(p.read_text(encoding="utf-8")) for p in directory.glob(f"{lead}-entry-*.json")]
        return max(entries, key=lambda e: e["signed"]["key_serial"])

    def statement_args(self, lead: str, group: str, stands_for: float, env: str, signed_as: str = None) -> list:
        signer = signed_as or lead
        return ["--lead-agent", lead, "--group", group, "--agents", "-", "--stands-for", str(stands_for),
                "--private-key", f"/keys/made/{group}/{signer}/{signer}-private.pem",
                "--passphrase-from", "env:HARNESS_LEAD", "--env-file", f"/keys/{env}"]

    def statement(self, lead: str, group: str, key_serial: int, serial: int, agents: list, stands_for: float = 3600,
                  env: str = "env", signed_as: str = None) -> dict:
        """A statement of `lead`, signed by the program of R8.17 with the key
        of `signed_as`: the lead agent's own, unless a forgery is wanted."""
        res = self.run("python3", f"{TOOLS}/grange_statement.py",
                       *self.statement_args(lead, group, stands_for, env, signed_as), "--key-serial", str(key_serial),
                       "--statement-serial", str(serial), "--no-put", "--grange-url", NOWHERE,
                       stdin=json.dumps(agents))
        return json.loads(res.stdout)

    def clock(self) -> float:
        """The time by the clock the containers go by."""
        return float(self.run("python3", "-c", "import time; print(time.time())").stdout)


class Lead:
    """A lead agent of a run: its id, its group, its key entry, and the
    serials of what it has signed. With `read_only` it is a read-only agent
    (R4.24), which signs calls and nothing else."""

    def __init__(self, shop: Workshop, lead: str, group: str = "default", superuser: str = "default",
                 read_only: bool = False):
        self.shop, self.id, self.group, self.superuser, self.read_only = shop, lead, group, superuser, read_only
        self.entry = shop.new_key(lead, group, superuser, read_only=read_only)
        self.serial = 0
        self.agents: list = []

    @property
    def key_serial(self) -> int:
        return self.entry["signed"]["key_serial"]

    def new_key(self) -> dict:
        self.entry = self.shop.new_key(self.id, self.group, self.superuser, read_only=self.read_only)
        self.serial = 0
        return self.entry

    def removal(self) -> dict:
        """A removal of its key, signed by its group's super user (R4.23).
        The lead agent keeps the key, and goes on signing with it."""
        return self.shop.remove_key(self.id, self.group, self.superuser, read_only=self.read_only)

    def call_headers(self, method: str, target: str, data: bytes = b"") -> dict:
        """The headers of a call signed with this agent's own key (R5.44)."""
        return self.shop.call_headers(method, target, data, agent=self)

    def statement(self, agents: list, stands_for: float = 3600) -> dict:
        """Its next statement, with these agents: (agent_name, state) pairs."""
        self.serial += 1
        self.agents = [{"github_account": self.id, "agent_name": name, "state": state} for name, state in agents]
        return self.shop.statement(self.id, self.group, self.key_serial, self.serial, self.agents, stands_for)
