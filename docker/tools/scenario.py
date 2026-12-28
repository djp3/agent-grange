#!/usr/bin/env python3
"""Drives the plain-network harness (R10.2, plan phase 4) and times it.

Makes keys for the run, brings up compose.plain.yml (five granges, grange-a to
grange-e, and a mock GitHub), plays lead agents with the program that signs
statements (R8.17), runs the scenarios below, prints a table, tears the stack
down, and exits non-zero on any failure. Timings are the defaults, so a full
run takes several minutes. Host-side, Python 3.9 or later, standard library
only (R8.8); the keys are made and used inside the image (tools/lead_agents.py).
Run it with `make test-plain`. GRANGE_IMAGE names another image to run than
agent-grange:local. Every call the driver makes to a grange is signed
(requirements 5.7), with the super user key it made for the run unless a
scenario says otherwise (R10.9).

  scenario                         pass condition
  a key entry put to one grange    every other grange remembers it within 5 s; an entry
                                   signed with another key is refused with 403
  a statement put to one grange    on all five boards within 5 s, and a changed one
                                   within 5 s again
  the same lead agent, another     its next statement, put to another grange, replaces
  grange                           the first on every board
  the signing program, end to end  the tools put an entry and two statements themselves
  a forged statement               one signed with a key no super user signed, and one
                                   signed with another lead agent's key, are refused
                                   with 403 and reach no board
  a second group on two granges    its lead agent is on those two boards and no other
  a lead agent stops signing       off every board within 5 s of its statement's expiry
  a key entry with a higher serial the statement the first key signed is off every board
                                   within 5 s; the first entry put again is refused (409)
  a removal of a lead agent's key  sent to one grange with DELETE /v1/key: off every board
                                   and remembered by all five, with no key, within 5 s; a
                                   statement the removed key signs is refused by a grange
                                   it was not sent to, with 401 in a call that key signed
                                   and 409 in one the super user signed, and the removed
                                   entry with 409; an entry with a higher serial brings
                                   the lead agent back
  a client that cannot make the    every grange shows the TLS key its log gives, with
  exchange                         TLS 1.3 and X25519MLKEM768, and refuses a client that
                                   offers only X25519 in the handshake (R5.49, R10.10)
  a call in plain HTTP             gets no answer from any grange (R5.49, R10.10)
  every call is signed             an unsigned call is refused with 401 by every grange,
                                   whatever it asks, /health through the published port
                                   included; each grange's own health check, unsigned on
                                   its loopback, still finds it healthy (R5.46, R5.48)
  a read-only agent's key          its entry put to one grange: its signed call is answered
                                   by all five within 5 s; its put is refused with 403; a
                                   removal sent to one grange: its call is refused with
                                   401 by all five within 5 s (R4.24, R5.47)
  kill one grange                  gone from every list of granges within EXPIRE_SECONDS
                                   + 15 s; the statements put to it stay on the boards
  kill, serving again within 20 s  new incarnation in every list within 5 s of serving,
                                   never absent from a list in between; its own board
                                   has every statement back within 5 s, nobody putting
  clean stop                       gone from every list within 3 s
  pause past EXPIRE_SECONDS        removed, then readmitted within 5 s of unpause
  stale image                      gossip answers 503 and the grange ages out
  change with FANOUT=2             visible on all five boards within 5 s

and, for the views of requirements section 5.5 (R10.6, R9.14):

  only the grange reaches the      the compose file publishes one port, on 127.0.0.1 unless
  sidecar                          GRANGE_PUBLISH_ADDRESS names another address, which the
                                   check refuses when it is not an IPv4 address (R8.18);
                                   it mounts the socket's volume in the sidecar and the
                                   grange only, and the TLS key's volume in the grange
                                   alone (R10.10)
  each grange's mesh               /v1/mesh lists the other four with their roles and
                                   rising counts; /v1/mesh/gossip gives a lead agent's
                                   key entry and statement whole beside the list of all
                                   five granges; in plain mode /v1/tailnet says there is
                                   no sidecar and a ping answers 502
  a grange in another group        refused with 409 and the groups carried; it shows in
                                   /v1/mesh refusals
  a second group on two granges    a call signed for a group is answered for that group
                                   alone, and refused with 401 by a grange that does not
                                   carry it (R5.47)
  a grange with another super      its request is refused with 409 and counted as
  user key                         rejected.superuser
  kill one grange                  it is in the others' forgotten list as expired
  clean stop                       it is in the others' forgotten list as left

and, for hardening (R10.7):

  the containers are hardened      the deployment's compose file carries the settings of
                                   R8.10 to R8.12 and an image named by digest, and the
                                   headscale lab's carries the same
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lead_agents import IMAGE, TOOLS, Lead, Workshop  # noqa: E402
from grange.keys import key_hash  # noqa: E402  (lead_agents has put content/ on the path)

HERE = Path(__file__).resolve().parent.parent           # docker/
PROJECT = "agent-grange-plain"
NETWORK = f"{PROJECT}_default"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.plain.yml")]
PORTS = {"grange-a": 17881, "grange-b": 17882, "grange-c": 17883, "grange-d": 17884, "grange-e": 17885}
STAGING = ["grange-a", "grange-d"]                       # the granges that carry the second group
MOCK = "http://127.0.0.1:17890"
EXPIRE_SECONDS = 60
RELAY = "http://127.0.0.1:17880"                        # where the relay is told each grange's key (tls_relay.py)
LOGGED_KEY = re.compile(r"with TLS key (sha256:[0-9a-f]{64})")
TLS_KEYS: dict = {}                                     # service -> the hash of its TLS key, as its log gives it
RESULTS: list = []
SHOP: Workshop = None                                   # made in main()
LEADS: dict = {}                                        # lead agent id -> Lead
CURRENT: dict = {}                                      # lead agent id -> the statement every board should show


def say(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, env=None, check=True, timeout=300):
    full_env = dict(os.environ, **(env or {}))
    res = subprocess.run(cmd, env=full_env, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed ({res.returncode}): {res.stderr.strip()[-800:]}")
    return res


def container(service: str) -> str:
    return f"{PROJECT}-{service}-1"


def image_commit() -> str:
    out = run(["docker", "image", "inspect", IMAGE, "--format",
               "{{range .Config.Env}}{{println .}}{{end}}"]).stdout
    for line in out.splitlines():
        if line.startswith("GIT_COMMIT="):
            return line.split("=", 1)[1]
    raise RuntimeError(f"{IMAGE} has no GIT_COMMIT; run `make build`")


def http_json(url: str, method: str = "GET", body=None, timeout: float = 3, group: str = "default",
              headers: dict = None, signed: bool = True):
    """(status, the JSON answered or None), or (0, None) when nothing answers.
    A call to a grange is signed (R5.44): with the super user key of `group`,
    by the run's workshop, unless `headers` gives the call's own, signed by
    another key or by none ({} sends the call unsigned). `signed=False` is for
    what is no grange's local API: the mock GitHub."""
    data = None if body is None else json.dumps(body).encode()
    sent = {"Content-Type": "application/json"}
    if headers is not None:
        sent.update(headers)
    elif signed and SHOP is not None:
        sent.update(SHOP.call_headers(method, target_of(url), data or b"", group))
    req = urllib.request.Request(url, data=data, method=method, headers=sent)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        with e:
            raw = e.read()
        try:                                             # a refusal says why in its body (R5.42)
            return e.code, (json.loads(raw) if raw else None)
        except ValueError:
            return e.code, None
    except OSError:
        return 0, None


def target_of(url: str) -> str:
    """The request target of a URL: its path and query, as they are sent and signed (R5.45)."""
    parts = urllib.parse.urlsplit(url)
    return parts.path + ("?" + parts.query if parts.query else "")


def presign(route: str, method: str = "GET", body=None, group: str = "default") -> None:
    """Sign a call now, so that the signing is not in the time a scenario
    measures from the call: the workshop keeps the signature for the call."""
    SHOP.call_headers(method, route, b"" if body is None else json.dumps(body).encode(), group)


def api(service: str) -> str:
    return f"http://127.0.0.1:{PORTS[service]}"


def put(service: str, route: str, body: dict) -> int:
    """The status a grange answers a put with, in a call signed by the super
    user of the group the body names."""
    return http_json(api(service) + route, "PUT", body, group=body["signed"]["group"])[0]


def board(service: str, group: str = "default"):
    """lead agent id -> what one group's board shows for it; {} when the grange
    does not carry the group; None if the grange is not answering. A call is
    answered for the group it is signed for (R5.5), and a grange that does not
    carry the group refuses the call with 401 (R5.46)."""
    status, body = http_json(api(service) + "/v1/agents", timeout=2, group=group)
    if status == 401 and (body or {}).get("refusal_reason") == "group_not_carried":
        return {}
    if status != 200 or body is None:
        return None
    for g in body["groups"]:
        if g["name"] == group:
            return {lead["lead_agent"]: lead for lead in g["lead_agents"]}
    return {}


def mesh(service: str, group: str = "default") -> dict:
    """GET /v1/mesh for one group, or {} if the grange is not answering."""
    status, body = http_json(f"{api(service)}/v1/mesh?group={group}", timeout=2, group=group)
    return body if status == 200 and body else {}


def listed(service: str):
    """The ids in a grange's list of granges, or None if it is not answering."""
    m = mesh(service)
    if "peers" not in m:
        return None
    return {p["id"] for p in m["peers"] if p["entry"] is not None}


def wait_for(predicate, timeout: float, step: float = 0.2):
    """Seconds until predicate() is true, or None after `timeout`."""
    start = time.monotonic()
    while True:
        if predicate():
            return time.monotonic() - start
        if time.monotonic() - start > timeout:
            return None
        time.sleep(step)


def record(name: str, ok: bool, detail: str) -> None:
    RESULTS.append((name, bool(ok), detail))
    say(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


def took(t) -> str:
    return "never" if t is None else f"{t:.2f}s"


def others(service: str):
    return [s for s in PORTS if s != service]


def forgotten_as(service: str, on: str = "grange-a"):
    """Why `on` says it forgot `service`, or None."""
    return {f["id"]: f["why"] for f in mesh(on).get("forgotten", [])}.get(service)


def shows(service: str, statement: dict) -> bool:
    """Whether a grange's board shows this statement of its lead agent."""
    signed = statement["signed"]
    entry = (board(service, signed["group"]) or {}).get(signed["lead_agent"])
    return (entry is not None and entry["key_serial"] == signed["key_serial"]
            and entry["statement_serial"] == signed["statement_serial"] and entry["agents"] == signed["agents"])


def everywhere(statement: dict, among=None) -> bool:
    return all(shows(s, statement) for s in (among or PORTS))


def nowhere(lead: str, among=None, group: str = "default") -> bool:
    """No board among these shows the lead agent, every one of them answering."""
    for s in (among or PORTS):
        b = board(s, group)
        if b is None or lead in b:
            return False
    return True


def remembered(service: str, lead: str, group: str = "default"):
    """The key serial a grange remembers for a lead agent, or None."""
    for item in mesh(service, group).get("lead_agents", []):
        if item["lead_agent"] == lead:
            return item["key_serial"]
    return None


def in_every_list(service: str) -> bool:
    return all(service in (listed(s) or ()) for s in others(service))


def gone_from_every_list(service: str) -> bool:
    for s in others(service):
        ids = listed(s)
        if ids is None or service in ids:
            return False
    return True


# ------------------------------------------------------------------- the stack

def make_keys() -> None:
    """Three super users: the two groups', and one no grange is told of."""
    started = time.monotonic()
    for name in ("default", "staging", "another"):
        SHOP.superuser(name)
    SHOP.write_env({"default": "default", "staging": "staging"})
    SHOP.write_env({"default": "another"}, name="env-another")
    for lead, group in (("lead-a", "default"), ("lead-b", "default"), ("lead-short", "default"),
                        ("lead-s", "staging")):
        LEADS[lead] = Lead(SHOP, lead, group, superuser=group)
    say(f"made three super user keys and four lead agents' keys in {time.monotonic() - started:.1f}s")


def up(fanout: str = "") -> None:
    default, staging = SHOP.superusers["default"], SHOP.superusers["staging"]
    env = {"PLAIN_COMMIT": image_commit(), "PLAIN_FANOUT": fanout, "GRANGE_IMAGE": IMAGE,
           "PLAIN_GROUPS": json.dumps({"default": default}),
           "PLAIN_GROUPS_TWO": json.dumps({"default": default, "staging": staging})}
    say(f"bringing up {PROJECT} from {IMAGE}{' with FANOUT=' + fanout if fanout else ''}")
    run(COMPOSE + ["up", "-d", "--wait", "--force-recreate"], env=env, timeout=240)
    TLS_KEYS.update(hold_to_logged_keys({s: container(s) for s in PORTS}, {s: f"{s}:8080" for s in PORTS}))
    say(f"the relay holds each grange to the TLS key its log gives: {len(set(TLS_KEYS.values()))} keys")
    t = wait_for(lambda: all(listed(s) == set(others(s)) for s in PORTS), 90)
    if t is None:
        raise RuntimeError("the five granges never saw each other")
    say(f"all five lists of granges full after {t:.1f}s")


def down() -> None:
    run(COMPOSE + ["down", "-v", "-t", "3"], check=False, timeout=120)


def logged_key(name: str):
    """The hash of the TLS key a grange's container logged last that it serves with (R5.50), or None."""
    out = run(["docker", "logs", name], check=False)
    found = LOGGED_KEY.findall(out.stdout + out.stderr)
    return found[-1] if found else None


def hold_to_logged_keys(names: dict, addresses: dict, relay: str = RELAY) -> dict:
    """R10.10: the relay holds each grange to the key its log gives. `names`
    maps a service to its container, `addresses` to where the relay reaches
    it. Returns service -> hash."""
    held = {}
    for service, name in names.items():
        hashed = logged_key(name)
        if hashed is None:
            raise RuntimeError(f"{name} logged no TLS key")
        held[service] = hashed
    status = http_json(relay + "/pins", "PUT", {addresses[s]: h for s, h in held.items()}, signed=False)[0]
    if status != 200:
        raise RuntimeError(f"the relay did not take the keys: {status}")
    return held


def docker(*args) -> None:
    run(["docker", *args], timeout=60)


def serving(service: str) -> bool:
    return http_json(api(service) + "/health", timeout=1)[0] == 200


def say_and_put(lead: Lead, service: str, agents: list, stands_for: float = 3600):
    """The lead agent signs its next statement and it is put to `service`.
    Returns (status, statement, the instant of the put)."""
    statement = lead.statement(agents, stands_for)
    presign("/v1/statement", "PUT", statement, lead.group)
    at = time.monotonic()
    status = put(service, "/v1/statement", statement)
    if status == 204:
        CURRENT[lead.id] = statement
    return status, statement, at


def seen_everywhere(statement: dict, since: float, among=None, timeout: float = 15):
    """Seconds from `since` until every board shows the statement, or None."""
    t = wait_for(lambda: everywhere(statement, among), timeout, step=0.05)
    return None if t is None else time.monotonic() - since


# ------------------------------------------------------------------- scenarios

LOCKED = {"read_only": True, "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"]}        # check, R8.12
GRANGE = dict(LOCKED, mem_limit=str(256 << 20), pids_limit=256)                                     # R8.12
SIDECAR = dict(LOCKED, cap_add=["NET_ADMIN", "NET_RAW"], tmpfs=["/run", "/tmp"],                   # R8.10
               mem_limit=str(512 << 20), pids_limit=256)


def hardening_of(service: dict) -> dict:
    """What a service has of the settings R8.10 and R8.12 speak of."""
    out = {}
    for key in ("read_only", "security_opt", "cap_drop", "cap_add", "tmpfs", "mem_limit", "pids_limit", "privileged"):
        value = service.get(key)
        if value in (None, [], False, 0, ""):
            continue
        out[key] = sorted(value) if isinstance(value, list) else str(value) if key == "mem_limit" else value
    return out


def hardening_scenario() -> None:
    """R10.7: the deployment's compose file against R8.10 to R8.12, and the
    headscale lab's against the deployment's."""
    try:
        deployed, lab = compose_services("docker-compose.yml"), compose_services("compose.headscale.yml")
    except Exception as e:
        return record("the containers are hardened", False, f"compose config failed: {e}")
    image = deployed.get("tailscale", {}).get("image", "")
    wrong = []
    for name, want in (("tailscale", SIDECAR), ("grange", GRANGE), ("check", LOCKED)):
        if hardening_of(deployed.get(name, {})) != want:
            wrong.append(f"{name}: {hardening_of(deployed.get(name, {}))}")
    tag, _, digest = image.partition("@")
    if not (tag.startswith("tailscale/tailscale:v") and digest.startswith("sha256:") and len(digest) == 71):
        wrong.append(f"sidecar image not by version and digest: {image}")
    for name in ("ts-a", "ts-b", "ts-c", "ts-x"):
        if hardening_of(lab.get(name, {})) != SIDECAR or lab.get(name, {}).get("image") != image:
            wrong.append(f"lab {name}: {lab.get(name, {}).get('image')} {hardening_of(lab.get(name, {}))}")
    for name in ("grange-a", "grange-b", "grange-c"):
        if hardening_of(lab.get(name, {})) != GRANGE:
            wrong.append(f"lab {name}: {hardening_of(lab.get(name, {}))}")
    record("the containers are hardened", not wrong,
           "; ".join(wrong) if wrong else f"sidecar, grange and check as R8.10 to R8.12; the lab's the same; {image}")


def compose_services(name: str, env: dict = None) -> dict:
    """The services of a compose file, as compose itself reads them."""
    res = run(["docker", "compose", "-f", str(HERE / name), "--env-file", os.devnull, "config", "--format", "json"],
              env=dict({"GRANGE_ID": "check"}, **(env or {})))
    return json.loads(res.stdout).get("services", {})


def check_says(address: str) -> tuple:
    """(exit code, what it said) of the configuration check of R8.1, run in
    the image as compose runs it, with one GRANGE_PUBLISH_ADDRESS."""
    res = run(["docker", "run", "--rm", "--network", "none", "-e", "GRANGE_ID=check", "-e",
               f"GRANGE_PUBLISH_ADDRESS={address}", "--entrypoint", "python3", IMAGE, "/app/check_config.py"],
              check=False, timeout=60)
    return res.returncode, (res.stderr.strip() or res.stdout.strip())


def compose_scenario() -> None:
    """R9.14, R8.18, against the compose file a deployment uses: one
    published port, the local API's, on loopback unless GRANGE_PUBLISH_ADDRESS
    names another address; the check of R8.1 refusing an address that is not
    IPv4; and the socket's volume in two services."""
    def published(env: dict = None) -> list:
        services = compose_services("docker-compose.yml", env)
        return [(name, p.get("host_ip"), p.get("target")) for name, s in services.items() for p in s.get("ports") or []]
    try:
        services = compose_services("docker-compose.yml")
        ports, opened = published(), published({"GRANGE_PUBLISH_ADDRESS": "0.0.0.0"})
        one = published({"GRANGE_PUBLISH_ADDRESS": "192.0.2.7"})
        checks = {address: check_says(address) for address in ("", "0.0.0.0", "192.0.2.7", "::1", "localhost")}
    except Exception as e:
        return record("only the grange reaches the sidecar", False, f"compose config failed: {e}")
    socket_users = sorted(name for name, s in services.items()
                          if any(v.get("source") == "tailscale-socket" for v in s.get("volumes") or []))
    tls_users = sorted(name for name, s in services.items()
                       if any(v.get("source") == "grange-tls" for v in s.get("volumes") or []))
    host_paths = [(name, v.get("source")) for name, s in services.items()
                  for v in s.get("volumes") or [] if v.get("type") == "bind"]
    codes = {address: code for address, (code, _) in checks.items()}
    refused = all("GRANGE_PUBLISH_ADDRESS" in checks[address][1] and "IPv4" in checks[address][1]
                  for address in ("::1", "localhost"))
    ok = (ports == [("tailscale", "127.0.0.1", 8080)] and opened == [("tailscale", "0.0.0.0", 8080)]
          and one == [("tailscale", "192.0.2.7", 8080)] and socket_users == ["grange", "tailscale"]
          and tls_users == ["grange"] and not host_paths
          and codes == {"": 0, "0.0.0.0": 0, "192.0.2.7": 0, "::1": 78, "localhost": 78} and refused)
    record("only the grange reaches the sidecar", ok,
           f"published {ports}, and {opened} and {one} with GRANGE_PUBLISH_ADDRESS set; the check's exit codes "
           f"{codes}; socket volume in {socket_users}; TLS key's volume in {tls_users}; host paths mounted "
           f"{host_paths}")


# What a program in a container of the image finds at each grange's port (R5.49): the key the
# grange shows, a client that offers only the classical exchange, and a call in plain HTTP.
PORT_PROBE = """
import json, socket, ssl, sys
from grange import tls
out = {}
for name in json.loads(sys.argv[1]):
    r = {}
    try:
        with socket.create_connection((name, 8080), timeout=5) as raw, tls.client_context().wrap_socket(raw) as c:
            r.update(shown=tls.hash_of_certificate(c.getpeercert(True)), version=c.version(), group=c.group())
    except Exception as e:
        r["shown"] = repr(e)
    classical = tls.client_context()
    classical.set_groups("X25519")
    try:
        with socket.create_connection((name, 8080), timeout=5) as raw, classical.wrap_socket(raw):
            r["classical"] = "connected"
    except ssl.SSLError:
        r["classical"] = "refused"
    except Exception as e:
        r["classical"] = repr(e)
    try:
        with socket.create_connection((name, 8080), timeout=5) as raw:
            raw.sendall(b"GET /health HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
            raw.settimeout(5)
            try:
                r["plain"] = raw.recv(100).decode("latin-1")
            except ConnectionResetError:
                r["plain"] = ""
    except Exception as e:
        r["plain"] = repr(e)
    out[name] = r
print(json.dumps(out))
"""


def encrypted_port_scenario() -> None:
    """R5.49, R10.10: from a container of the image on the harness's network."""
    res = SHOP.run("python3", "-c", PORT_PROBE, json.dumps(sorted(PORTS)), network=NETWORK, check=False)
    try:
        found = json.loads(res.stdout)
    except ValueError:
        said = f"the probe said: {(res.stderr or res.stdout).strip()[-400:]}"
        record("a client that cannot make the exchange", False, said)
        return record("a call in plain HTTP", False, said)
    all_there = set(found) == set(PORTS)
    wrong = {s: r for s, r in found.items()
             if (r.get("shown"), r.get("version"), r.get("group"), r.get("classical"))
             != (TLS_KEYS[s], "TLSv1.3", "X25519MLKEM768", "refused")}
    record("a client that cannot make the exchange", all_there and not wrong,
           f"{len(found) - len(wrong)} of {len(PORTS)} granges show the key their log gives with TLS 1.3 and "
           f"X25519MLKEM768, and refuse a client that offers only X25519" + (f"; not so: {wrong}" if wrong else ""))
    answered = {s: r.get("plain") for s, r in found.items() if r.get("plain") != ""}
    record("a call in plain HTTP", all_there and not answered,
           f"{len(found) - len(answered)} of {len(PORTS)} granges answer nothing and close the connection"
           + (f"; not so: {answered}" if answered else ""))


def key_scenario() -> None:
    """R5.29, R5.30: an entry put to grange-a is remembered by every grange, and
    one that the group's super user did not sign is refused."""
    lead = LEADS["lead-a"]
    forged = SHOP.new_key("lead-m", "default", "another", env="env-another")
    refused = put("grange-a", "/v1/key", forged)
    untouched = all(not mesh(s).get("lead_agents", [1]) for s in PORTS)
    presign("/v1/key", "PUT", lead.entry)
    at = time.monotonic()
    taken = put("grange-a", "/v1/key", lead.entry)
    t = wait_for(lambda: all(remembered(s, lead.id) == 1 for s in PORTS), 15, step=0.05)
    t = None if t is None else time.monotonic() - at
    record("a key entry put to one grange", refused == 403 and untouched and taken == 204 and t is not None and t <= 5,
           f"signed with another key: {refused}; signed by the super user: {taken}, remembered by all five after "
           f"{took(t)} (bound 5s)")


def statement_scenario(name: str, service: str = "grange-a") -> None:
    """A statement, and then a changed one, each on all five boards within 5 s."""
    lead = LEADS["lead-a"]
    first, statement, at = say_and_put(lead, service, [("acme-web-pr-98", "busy"), ("acme-web-pr-99", "waiting")])
    t1 = seen_everywhere(statement, at)
    second, changed, at = say_and_put(lead, service, [("acme-web-pr-98", "waiting"), ("acme-web-pr-99", "waiting")])
    t2 = seen_everywhere(changed, at)
    record(name, first == 204 and second == 204 and t1 is not None and t1 <= 5 and t2 is not None and t2 <= 5,
           f"put to {service}: {first}, on all five boards after {took(t1)}; changed: {second}, after {took(t2)} "
           f"(bound 5s each)")


def roaming_scenario() -> None:
    """R3.12: a lead agent speaks through any grange of its group."""
    lead = LEADS["lead-a"]
    status, statement, at = say_and_put(lead, "grange-c", [("acme-web-pr-98", "busy")])
    t = seen_everywhere(statement, at)
    record("the same lead agent, another grange", status == 204 and t is not None and t <= 5,
           f"its statement {statement['signed']['statement_serial']} put to grange-c: {status}, in place of the one "
           f"put to grange-a on all five boards after {took(t)} (bound 5s)")


def tool_scenario() -> None:
    """R8.16, R8.17: the tools themselves, on the harness's network, find the
    grange, work out the serials, and put. lead-b's statements are put to
    grange-b, which the kill scenario kills."""
    lead = LEADS["lead-b"]
    url = ["--grange-url", "https://grange-b:8080", "--tls-key-hash", TLS_KEYS["grange-b"]]
    entry = SHOP.run("python3", f"{TOOLS}/grange_key.py", "reload-key",
                     *SHOP.key_args(lead.id, "default", "default", "env"),
                     "--private-key", f"/keys/made/default/{lead.id}/{lead.id}-private.pem",
                     "--passphrase-from", "env:HARNESS_LEAD", *url, network=NETWORK, check=False)
    codes = [entry.returncode]
    for agents in ([("acme-docs-pr-7", "busy")], [("acme-docs-pr-7", "waiting")]):
        lead.agents = [{"github_account": lead.id, "agent_name": n, "state": s} for n, s in agents]
        res = SHOP.run("python3", f"{TOOLS}/grange_statement.py",
                       *SHOP.statement_args(lead.id, "default", 3600, "env"), *url,
                       stdin=json.dumps(lead.agents), network=NETWORK, check=False)
        codes.append(res.returncode)
        last = (res.stdout.strip() or res.stderr.strip()).splitlines()[-1:]

    def shown() -> bool:
        return all((board(s) or {}).get(lead.id, {}).get("agents") == lead.agents for s in PORTS)
    t = wait_for(shown, 15, step=0.05)
    serials = sorted({(board(s) or {}).get(lead.id, {}).get("statement_serial") for s in PORTS}, key=str)
    lead.serial = serials[0] if len(serials) == 1 and isinstance(serials[0], int) else lead.serial
    held = http_json(f"{api('grange-b')}/v1/mesh/gossip?lead_agent={lead.id}")[1] or {}
    for statement in held.get("group", {}).get("lead_agent_statements", []):
        CURRENT[lead.id] = statement                    # what the tool signed, as the grange holds it
    # R8.19: the program that signs a call sends one itself, with the lead agent's key and its entry file.
    directory = f"/keys/made/default/{lead.id}"
    asked = SHOP.run("python3", f"{TOOLS}/grange_call.py", "--entry-file",
                     f"{directory}/{lead.id}-entry-{lead.key_serial}.json", "--private-key",
                     f"{directory}/{lead.id}-private.pem", "--passphrase-from", "env:HARNESS_LEAD", *url,
                     "GET", "/v1/agents", network=NETWORK, check=False)
    codes.append(asked.returncode)
    answered = asked.stdout.splitlines()[:1]
    record("the signing program, end to end", codes == [0, 0, 0, 0] and t is not None and len(serials) == 1
           and answered == ["200"],
           f"reload-key and two statements put by the tools to grange-b, and a call signed and sent by the program "
           f"of R8.19: exit codes {codes}; on all five boards after {took(t)} with statement serial {serials}; "
           f"the statement tool said: {last}; the call was answered {answered}")


def views_scenario() -> None:
    """Every grange is every other's neighbour here: FANOUT is 5 and there are four others."""
    def whole(service: str) -> bool:
        peers = mesh(service).get("peers", [])
        return ({p["id"] for p in peers} == set(others(service))
                and sorted(p["role"] for p in peers) == ["neighbour"] * 3 + ["successor"]
                and all(p["entry"] is not None and p["last_ok_age_s"] is not None for p in peers))
    # A grange that started before a peer was listening marks that address failed and
    # tries it again after its next discovery refresh, so "bound to all four" can take
    # one DISCOVERY_SECONDS and a little more. This waits two.
    t = wait_for(lambda: all(whole(s) for s in PORTS), 75, step=0.5)

    def totals():
        return {s: sum(mesh(s).get("gossip", {}).get("sent", {}).values()) for s in PORTS}
    before = totals()
    time.sleep(7)                                       # two repair rounds
    after = totals()
    rising = all(after[s] > before[s] for s in PORTS)
    status, tailnet = http_json(api("grange-a") + "/v1/tailnet")
    no_sidecar = status == 200 and tailnet["state"] == "unknown" and not tailnet["reachable"] and not tailnet["devices"]
    ping = http_json(api("grange-a") + "/v1/tailnet/ping?peer=grange-b", "POST")[0]
    lead = LEADS["lead-a"]
    url = api("grange-b") + "/v1/mesh/gossip"                                   # R5.36
    status, carried = http_json(f"{url}?lead_agent={lead.id}")
    group = (carried or {}).get("group", {})
    whole_message = (status == 200 and carried["proto"] == 5 and group["name"] == "default"
                     and group["sending_grange"] == "grange-b" and sorted(group["granges"]) == sorted(PORTS)
                     and group["key_entries"] == [lead.entry] and group["lead_agent_statements"] == [CURRENT[lead.id]]
                     and isinstance(group.get("read_only_agent_digest"), dict))
    no_id = http_json(url)[0]
    # R5.19, R5.47: grange-a carries two groups. With no group= the answer is for the group the call is
    # signed for; a group= that names the other is refused, and names no group but the call's own.
    answered, own = http_json(api("grange-a") + "/v1/mesh")
    several = (answered, (own or {}).get("group"))
    answered, other = http_json(api("grange-a") + "/v1/mesh?group=staging")
    another = (answered, (other or {}).get("refusal_reason"), (other or {}).get("group"), "groups" in (other or {}))
    record("each grange's mesh", t is not None and rising and no_sidecar and ping == 502 and whole_message
           and no_id == 400 and several == (200, "default")
           and another == (403, "not_the_signers_group", "default", False),
           f"four bound peers with entries on all five after {took(t)}; "
           f"requests sent in 7s: {[after[s] - before[s] for s in PORTS]}; "
           f"/v1/mesh/gossip for {lead.id}: {status}, {len(group.get('key_entries', []))} key entry, "
           f"{len(group.get('lead_agent_statements', []))} statement, {len(group.get('granges', {}))} granges, "
           f"and {no_id} with no id; /v1/mesh with no group= on a grange that carries two: {several}, and with "
           f"the other group's name: {another[:2]}; "
           f"/v1/tailnet in plain mode: {tailnet and tailnet.get('state')}; ping: {ping}")


def other_group_scenario() -> None:
    """R5.11: a group the grange does not carry is refused, with the groups it does carry."""
    before = mesh("grange-a").get("rejected", {}).get("group", 0)
    answered, said = gossip_from("grange-b", "grange-a", group="another-team")
    m = mesh("grange-a")
    rows = [r for r in m.get("refusals", []) if r["kind"] == "group"]
    ok = (answered == 409 and (said or {}).get("groups") == ["default", "staging"]
          and m.get("rejected", {}).get("group", 0) == before + 1 and len(rows) == 1
          and rows[0]["status"] == 409 and rows[0]["address"] == "grange-b:7789")
    record("a grange in another group", ok,
           f"answered {answered} with groups {(said or {}).get('groups')}; rejected.group {before} -> "
           f"{m.get('rejected', {}).get('group')}; refusals {rows}")


def other_superuser_scenario() -> None:
    """R5.34: the same probe, in a group carried, with another super user key's hash."""
    before = mesh("grange-a").get("rejected", {}).get("superuser", 0)
    answered, _ = gossip_from("grange-b", "grange-a", superuser=key_hash(SHOP.superusers["another"]))
    none, _ = gossip_from("grange-b", "grange-a", superuser=None)
    m = mesh("grange-a")
    rows = [r for r in m.get("refusals", []) if r["kind"] == "superuser"]
    ok = (answered == 409 and none == 409 and m.get("rejected", {}).get("superuser", 0) == before + 2
          and len(rows) == 1 and rows[0]["status"] == 409 and rows[0]["count"] == 2)
    record("a grange with another super user key", ok,
           f"answered {answered}, and {none} with none; rejected.superuser {before} -> "
           f"{m.get('rejected', {}).get('superuser')}; refusals {rows}")


def forged_scenario() -> None:
    """R5.1: a statement under lead-a's id that lead-a's key did not sign. Each
    has a later serial than lead-a's own, so nothing but its signature stands
    between it and the boards."""
    lead = LEADS["lead-a"]
    agents = [{"github_account": "lead-a", "agent_name": "not-lead-a's", "state": "busy"}]
    stranger = SHOP.statement(lead.id, "default", lead.key_serial, lead.serial + 100, agents, signed_as="lead-m")
    neighbour = SHOP.statement(lead.id, "default", lead.key_serial, lead.serial + 101, agents, signed_as="lead-b")
    answers = [put("grange-a", "/v1/statement", stranger), put("grange-a", "/v1/statement", neighbour)]
    time.sleep(2)                                   # long enough for a wrongly taken statement to have gone round
    unchanged = everywhere(CURRENT[lead.id])
    record("a forged statement", answers == [403, 403] and unchanged,
           f"signed with a key no super user signed, and with another lead agent's key: {answers}; "
           f"every board still shows lead-a's own: {unchanged}")


def second_group_scenario() -> None:
    """R5.39: grange-a and grange-d carry `staging`, with a super user of its own."""
    lead = LEADS["lead-s"]
    outside = [s for s in PORTS if s not in STAGING]
    # R5.46: a call signed for a group this grange does not carry is refused before what it carries is looked at.
    status, body = http_json(api(outside[0]) + "/v1/key", "PUT", lead.entry, group="staging")
    not_carried = (status, (body or {}).get("refusal_reason"), "groups" in (body or {}))
    taken = put("grange-a", "/v1/key", lead.entry)
    wait_for(lambda: remembered("grange-d", lead.id, "staging") == 1, 15, step=0.05)
    status, statement, at = say_and_put(lead, "grange-d", [("acme-web-staging", "busy")])
    t = seen_everywhere(statement, at, among=STAGING)
    time.sleep(3)                                   # long enough to have leaked, if it were going to
    # R5.5: a board holds the one group its call is signed for, on a grange that carries two as on any other.
    boards = {s: http_json(api(s) + "/v1/agents")[1] for s in PORTS}
    clean = all(body is not None and [g["name"] for g in body["groups"]] == ["default"]
                and lead.id not in {x["lead_agent"] for x in body["groups"][0]["lead_agents"]}
                for body in boards.values())
    staged = {s: http_json(api(s) + "/v1/agents", group="staging") for s in PORTS}
    clean = clean and all(
        (status == 200 and [g["name"] for g in body["groups"]] == ["staging"]) if s in STAGING
        else (status == 401 and body.get("refusal_reason") == "group_not_carried") for s, (status, body) in staged.items())
    # R5.11: grange-a asks each of the other four about staging until it is told, once, that a grange does not
    # carry it. One that was not yet listening when grange-a started is asked by a later repair round.
    def carries() -> dict:
        return {p["id"]: p["carries"] for p in mesh("grange-a", "staging").get("peers", [])}
    want = dict({s: False for s in outside}, **{"grange-d": True})
    learnt = wait_for(lambda: carries() == want, 90, step=0.5)
    record("a second group on two granges", not_carried == (401, "group_not_carried", False) and taken == 204
           and status == 204 and t is not None and t <= 5 and clean and learnt is not None,
           f"its key entry put to {outside[0]}, in a call signed for staging: {not_carried[:2]}, to grange-a: "
           f"{taken}; its statement put to grange-d: {status}, on the two boards after {took(t)} (bound 5s); each "
           f"call answered for its own group alone, and refused where the group is not carried: {clean}; "
           f"grange-a on who carries staging, after {took(learnt)}: {carries()}")


def expiry_scenario() -> None:
    """R4.20: a lead agent that stops signing leaves every board when its last
    statement expires. `expires_at` is by the containers' clock, which is read
    here through a container that takes a moment to start and stop, so how
    far that clock is from this one is known only to within that moment. The
    time the statement left the boards is therefore given as a span, and the
    check is that the span reaches no earlier than its time and no later than
    5 seconds after."""
    lead = LEADS["lead-short"]
    put("grange-c", "/v1/key", lead.entry)
    wait_for(lambda: all(remembered(s, lead.id) == 1 for s in PORTS), 15, step=0.05)
    before = time.time()
    theirs = SHOP.clock()                               # read at some instant between `before` and `after`
    after = time.time()
    ahead_least, ahead_most = theirs - after, theirs - before     # the containers' clock less this one
    status, statement, at = say_and_put(lead, "grange-c", [("acme-web-pr-1", "busy")], stands_for=20)
    shown = seen_everywhere(statement, at)
    expires = statement["signed"]["expires_at"] / 1000.0
    gone = wait_for(lambda: nowhere(lead.id), 60, step=0.05)
    now = time.time()
    CURRENT.pop(lead.id, None)
    if gone is None:
        return record("a lead agent stops signing", False, f"put: {status}; still on a board 60s later")
    earliest, latest = now + ahead_least - expires, now + ahead_most - expires
    record("a lead agent stops signing", status == 204 and shown is not None and latest >= 0 and earliest <= 5,
           f"a statement to stand 20s put to grange-c: {status}, on all five boards after {took(shown)}; off all "
           f"five between {earliest:+.2f}s and {latest:+.2f}s of the time it expired at (bound: not before it, and "
           f"within 5s after)")


def higher_serial_scenario() -> None:
    """R4.14: a new key for lead-a takes the statement its old key signed off
    every board, and the old entry is then refused."""
    lead = LEADS["lead-a"]
    old = lead.entry
    new = lead.new_key()
    presign("/v1/key", "PUT", new)
    at = time.monotonic()
    taken = put("grange-a", "/v1/key", new)
    t = wait_for(lambda: nowhere(lead.id) and all(remembered(s, lead.id) == 2 for s in PORTS), 15, step=0.05)
    t = None if t is None else time.monotonic() - at
    back = put("grange-a", "/v1/key", old)
    status, statement, at = say_and_put(lead, "grange-a", [("acme-web-pr-98", "busy")])
    again = seen_everywhere(statement, at)
    record("a key entry with a higher serial", new["signed"]["key_serial"] == 2 and taken == 204 and t is not None
           and t <= 5 and back == 409 and status == 204 and again is not None and again <= 5,
           f"serial 2: {taken}, remembered by all five with the old key's statement off every board after {took(t)} "
           f"(bound 5s); serial 1 put again: {back}; a statement under the new key: {status}, on all five boards "
           f"after {took(again)}")


def removal_scenario() -> None:
    """R4.23, R5.43: a removal sent to grange-a takes lead-a off every board
    and is remembered by every grange, with no key. What the removed key
    signs, and the removed entry, are refused by a grange the removal was not
    sent to. An entry with a higher serial brings the lead agent back."""
    lead = LEADS["lead-a"]
    old = lead.entry
    removal = lead.removal()
    serial = removal["signed"]["key_serial"]

    def removed(service: str) -> bool:
        rows = [r for r in mesh(service).get("lead_agents", []) if r["lead_agent"] == lead.id]
        return bool(rows) and (rows[0]["key_serial"], rows[0]["public_key_hash"]) == (serial, None)

    presign("/v1/key", "DELETE", removal)
    at = time.monotonic()
    sent = http_json(api("grange-a") + "/v1/key", "DELETE", removal)[0]
    t = wait_for(lambda: nowhere(lead.id) and all(removed(s) for s in PORTS), 15, step=0.05)
    t = None if t is None else time.monotonic() - at
    late = lead.statement([("acme-web-pr-98", "idle")])                 # signed with the key that was removed
    # R5.46: put in a call the removed key signs, it is refused before the statement is looked at.
    own = lead.call_headers("PUT", "/v1/statement", json.dumps(late).encode())
    status, body = http_json(api("grange-c") + "/v1/statement", "PUT", late, headers=own)
    by_its_key = (status, (body or {}).get("refusal_reason"), (body or {}).get("key_serial_remembered"))
    status, body = http_json(api("grange-c") + "/v1/statement", "PUT", late)      # and in one the super user signs
    stated = (status, (body or {}).get("refusal_reason"), (body or {}).get("key_serial_remembered"))
    status, body = http_json(api("grange-c") + "/v1/key", "PUT", old)
    entered = (status, (body or {}).get("refusal_reason"))
    still_off = nowhere(lead.id)
    new = lead.new_key()
    taken = put("grange-a", "/v1/key", new)
    status, statement, at = say_and_put(lead, "grange-b", [("acme-web-pr-98", "busy")])
    again = seen_everywhere(statement, at)
    record("a removal of a lead agent's key",
           serial == old["signed"]["key_serial"] + 1 and removal["signed"]["public_key"] is None and sent == 204
           and t is not None and t <= 5 and by_its_key == (401, "key_removed", serial)
           and stated == (409, "key_removed", serial)
           and entered == (409, "key_serial_lower") and still_off and new["signed"]["key_serial"] == serial + 1
           and taken == 204 and status == 204 and again is not None and again <= 5,
           f"serial {serial}, sent to grange-a: {sent}, off every board and remembered by all five with no key "
           f"after {took(t)} (bound 5s); to grange-c, a statement the removed key signed, in a call that key "
           f"signed: {by_its_key[0]} {by_its_key[1]}, and in one the super user signed: {stated[0]} {stated[1]}, "
           f"and the removed entry: {entered[0]} {entered[1]}; a new key with serial {new['signed']['key_serial']}: "
           f"{taken}, and its statement, put to grange-b: {status}, on all five boards after {took(again)}")


def unsigned_scenario() -> None:
    """R5.46, R5.48: a call with no signature is refused by every grange
    whatever it asks, a path there is not and /health through the published
    port included. The health check each container runs on its own loopback
    is unsigned, and still finds the grange healthy."""
    asked = [("GET", "/v1/agents"), ("GET", "/v1/mesh"), ("GET", "/health"), ("GET", "/version"),
             ("GET", "/v1/nothing"), ("PUT", "/v1/key"), ("POST", "/v1/tailnet/ping?peer=grange-b")]
    answers = {(s, method, route): http_json(api(s) + route, method, headers={}) for s in PORTS
               for method, route in asked}
    refused = all(status == 401 and (body or {}).get("refusal_reason") == "call_not_signed"
                  for status, body in answers.values())
    counted = {s: mesh(s).get("local_api", {}).get("signature_refusals", 0) for s in PORTS}
    health = {s: run(["docker", "inspect", "--format", "{{.State.Health.Status}}", container(s)],
                     check=False).stdout.strip() for s in PORTS}
    signed = {s: http_json(api(s) + "/health")[0] for s in PORTS}
    record("every call is signed", refused and all(n >= len(asked) for n in counted.values())
           and set(health.values()) == {"healthy"} and set(signed.values()) == {200},
           f"{len(answers)} unsigned calls, {len(asked)} to each grange: "
           f"{sorted({status for status, _ in answers.values()})}; signature_refusals {counted}; each container's "
           f"own health check: {sorted(set(health.values()))}; /health in a signed call: "
           f"{sorted(set(signed.values()))}")


def read_only_scenario() -> None:
    """R4.24, R5.47, R10.9: a read-only agent's key is made and its entry put
    to grange-a. Its signed call is answered by every grange within 5 s; its
    put is refused; and after its removal, sent to grange-a, its call is
    refused by every grange within 5 s."""
    reader = Lead(SHOP, "frolic-a", read_only=True)
    route = "/v1/mesh"
    own = reader.call_headers("GET", route)             # one signature, good at every grange of the group

    def answers() -> dict:
        return {s: http_json(api(s) + route, headers=own) for s in PORTS}

    def codes() -> list:
        return sorted({(status, (body or {}).get("refusal_reason")) for status, body in answers().values()})

    before = codes()
    presign("/v1/key", "PUT", reader.entry)
    at = time.monotonic()
    taken = put("grange-a", "/v1/key", reader.entry)
    t = wait_for(lambda: codes() == [(200, None)], 15, step=0.05)
    t = None if t is None else time.monotonic() - at
    rows = {s: [r for r in mesh(s).get("read_only_agents", []) if r["read_only_agent"] == reader.id] for s in PORTS}
    listed_everywhere = all(len(r) == 1 and r[0]["key_serial"] == 1 and r[0]["public_key_hash"] for r in rows.values())
    on_no_board = nowhere(reader.id)
    # A put under its key: a statement it signs for itself, in a call it signs.
    statement = SHOP.statement(reader.id, "default", 1, 1, [], signed_as=reader.id)
    status, body = http_json(api("grange-c") + "/v1/statement", "PUT", statement,
                             headers=reader.call_headers("PUT", "/v1/statement", json.dumps(statement).encode()))
    wrote = (status, (body or {}).get("refusal_reason"), (body or {}).get("signer_kinds_allowed"))
    removal = reader.removal()
    presign("/v1/key", "DELETE", removal)
    own = reader.call_headers("GET", route)             # signed afresh, so that its age is not what refuses it
    at = time.monotonic()
    sent = http_json(api("grange-a") + "/v1/key", "DELETE", removal)[0]
    gone = wait_for(lambda: codes() == [(401, "key_removed")], 15, step=0.05)
    gone = None if gone is None else time.monotonic() - at
    record("a read-only agent's key",
           before == [(401, "no_key_entry")] and taken == 204 and t is not None and t <= 5 and listed_everywhere
           and on_no_board and wrote == (403, "key_kind_not_allowed", ["lead_agent", "superuser"]) and sent == 204
           and gone is not None and gone <= 5,
           f"before its entry is put, its call: {before}; its entry put to grange-a: {taken}, its call answered by "
           f"all five after {took(t)} (bound 5s), listed by all five: {listed_everywhere}, on no board: "
           f"{on_no_board}; its put: {wrote[0]} {wrote[1]}; its removal sent to grange-a: {sent}, its call refused "
           f"by all five after {took(gone)} (bound 5s)")


def kill_scenario() -> None:
    service = "grange-b"
    lead = LEADS["lead-b"]                              # its statements were put to grange-b
    docker("kill", container(service))
    bound = EXPIRE_SECONDS + 15
    t = wait_for(lambda: gone_from_every_list(service), bound + 30, step=0.5)
    why = forgotten_as(service)
    kept = all((board(s) or {}).get(lead.id, {}).get("agents") == lead.agents for s in others(service))
    record("kill one grange", t is not None and t <= bound and why == "expired" and kept,
           f"gone from every list of granges after {'never' if t is None else f'{t:.1f}s'} (bound {bound}s); "
           f"forgotten on grange-a as {why}; the statement put to it still on the other four boards: {kept}")
    docker("start", container(service))
    wait_for(lambda: in_every_list(service), 60)


def restart_scenario() -> None:
    service = "grange-d"
    was = {s: next((p["entry"]["incarnation"] for p in mesh(s).get("peers", [])
                    if p["id"] == service and p["entry"]), 0) for s in others(service)}
    absent = []
    killed = time.monotonic()
    docker("kill", container(service))
    docker("start", container(service))
    served = restored = None

    def new_everywhere() -> bool:
        for s in others(service):
            now = next((p["entry"]["incarnation"] for p in mesh(s).get("peers", [])
                        if p["id"] == service and p["entry"]), 0)
            if now <= was[s]:
                return False
        return True

    def all_back() -> bool:
        """Its own boards show what grange-a's show, in both groups."""
        return all(shows(service, CURRENT[lead]) for lead in ("lead-a", "lead-b", "lead-s"))

    listed_again = None
    while time.monotonic() - killed < 40:
        for s in others(service):
            ids = listed(s)
            if ids is not None and service not in ids:
                absent.append((round(time.monotonic() - killed, 1), s))
        if served is None and serving(service):
            served = time.monotonic()
        if served is not None and listed_again is None and new_everywhere():
            listed_again = time.monotonic() - served
        if served is not None and restored is None and all_back():
            restored = time.monotonic() - served
        if listed_again is not None and restored is not None:
            break
        time.sleep(0.1)
    if served is None:
        return record("kill, serving again within 20 s", False, "never served again")
    ok = (served - killed <= 20 and listed_again is not None and listed_again <= 5 and not absent
          and restored is not None and restored <= 5)
    record("kill, serving again within 20 s", ok,
           f"served {served - killed:.1f}s after the kill; new incarnation in every list {took(listed_again)} later "
           f"(bound 5s); absent from a list {len(absent)} time(s); the statements of three lead agents, in two "
           f"groups, back on its own boards {took(restored)} after it served (bound 5s), with nobody putting one")


def clean_stop_scenario() -> None:
    service = "grange-c"
    started = time.monotonic()
    docker("stop", "-t", "10", container(service))
    stopped = time.monotonic() - started
    t = wait_for(lambda: gone_from_every_list(service), 10, step=0.05)
    total = None if t is None else stopped + t
    why = forgotten_as(service)
    record("clean stop", total is not None and total <= 3 and why == "left",
           f"gone from every list {took(total)} after SIGTERM "
           f"(bound 3s; docker stop took {stopped:.2f}s); forgotten on grange-a as {why}")
    docker("start", container(service))
    wait_for(lambda: in_every_list(service), 60)


def pause_scenario() -> None:
    service = "grange-b"
    docker("pause", container(service))
    removed = wait_for(lambda: gone_from_every_list(service), EXPIRE_SECONDS + 30, step=0.5)
    time.sleep(5)                                       # well past EXPIRE_SECONDS
    docker("unpause", container(service))
    t = wait_for(lambda: in_every_list(service), 20, step=0.1)
    ok = removed is not None and t is not None and t <= 5
    record("pause past EXPIRE_SECONDS, then unpause", ok,
           f"removed after {'never' if removed is None else f'{removed:.1f}s'}; readmitted "
           f"{took(t)} after unpause (bound 5s)")


def gossip_from(service: str, target: str, group: str = "default", superuser: str = ""):
    """(status, body) of what `target` answers a repair request sent from
    inside `service`, under that grange's own id. `superuser` is the key hash
    the request names: the group's by default, None for none."""
    if superuser == "":
        superuser = key_hash(SHOP.superusers["default"])
    top = {"proto": 5, "group": {"name": group, "group_superuser_public_key_hash": superuser,
                                 "sending_grange": service, "granges": {}, "lead_agent_digest": {},
                                 "read_only_agent_digest": {}, "key_entries": [], "lead_agent_statements": []}}
    probe = ("import json,urllib.request,urllib.error\n"
             f"b=json.dumps({top!r}).encode()\n"
             f"r=urllib.request.Request('http://{target}:7789/v1/gossip',data=b,method='POST')\n"
             "try:\n  a=urllib.request.urlopen(r,timeout=3); print(a.status); print(a.read().decode())\n"
             "except urllib.error.HTTPError as e:\n  print(e.code); print(e.read().decode())\n"
             "except OSError:\n  print(0)\n")
    out = run(["docker", "exec", container(service), "python3", "-c", probe], check=False).stdout.splitlines()
    try:
        said = json.loads(out[1]) if len(out) > 1 and out[1] else None
    except ValueError:
        said = None
    return int(out[0]) if out else 0, said


def stale_scenario() -> None:
    service = "grange-e"
    before, _ = gossip_from("grange-a", service)
    status, _ = http_json(f"{MOCK}/control/tag", "POST", {"sha": "f" * 40}, signed=False)
    if status != 200:
        return record("stale image", False, "could not move the mock tag")
    went_stale = wait_for(lambda: http_json(api(service) + "/health")[0] == 503, 15, step=0.2)
    gossip, _ = gossip_from("grange-a", service)
    bound = EXPIRE_SECONDS + 15
    aged = wait_for(lambda: gone_from_every_list(service), bound + 30, step=0.5)
    ok = before == 200 and went_stale is not None and gossip == 503 and aged is not None and aged <= bound
    record("stale image", ok,
           f"gossip {before} before, {gossip} after the tag moved; stale after "
           f"{'never' if went_stale is None else f'{went_stale:.1f}s'}; aged out of every list after "
           f"{'never' if aged is None else f'{aged:.1f}s'} (bound {bound}s)")


def fanout_scenario() -> None:
    """The change scenario again where no grange has every other for a
    neighbour, so a statement is forwarded over real sockets. The stack is
    new, so the key entry is put again first."""
    lead = LEADS["lead-a"]
    put("grange-c", "/v1/key", lead.entry)
    t = wait_for(lambda: all(remembered(s, lead.id) == lead.key_serial for s in PORTS), 15, step=0.05)
    if t is None:
        return record("change with FANOUT=2", False, "the key entry never reached all five")
    statement_scenario("change with FANOUT=2", service="grange-c")


def main() -> int:
    global SHOP
    SHOP = Workshop()
    logs = ""
    try:
        compose_scenario()
        hardening_scenario()
        make_keys()
        up()
        key_scenario()
        statement_scenario("a statement put to one grange")
        roaming_scenario()
        tool_scenario()
        views_scenario()
        other_group_scenario()
        other_superuser_scenario()
        forged_scenario()
        second_group_scenario()
        expiry_scenario()
        higher_serial_scenario()
        removal_scenario()
        encrypted_port_scenario()
        unsigned_scenario()
        read_only_scenario()
        kill_scenario()
        restart_scenario()
        clean_stop_scenario()
        pause_scenario()
        stale_scenario()
        up(fanout="2")
        fanout_scenario()
    except Exception as e:
        record("harness", False, f"{type(e).__name__}: {e}")
    finally:
        logs = run(COMPOSE + ["logs", "--no-color", "--tail", "40"], check=False).stdout
        down()
        SHOP.close()
    width = max(len(n) for n, _, _ in RESULTS)
    print("\n" + "-" * 100)
    for name, ok, detail in RESULTS:
        print(f"{'PASS' if ok else 'FAIL'}  {name.ljust(width)}  {detail}")
    print("-" * 100)
    failed = [n for n, ok, _ in RESULTS if not ok]
    if failed:
        print("\nlast log lines:\n" + logs[-6000:])
    print(f"{len(RESULTS) - len(failed)} passed, {len(failed)} failed; {SHOP.signatures} calls signed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
