#!/usr/bin/env python3
"""Drives the plain-network harness (R10.2, plan phase 4) and times it.

Brings up compose.plain.yml (five granges, grange-a to grange-e, and a mock
GitHub), runs a fake farm against each, then the scenarios below, prints a
table, tears the stack down, and exits non-zero on any failure. Timings are
the defaults, so a full run takes several minutes. Host-side, Python 3.9 or
later, standard library only (R8.8). Run it with `make test-plain`.

  scenario                         pass condition
  change on one grange             visible on all five boards within 5 s
  fake farm goes silent            farm_stale within FARM_STALE_SECONDS + 5 s, agents kept
  kill one grange                  gone from all boards within EXPIRE_SECONDS + 15 s
  kill, serving again within 20 s  new incarnation on all boards within 5 s of serving,
                                   never absent from a board in between
  a key entry back after a restart that grange's key entry on all boards again within 5 s
                                   of serving, with nobody putting it
  clean stop                       gone from all boards within 3 s
  pause past EXPIRE_SECONDS        removed, then readmitted within 5 s of unpause
  stale image                      gossip answers 503 and the grange ages out
  change with FANOUT=2             visible on all five boards within 5 s

and, for the views of requirements section 5.5 (R10.6, R9.14):

  only the grange reaches the      the compose file publishes one port and mounts the
  sidecar                          socket's volume in the sidecar and the grange only
  each grange's mesh               /v1/mesh lists the other four with their roles and
                                   rising counts; /v1/mesh/gossip gives another grange's
                                   record whole beside a digest of all five; in plain mode
                                   /v1/tailnet says there is no sidecar and a ping answers 502
  a grange in another group        its refused request shows in /v1/mesh refusals
  a grange with another super      its request is refused with 409 and counted as
  user key                         rejected.superuser
  kill one grange                  it is in the others' forgotten list as expired
  clean stop                       it is in the others' forgotten list as left

and, for key entries (R5.29, R5.33):
  a key entry put to one grange    its key on all five boards within 5 s; an entry signed
                                   with another key is refused with 403
and, for hardening (R10.7):

  the containers are hardened      the deployment's compose file carries the settings of
                                   R8.10 to R8.12 and an image named by digest, and the
                                   headscale lab's carries the same
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fake_farm import FakeFarm  # noqa: E402

HERE = Path(__file__).resolve().parent.parent           # docker/
PROJECT = "agent-grange-plain"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.plain.yml")]
PORTS = {"grange-a": 17881, "grange-b": 17882, "grange-c": 17883, "grange-d": 17884, "grange-e": 17885}
MOCK = "http://127.0.0.1:17890"
EXPIRE_SECONDS = 60
FARM_STALE_SECONDS = 60
KEYS = json.loads((HERE / "tools" / "scenario_keys.json").read_text())      # made once; see its "about"
FARMS: dict = {}
RESULTS: list = []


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
    out = run(["docker", "image", "inspect", "agent-grange:local", "--format",
               "{{range .Config.Env}}{{println .}}{{end}}"]).stdout
    for line in out.splitlines():
        if line.startswith("GIT_COMMIT="):
            return line.split("=", 1)[1]
    raise RuntimeError("agent-grange:local has no GIT_COMMIT; run `make build`")


def http_json(url: str, method: str = "GET", body=None, timeout: float = 3):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None
    except OSError:
        return 0, None


def board(service: str):
    """grange id -> board entry, or None if the grange is not answering."""
    status, body = http_json(f"http://127.0.0.1:{PORTS[service]}/v1/agents", timeout=2)
    if status != 200 or body is None:
        return None
    return {g["grange"]: g for g in body["granges"]}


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
    RESULTS.append((name, ok, detail))
    say(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


def others(service: str):
    return [s for s in PORTS if s != service]


def mesh(service: str) -> dict:
    """GET /v1/mesh, or {} if the grange is not answering."""
    status, body = http_json(f"http://127.0.0.1:{PORTS[service]}/v1/mesh", timeout=2)
    return body if status == 200 and body else {}


def forgotten_as(service: str, on: str = "grange-a"):
    """Why `on` says it forgot `service`, or None."""
    return {f["id"]: f["why"] for f in mesh(on).get("forgotten", [])}.get(service)


def visible_everywhere(service: str, state: str, among=None) -> bool:
    for s in (among or others(service)):
        b = board(s)
        if b is None or service not in b:
            return False
        if not any(a["state"] == state for a in b[service]["agents"]):
            return False
    return True


def gone_everywhere(service: str) -> bool:
    for s in others(service):
        b = board(s)
        if b is None or service in b:
            return False
    return True


# ------------------------------------------------------------------- the stack

def up(fanout: str = "") -> None:
    env = {"PLAIN_COMMIT": image_commit(), "PLAIN_FANOUT": fanout,
           "PLAIN_SUPERUSER_PUBLIC_KEY": KEYS["superuser_public_key"]}
    say(f"bringing up {PROJECT}{' with FANOUT=' + fanout if fanout else ''}")
    run(COMPOSE + ["up", "-d", "--wait", "--force-recreate"], env=env, timeout=240)
    for s, port in PORTS.items():
        if s not in FARMS:
            FARMS[s] = FakeFarm(f"http://127.0.0.1:{port}", owner=s).start()
        else:
            FARMS[s].resume()
    t = wait_for(lambda: all((board(s) or {}).keys() >= set(PORTS) for s in PORTS), 90)
    if t is None:
        raise RuntimeError("the five granges never saw each other")
    say(f"all five boards full after {t:.1f}s")


def down() -> None:
    for farm in FARMS.values():
        farm.stop()
    run(COMPOSE + ["down", "-t", "3"], check=False, timeout=120)


def docker(*args) -> None:
    run(["docker", *args], timeout=60)


def serving(service: str) -> bool:
    return http_json(f"http://127.0.0.1:{PORTS[service]}/health", timeout=1)[0] == 200


# ------------------------------------------------------------------- scenarios

def compose_services(name: str) -> dict:
    """The services of a compose file, as compose itself reads them."""
    res = run(["docker", "compose", "-f", str(HERE / name), "config", "--format", "json"],
              env={"GRANGE_ID": "check"})
    return json.loads(res.stdout).get("services", {})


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


def compose_scenario() -> None:
    """R9.14, against the compose file a deployment uses: one published port,
    the local API's on loopback, and the socket's volume in two services."""
    try:
        services = compose_services("docker-compose.yml")
    except Exception as e:
        return record("only the grange reaches the sidecar", False, f"compose config failed: {e}")
    ports = [(name, p.get("host_ip"), p.get("target")) for name, s in services.items() for p in s.get("ports") or []]
    socket_users = sorted(name for name, s in services.items()
                          if any(v.get("source") == "tailscale-socket" for v in s.get("volumes") or []))
    host_paths = [(name, v.get("source")) for name, s in services.items()
                  for v in s.get("volumes") or [] if v.get("type") == "bind"]
    ok = ports == [("tailscale", "127.0.0.1", 8080)] and socket_users == ["grange", "tailscale"] and not host_paths
    record("only the grange reaches the sidecar", ok,
           f"published {ports}; socket volume in {socket_users}; host paths mounted {host_paths}")


def views_scenario() -> None:
    """Every grange is every other's neighbour here: FANOUT is 5 and there are four others."""
    def whole(service: str) -> bool:
        peers = mesh(service).get("peers", [])
        return ({p["id"] for p in peers} == set(others(service))
                and sorted(p["role"] for p in peers) == ["neighbour"] * 3 + ["successor"]
                and all(p["record"] is not None and p["last_ok_age_s"] is not None for p in peers))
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
    status, tailnet = http_json(f"http://127.0.0.1:{PORTS['grange-a']}/v1/tailnet")
    no_sidecar = status == 200 and tailnet["state"] == "unknown" and not tailnet["reachable"] and not tailnet["devices"]
    ping = http_json(f"http://127.0.0.1:{PORTS['grange-a']}/v1/tailnet/ping?peer=grange-b", "POST")[0]
    url = f"http://127.0.0.1:{PORTS['grange-a']}/v1/mesh/gossip"
    status, carried = http_json(url + "?grange=grange-b")                     # R5.36
    bodies = (carried or {}).get("records", [])
    farmed = sorted(name for name, _ in FARMS["grange-b"].agents)
    whole_record = (status == 200 and carried["from"] == "grange-a" and sorted(carried["digest"]) == sorted(PORTS)
                    and [r["grange"] for r in bodies] == ["grange-b"]
                    and sorted(a["name"] for a in bodies[0]["agents"]) == farmed)
    no_id = http_json(url)[0]
    record("each grange's mesh", t is not None and rising and no_sidecar and ping == 502 and whole_record
           and no_id == 400,
           f"four bound peers with records on all five after {'never' if t is None else f'{t:.1f}s'}; "
           f"requests sent in 7s: {[after[s] - before[s] for s in PORTS]}; "
           f"/v1/mesh/gossip for grange-b: {status}, {len(bodies)} record(s), {len((carried or {}).get('digest', {}))} "
           f"digest entries, and {no_id} with no id; "
           f"/v1/tailnet in plain mode: {tailnet and tailnet.get('state')}; ping: {ping}")


def other_group_scenario() -> None:
    before = mesh("grange-a").get("rejected", {}).get("group", 0)
    answered = gossip_status_from("grange-b", "grange-a", group="another-team")
    m = mesh("grange-a")
    rows = [r for r in m.get("refusals", []) if r["kind"] == "group"]
    ok = (answered == 409 and m.get("rejected", {}).get("group", 0) == before + 1 and len(rows) == 1
          and rows[0]["status"] == 409 and rows[0]["address"] == "grange-b:7789")
    record("a grange in another group", ok,
           f"answered {answered}; rejected.group {before} -> {m.get('rejected', {}).get('group')}; refusals {rows}")


def other_superuser_scenario() -> None:
    """R5.34: the same probe, in the right group, with another super user key's hash."""
    before = mesh("grange-a").get("rejected", {}).get("superuser", 0)
    answered = gossip_status_from("grange-b", "grange-a", superuser=KEYS["another_superuser_public_key_hash"])
    none = gossip_status_from("grange-b", "grange-a", superuser=None)
    m = mesh("grange-a")
    rows = [r for r in m.get("refusals", []) if r["kind"] == "superuser"]
    ok = (answered == 409 and none == 409 and m.get("rejected", {}).get("superuser", 0) == before + 2
          and len(rows) == 1 and rows[0]["status"] == 409 and rows[0]["count"] == 2)
    record("a grange with another super user key", ok,
           f"answered {answered}, and {none} with none; rejected.superuser {before} -> "
           f"{m.get('rejected', {}).get('superuser')}; refusals {rows}")


def key_scenario() -> None:
    """R5.29, R5.33: an entry put to grange-a reaches every board, and one that
    the harness's super user did not sign is refused. R4.14: an entry with a
    higher serial replaces it everywhere, and the first is then refused."""
    url = f"http://127.0.0.1:{PORTS['grange-a']}/v1/key"
    refused = http_json(url, "PUT", KEYS["signed_by_another"])[0]
    untouched = all((board(s) or {}).get("grange-a", {}).get("key", 0) is None for s in PORTS)
    taken = http_json(url, "PUT", KEYS["entry"])[0]
    t = wait_for(lambda: all((board(s) or {}).get("grange-a", {}).get("key") == KEYS["entry"] for s in PORTS),
                 15, step=0.05)
    record("a key entry put to one grange", refused == 403 and untouched and taken == 204 and t is not None and t <= 5,
           f"signed with another key: {refused}; signed by the super user: {taken}, on all five boards after "
           f"{'never' if t is None else f'{t:.2f}s'} (bound 5s)")

    def later_everywhere() -> bool:
        return all((board(s) or {}).get("grange-a", {}).get("key") == KEYS["later_entry"] for s in PORTS)

    later = http_json(url, "PUT", KEYS["later_entry"])[0]
    t = wait_for(later_everywhere, 15, step=0.05)
    back = http_json(url, "PUT", KEYS["entry"])[0]
    time.sleep(1)                                   # long enough for a wrongly taken entry to have gone round
    record("a key entry with a higher serial", later == 204 and t is not None and t <= 5 and back == 409
           and later_everywhere(),
           f"serial 2: {later}, on all five boards after {'never' if t is None else f'{t:.2f}s'} (bound 5s); "
           f"serial 1 put again: {back}")

    # R5.30, R5.37: an entry for grange-d, put to grange-a, is carried to grange-d, whose record then shows it
    # everywhere. The restart scenario kills grange-d later and looks for the entry to come back by itself.
    carried = http_json(url, "PUT", KEYS["entry_for_d"])[0]
    t = wait_for(lambda: key_everywhere("grange-d", KEYS["entry_for_d"]), 15, step=0.05)
    listed = [e for e in mesh("grange-a").get("key_entries", []) if e["grange"] == "grange-d"]
    record("a key entry put to another grange", carried == 204 and t is not None and t <= 5
           and listed == [{"grange": "grange-d", "key_serial": 1, "in_record": True}]
           and (board("grange-a") or {}).get("grange-a", {}).get("key") == KEYS["later_entry"],
           f"put to grange-a for grange-d: {carried}, on all five boards after "
           f"{'never' if t is None else f'{t:.2f}s'} (bound 5s); grange-a remembers {listed}")


def key_everywhere(service: str, entry: dict) -> bool:
    """Every board, the grange's own included, shows `entry` as that grange's key."""
    return all((board(s) or {}).get(service, {}).get("key") == entry for s in PORTS)


def change_scenario(name: str, service: str = "grange-a") -> None:
    farm = FARMS[service]
    new = "waiting" if farm.agents[0][1] != "waiting" else "busy"
    farm.set([(farm.agents[0][0], new)])
    t = wait_for(lambda: visible_everywhere(service, new), 15, step=0.05)
    record(name, t is not None and t <= 5, f"{'never' if t is None else f'{t:.2f}s'} (bound 5s)")


def farm_silent_scenario() -> None:
    service = "grange-c"
    FARMS[service].silence()
    bound = FARM_STALE_SECONDS + 5

    def flagged():
        b = board("grange-a")
        return bool(b and service in b and b[service]["farm_stale"] and b[service]["agents"])
    t = wait_for(flagged, bound + 30, step=0.5)
    FARMS[service].resume()
    record("fake farm goes silent", t is not None and t <= bound,
           f"farm_stale with agents kept after {'never' if t is None else f'{t:.1f}s'} (bound {bound}s)")
    wait_for(lambda: not (board("grange-a") or {}).get(service, {}).get("farm_stale", True), 10)


def kill_scenario() -> None:
    service = "grange-b"
    docker("kill", container(service))
    bound = EXPIRE_SECONDS + 15
    t = wait_for(lambda: gone_everywhere(service), bound + 30, step=0.5)
    why = forgotten_as(service)
    record("kill one grange", t is not None and t <= bound and why == "expired",
           f"gone from all boards after {'never' if t is None else f'{t:.1f}s'} (bound {bound}s); "
           f"forgotten on grange-a as {why}")
    docker("start", container(service))
    FARMS[service].resume()
    wait_for(lambda: all(service in (board(s) or {}) for s in others(service)), 60)


def restart_scenario() -> None:
    service = "grange-d"
    farm = FARMS[service]
    marker = f"after-restart-{int(time.time())}"
    absent = []
    farm.silence()
    killed = time.monotonic()
    docker("kill", container(service))
    docker("start", container(service))
    served = None
    while time.monotonic() - killed < 40:
        for s in others(service):
            b = board(s)
            if b is not None and service not in b:
                absent.append((round(time.monotonic() - killed, 1), s))
        if served is None and serving(service):
            served = time.monotonic()
            farm.set([(marker, "busy")])
            farm.resume()
        if served is not None and all(any(a["name"] == marker for a in (board(s) or {}).get(service, {})
                                          .get("agents", [])) for s in others(service)):
            break
        time.sleep(0.2)
    if served is None:
        return record("kill, serving again within 20 s", False, "never served again")
    t = time.monotonic() - served
    ok = served - killed <= 20 and t <= 5 and not absent
    record("kill, serving again within 20 s", ok,
           f"served {served - killed:.1f}s after the kill; new record on all boards {t:.2f}s later "
           f"(bound 5s); absent from a board {len(absent)} time(s)")
    # R5.31, R5.38: it started with no key entry, and nobody puts one. The granges it talks to remember its
    # entry and send it, so its record carries the entry again.
    back = wait_for(lambda: key_everywhere(service, KEYS["entry_for_d"]), 10, step=0.05)
    since = None if back is None else time.monotonic() - served
    record("a key entry back after a restart", since is not None and since <= 5,
           f"on all five boards {'never' if since is None else f'{since:.2f}s'} after it served again (bound 5s), "
           f"with nobody putting it")


def clean_stop_scenario() -> None:
    service = "grange-c"
    started = time.monotonic()
    docker("stop", "-t", "10", container(service))
    stopped = time.monotonic() - started
    t = wait_for(lambda: gone_everywhere(service), 10, step=0.05)
    total = None if t is None else stopped + t
    why = forgotten_as(service)
    record("clean stop", total is not None and total <= 3 and why == "left",
           f"gone from all boards {'never' if total is None else f'{total:.2f}s'} after SIGTERM "
           f"(bound 3s; docker stop took {stopped:.2f}s); forgotten on grange-a as {why}")
    docker("start", container(service))
    wait_for(lambda: all(service in (board(s) or {}) for s in others(service)), 60)


def pause_scenario() -> None:
    service = "grange-b"
    docker("pause", container(service))
    removed = wait_for(lambda: gone_everywhere(service), EXPIRE_SECONDS + 30, step=0.5)
    time.sleep(5)                                       # well past EXPIRE_SECONDS
    docker("unpause", container(service))
    t = wait_for(lambda: all(service in (board(s) or {}) for s in others(service)), 20, step=0.1)
    ok = removed is not None and t is not None and t <= 5
    record("pause past EXPIRE_SECONDS, then unpause", ok,
           f"removed after {'never' if removed is None else f'{removed:.1f}s'}; readmitted "
           f"{'never' if t is None else f'{t:.2f}s'} after unpause (bound 5s)")


def gossip_status_from(service: str, target: str, group: str = "default",
                       superuser=KEYS["superuser_public_key_hash"]) -> int:
    """The status `target` answers a repair request sent from inside `service`."""
    top = {"proto": 2, "group": group, "superuser_public_key_hash": superuser, "from": "probe",
           "digest": {}, "records": [], "key_entries": []}
    probe = ("import json,urllib.request,urllib.error\n"
             f"b=json.dumps({top!r}).encode()\n"
             f"r=urllib.request.Request('http://{target}:7789/v1/gossip',data=b,method='POST')\n"
             "try:\n  print(urllib.request.urlopen(r,timeout=3).status)\n"
             "except urllib.error.HTTPError as e:\n  print(e.code)\n"
             "except OSError:\n  print(0)\n")
    out = run(["docker", "exec", container(service), "python3", "-c", probe], check=False).stdout.strip()
    return int(out or 0)


def stale_scenario() -> None:
    service = "grange-e"
    before = gossip_status_from("grange-a", service)
    status, _ = http_json(f"{MOCK}/control/tag", "POST", {"sha": "f" * 40})
    if status != 200:
        return record("stale image", False, "could not move the mock tag")
    went_stale = wait_for(lambda: http_json(f"http://127.0.0.1:{PORTS[service]}/health")[0] == 503, 15, step=0.2)
    gossip = gossip_status_from("grange-a", service)
    bound = EXPIRE_SECONDS + 15
    aged = wait_for(lambda: gone_everywhere(service), bound + 30, step=0.5)
    ok = before == 200 and went_stale is not None and gossip == 503 and aged is not None and aged <= bound
    record("stale image", ok,
           f"gossip {before} before, {gossip} after the tag moved; stale after "
           f"{'never' if went_stale is None else f'{went_stale:.1f}s'}; aged out of all boards after "
           f"{'never' if aged is None else f'{aged:.1f}s'} (bound {bound}s)")


def main() -> int:
    try:
        compose_scenario()
        hardening_scenario()
        up()
        change_scenario("change on one grange")
        views_scenario()
        other_group_scenario()
        other_superuser_scenario()
        key_scenario()
        farm_silent_scenario()
        kill_scenario()
        restart_scenario()
        clean_stop_scenario()
        pause_scenario()
        stale_scenario()
        up(fanout="2")
        change_scenario("change with FANOUT=2", service="grange-c")
    except Exception as e:
        record("harness", False, f"{type(e).__name__}: {e}")
    finally:
        logs = run(COMPOSE + ["logs", "--no-color", "--tail", "40"], check=False).stdout
        down()
    width = max(len(n) for n, _, _ in RESULTS)
    print("\n" + "-" * 100)
    for name, ok, detail in RESULTS:
        print(f"{'PASS' if ok else 'FAIL'}  {name.ljust(width)}  {detail}")
    print("-" * 100)
    failed = [n for n, ok, _ in RESULTS if not ok]
    if failed:
        print("\nlast log lines:\n" + logs[-6000:])
    print(f"{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
