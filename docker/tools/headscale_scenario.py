#!/usr/bin/env python3
"""Drives the local headscale stack (R10.3, plan phase 6) and times it.

Brings up compose.headscale.yml (headscale, three sidecar and grange pairs,
and a fourth sidecar joined without the tag), runs a fake farm against each
grange, then the checks below, prints a table, tears down, and exits
non-zero on any failure. Host-side, Python 3.9 or later, standard library
only (R8.8). Run it with `make test-headscale`.

  check                              pass condition
  change over the tailnet            visible on all three boards within 5 s
  untagged device, ACL in place      cannot connect to any grange's gossip port
  gossip port binding                answers a grange on the tailnet address; refuses
                                     the bridge address from another container; not
                                     reachable from the host
  untagged device, ACL opened        connects, and the whois check alone refuses it with
                                     403, counted in rejected.identity (R5.13)

and, for the views of requirements section 5.5 (R10.6):

  the tailnet as each sidecar        /v1/tailnet lists the other two tagged devices and
  reports it                         not the untagged one, and says of its own device that
                                     it is online and tagged
  a ping between two sidecars        POST /v1/tailnet/ping, by id, is answered with a round
                                     trip, once the two granges have exchanged and so bound
                                     the id to its address (R6.19)
  the untagged device in refusals    its refused request is listed with a null address
  the control server stops           within 30 s /v1/tailnet says the sidecar is not online
                                     and its state is no-control, with the daemon still
                                     answering and its backend still Running (R5.26)

and, for hardening (R10.7), which every check above runs under:

  hardened, seen from inside         in a running sidecar no file can be created on the
                                     root filesystem, the capabilities are NET_ADMIN and
                                     NET_RAW and no others, and nothing can gain
                                     privilege; a grange has no capability at all

This driver asks the lab's own sidecars for their addresses with `docker exec`.
That is the one place this repository runs a command inside a sidecar, in
containers it created for the test (R9.14).
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fake_farm import FakeFarm  # noqa: E402
from scenario import http_json, run, say, wait_for  # noqa: E402

HERE = Path(__file__).resolve().parent.parent           # docker/
PROJECT = "agent-grange-headscale"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.headscale.yml")]
PORTS = {"a": 17981, "b": 17982, "c": 17983}
FARMS: dict = {}
RESULTS: list = []

# Run inside a sidecar's namespace: one gossip repair request to target:7789.
GOSSIP_PROBE = (
    "import json,sys,urllib.request,urllib.error\n"
    "b=json.dumps({'proto':2,'group':'default','superuser_public_key_hash':None,'from':'probe',"
    "'digest':{},'records':[],'key_entries':[]}).encode()\n"
    "r=urllib.request.Request('http://'+sys.argv[1]+':7789/v1/gossip',data=b,method='POST')\n"
    "try:\n  print(urllib.request.urlopen(r,timeout=4).status)\n"
    "except urllib.error.HTTPError as e:\n  print(e.code)\n"
    "except OSError as e:\n  print('unreachable', type(e).__name__)\n")


def record(name: str, ok: bool, detail: str) -> None:
    RESULTS.append((name, ok, detail))
    say(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


def compose(*args, env=None, timeout=300):
    return run(COMPOSE + list(args), env=env, timeout=timeout)


def container(service: str) -> str:
    return f"{PROJECT}-{service}-1"


def board(g: str):
    status, body = http_json(f"http://127.0.0.1:{PORTS[g]}/v1/agents", timeout=2)
    return {x["grange"]: x for x in body["granges"]} if status == 200 and body else None


def health(g: str) -> dict:
    return http_json(f"http://127.0.0.1:{PORTS[g]}/health", timeout=2)[1] or {}


def tailnet_ip(sidecar: str) -> str:
    out = run(["docker", "exec", container(sidecar), "tailscale", "--socket",
               "/var/run/tailscale/tailscaled.sock", "ip", "-4"]).stdout.strip()
    return out.splitlines()[0]


def bridge_ip(sidecar: str) -> str:
    return run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                container(sidecar)]).stdout.strip()


def probe_from(netns: str, target: str) -> str:
    """Gossip request from inside `netns` (a container name, or a network)."""
    network = f"container:{container(netns)}" if netns.startswith("ts-") else netns
    res = run(["docker", "run", "--rm", "--network", network, "--entrypoint", "python3",
               "agent-grange:local", "-c", GOSSIP_PROBE, target], check=False, timeout=60)
    return (res.stdout.strip() or res.stderr.strip()[-120:])


def up(policy: str = "") -> None:
    env = {"HEADSCALE_POLICY": policy} if policy else {}
    say(f"bringing up {PROJECT}{' with ' + policy if policy else ''}")
    compose("up", "-d", "--wait", env=env, timeout=300)


def visible_everywhere(g: str, state: str) -> bool:
    for other in PORTS:
        if other == g:
            continue
        b = board(other)
        if not b or g not in b or not any(a["state"] == state for a in b[g]["agents"]):
            return False
    return True


def main() -> int:
    logs = ""
    try:
        compose("down", "-v", "-t", "3", timeout=120)
        up()
        for g, port in PORTS.items():
            FARMS[g] = FakeFarm(f"http://127.0.0.1:{port}", owner=g).start()
        t = wait_for(lambda: all((board(g) or {}).keys() >= set(PORTS) for g in PORTS), 90)
        if t is None:
            raise RuntimeError("the three granges never found each other by tag")
        say(f"all three boards full after {t:.1f}s")
        disc = {g: health(g).get("peers_discovered") for g in PORTS}
        record("tag discovery", all(v == 2 for v in disc.values()),
               f"peers_discovered {disc} (the untagged device is not among them)")

        # change over the tailnet
        FARMS["a"].set([("a-pr-1 task", "waiting")])
        t = wait_for(lambda: visible_everywhere("a", "waiting"), 15, step=0.05)
        record("change over the tailnet", t is not None and t <= 5,
               f"{'never' if t is None else f'{t:.2f}s'} (bound 5s)")

        ips = {g: tailnet_ip(f"ts-{g}") for g in PORTS}

        # the views of section 5.5, over real sidecars
        stranger = tailnet_ip("ts-x")
        views = {g: http_json(f"http://127.0.0.1:{PORTS[g]}/v1/tailnet", timeout=6)[1] or {} for g in PORTS}
        listed = {g: sorted(d["ip"] for d in v.get("devices", [])) for g, v in views.items()}
        ok = all(v.get("state") == "ok" and v.get("reachable") and v.get("ip") == ips[g]
                 and v.get("online") is True and v.get("tagged") is True
                 and listed[g] == sorted(ip for o, ip in ips.items() if o != g) for g, v in views.items())
        record("the tailnet as each sidecar reports it", ok and all(stranger not in ds for ds in listed.values()),
               f"states {[v.get('state') for v in views.values()]}; "
               f"online and tagged {[(v.get('online'), v.get('tagged')) for v in views.values()]}; "
               f"devices {listed}; untagged {stranger}")

        # The ping is by id, and an id is bound to an address only by an exchange between
        # the two granges themselves (R6.19). A full board does not mean that has happened:
        # `a` can hold b's record from `c`. A grange that started before a peer was
        # listening marks its address failed and tries it again after its next discovery
        # refresh (R6.20), so this waits up to two of them. Without the wait the ping was
        # answered 404 now and then.
        def b_is_bound_on_a() -> bool:
            mesh = http_json(f"http://127.0.0.1:{PORTS['a']}/v1/mesh", timeout=2)[1] or {}
            return any(p.get("id") == "b" for p in mesh.get("peers", []))
        bound = wait_for(b_is_bound_on_a, 75, step=0.5)
        status, pong = http_json(f"http://127.0.0.1:{PORTS['a']}/v1/tailnet/ping?peer=b", "POST", timeout=6)
        pong = pong or {}
        record("a ping between two sidecars",
               bound is not None and status == 200 and pong.get("ok") is True
               and isinstance(pong.get("latency_ms"), (int, float))
               and pong.get("path") in ("direct", "derp", "peer_relay") and pong.get("address") == f"{ips['b']}:7789",
               f"b bound to its address on a after {'never' if bound is None else f'{bound:.1f}s'} (bound 75s); "
               f"{status}: {pong}")

        # hardening, seen from inside a running sidecar and a running grange (R10.7)
        look = "touch {} 2>&1; grep -E '^(CapEff|NoNewPrivs)' /proc/1/status"
        side = run(["docker", "exec", container("ts-a"), "sh", "-c", look.format("/usr/local/bin/probe")],
                   check=False).stdout
        gr = run(["docker", "exec", container("grange-a"), "sh", "-c", look.format("/app/probe")],
                 check=False).stdout
        net_admin_and_raw = "CapEff:\t0000000000003000"          # bits 12 and 13
        ok = ("Read-only file system" in side and net_admin_and_raw in side and "NoNewPrivs:\t1" in side
              and "Read-only file system" in gr and "CapEff:\t0000000000000000" in gr and "NoNewPrivs:\t1" in gr)
        record("hardened, seen from inside", ok,
               f"sidecar: {' | '.join(side.split(chr(10)))[:200]}; grange: {' | '.join(gr.split(chr(10)))[:200]}")

        # untagged device with the ACL in place
        blocked = {g: probe_from("ts-x", ip) for g, ip in ips.items()}
        record("untagged device, ACL in place", all(v.startswith("unreachable") for v in blocked.values()),
               f"from laptop-two: {blocked}")

        # binding: tailnet address yes, bridge address no, host no
        from_b = probe_from("ts-b", ips["a"])
        net = f"{PROJECT}_tailnet-lab"
        from_bridge = probe_from(net, bridge_ip("ts-a"))
        host = http_json("http://127.0.0.1:7789/v1/gossip", "POST", {}, timeout=2)[0]
        ok = from_b == "200" and from_bridge.startswith("unreachable") and host == 0
        record("gossip port binding", ok,
               f"grange-b to a's tailnet address: {from_b}; bridge address from another container: "
               f"{from_bridge}; host loopback: {'no answer' if host == 0 else host}")

        # untagged device with the ACL opened: the whois check alone must refuse it
        before = health("a").get("rejected", {}).get("identity", 0)
        up(policy="policy-open.hujson")
        got = {}

        def reached():
            got["a"] = probe_from("ts-x", ips["a"])
            return got["a"] == "403"
        t = wait_for(reached, 90, step=2)
        after = health("a").get("rejected", {}).get("identity", 0)
        record("untagged device, ACL opened", t is not None and after > before,
               f"laptop-two to a: {got.get('a')}; rejected.identity {before} -> {after}")
        rows = [r for r in (http_json(f"http://127.0.0.1:{PORTS['a']}/v1/mesh", timeout=3)[1] or {}).get("refusals", [])
                if r["source"] == stranger]
        record("the untagged device in refusals",
               len(rows) == 1 and rows[0]["kind"] == "identity" and rows[0]["status"] == 403
               and rows[0]["address"] is None and rows[0]["count"] >= 1, f"{rows}")

        # The control server stops (R5.26). This is the last check: nothing after it needs headscale.
        compose("stop", "-t", "3", "headscale", timeout=60)
        seen = {}

        def no_control() -> bool:
            seen["view"] = http_json(f"http://127.0.0.1:{PORTS['a']}/v1/tailnet", timeout=6)[1] or {}
            return seen["view"].get("state") == "no-control" and seen["view"].get("online") is False
        t = wait_for(no_control, 60, step=1)
        view = seen["view"]
        record("the control server stops",
               t is not None and t <= 30 and view.get("reachable") is True and view.get("backend") == "Running"
               and view.get("tagged") is True,
               f"state {view.get('state')}, online {view.get('online')} after "
               f"{'never' if t is None else f'{t:.1f}s'} (bound 30s); reachable {view.get('reachable')}, "
               f"backend {view.get('backend')}, tagged {view.get('tagged')}, health {view.get('health')}")
    except Exception as e:
        record("harness", False, f"{type(e).__name__}: {e}")
    finally:
        for farm in FARMS.values():
            farm.stop()
        logs = run(COMPOSE + ["logs", "--no-color", "--tail", "30"], check=False).stdout
        if not os.environ.get("KEEP_STACK"):
            compose("down", "-v", "-t", "3", timeout=120)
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
