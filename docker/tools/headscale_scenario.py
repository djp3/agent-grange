#!/usr/bin/env python3
"""Drives the local headscale stack (R10.3, plan phase 6) and times it.

Makes keys for the run, brings up compose.headscale.yml (headscale, three
sidecar and grange pairs, and a fourth sidecar joined without the tag), plays
a lead agent with the program that signs statements (R8.17), runs the checks
below, prints a table, tears down, and exits non-zero on any failure.
Host-side, Python 3.9 or later, standard library only (R8.8); the keys are
made and used inside the image (tools/lead_agents.py). Run it with
`make test-headscale`. GRANGE_IMAGE names another image to run than
agent-grange:local.

  check                              pass condition
  change over the tailnet            a lead agent's statement, and then a changed one,
                                     visible on all three boards within 5 s
  untagged device, ACL in place      cannot connect to any grange's gossip port
  gossip port binding                answers a grange on the tailnet address; refuses
                                     the bridge address from another container; not
                                     reachable from the host
  untagged device, ACL opened        connects, and the whois check alone refuses it with
                                     403, counted in rejected.identity (R5.13)

and, for signed calls (R10.9), which the driver's own calls all are, signed
with the super user key it made for the run, and sent through a relay in a
container of the image to each grange's encrypted port, held to the TLS key
the grange's log gives (R10.10, tools/tls_relay.py):

  every call is signed               at the sidecar's address, where a published port leads,
                                     an unsigned call is refused with 401, /health included,
                                     while each grange's own health check, on its loopback
                                     and encrypted, finds it healthy (R5.46, R5.48)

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

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scenario  # noqa: E402
from lead_agents import IMAGE, Lead, Workshop  # noqa: E402
from scenario import http_json, key_hash, run, say, took, wait_for  # noqa: E402

HERE = Path(__file__).resolve().parent.parent           # docker/
PROJECT = "agent-grange-headscale"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.headscale.yml")]
PORTS = {"a": 17981, "b": 17982, "c": 17983}
RESULTS: list = []
SHOP: Workshop = None                                   # made in main()

# Run inside a sidecar's namespace: one gossip repair request to target:7789, naming the
# group's super user key by its hash and the sending grange by the id given.
GOSSIP_PROBE = (
    "import json,sys,urllib.request,urllib.error\n"
    "b=json.dumps({'proto':5,'group':{'name':'default','group_superuser_public_key_hash':sys.argv[2],"
    "'sending_grange':sys.argv[3],'granges':{},'lead_agent_digest':{},'read_only_agent_digest':{},'key_entries':[],"
    "'lead_agent_statements':[]}}).encode()\n"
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
    """lead agent id -> what the board shows for it, or None if the grange is not answering."""
    status, body = http_json(f"http://127.0.0.1:{PORTS[g]}/v1/agents", timeout=2)
    if status != 200 or not body:
        return None
    return {x["lead_agent"]: x for group in body["groups"] for x in group["lead_agents"]}


def mesh(g: str) -> dict:
    return http_json(f"http://127.0.0.1:{PORTS[g]}/v1/mesh", timeout=3)[1] or {}


def granges_listed(g: str) -> set:
    """The ids in a grange's list of granges."""
    return {p["id"] for p in mesh(g).get("peers", []) if p["entry"] is not None}


def shows(g: str, statement: dict) -> bool:
    signed = statement["signed"]
    entry = (board(g) or {}).get(signed["lead_agent"])
    return (entry is not None and entry["statement_serial"] == signed["statement_serial"]
            and entry["agents"] == signed["agents"])


def health(g: str) -> dict:
    return http_json(f"http://127.0.0.1:{PORTS[g]}/health", timeout=2)[1] or {}


def tailnet_ip(sidecar: str) -> str:
    out = run(["docker", "exec", container(sidecar), "tailscale", "--socket",
               "/var/run/tailscale/tailscaled.sock", "ip", "-4"]).stdout.strip()
    return out.splitlines()[0]


def bridge_ip(sidecar: str) -> str:
    return run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                container(sidecar)]).stdout.strip()


def probe_from(netns: str, target: str, sender: str = "probe") -> str:
    """Gossip request from inside `netns` (a container name, or a network)."""
    network = f"container:{container(netns)}" if netns.startswith("ts-") else netns
    res = run(["docker", "run", "--rm", "--network", network, "--entrypoint", "python3",
               IMAGE, "-c", GOSSIP_PROBE, target, key_hash(SHOP.superusers["default"]), sender],
              check=False, timeout=60)
    return (res.stdout.strip() or res.stderr.strip()[-120:])


def up(policy: str = "") -> None:
    env = {"GRANGE_IMAGE": IMAGE, "LAB_GROUPS": json.dumps({"default": SHOP.superusers["default"]})}
    if policy:
        env["HEADSCALE_POLICY"] = policy
    say(f"bringing up {PROJECT} from {IMAGE}{' with ' + policy if policy else ''}")
    compose("up", "-d", "--wait", env=env, timeout=300)
    held = scenario.hold_to_logged_keys({g: container(f"grange-{g}") for g in PORTS},
                                        {g: f"ts-{g}:8080" for g in PORTS}, relay="http://127.0.0.1:17980")
    say(f"the relay holds each grange to the TLS key its log gives: {len(set(held.values()))} keys")


def put_and_time(g: str, statement: dict):
    """(status, seconds until all three boards show the statement, or None)."""
    scenario.presign("/v1/statement", "PUT", statement)     # signed before the clock starts (R5.44)
    at = time.monotonic()
    status = http_json(f"http://127.0.0.1:{PORTS[g]}/v1/statement", "PUT", statement)[0]
    t = wait_for(lambda: all(shows(o, statement) for o in PORTS), 15, step=0.05)
    return status, None if t is None else time.monotonic() - at


def main() -> int:
    global SHOP
    SHOP = scenario.SHOP = Workshop()                   # every call to a grange is signed with its super user key
    logs = ""
    try:
        SHOP.superuser("default")
        SHOP.write_env({"default": "default"})
        lead = Lead(SHOP, "lead-a")
        compose("down", "-v", "-t", "3", timeout=120)
        up()
        t = wait_for(lambda: all(granges_listed(g) == set(PORTS) - {g} for g in PORTS), 90)
        if t is None:
            raise RuntimeError("the three granges never found each other by tag")
        say(f"all three lists of granges full after {t:.1f}s")
        disc = {g: health(g).get("peers_discovered") for g in PORTS}
        record("tag discovery", all(v == 2 for v in disc.values()),
               f"peers_discovered {disc} (the untagged device is not among them)")

        # change over the tailnet: a key entry put to b, the lead agent's statements put to a
        entry = http_json(f"http://127.0.0.1:{PORTS['b']}/v1/key", "PUT", lead.entry)[0]
        wait_for(lambda: all(any(x["lead_agent"] == lead.id for x in mesh(g).get("lead_agents", []))
                             for g in PORTS), 15, step=0.05)
        first, t1 = put_and_time("a", lead.statement([("acme-web-pr-98", "busy")]))
        second, t2 = put_and_time("a", lead.statement([("acme-web-pr-98", "waiting")]))
        record("change over the tailnet", entry == 204 and first == 204 and second == 204 and t1 is not None
               and t1 <= 5 and t2 is not None and t2 <= 5,
               f"key entry put to b: {entry}; a statement put to a: {first}, on all three boards after {took(t1)}; "
               f"a changed one: {second}, after {took(t2)} (bound 5s each)")

        # every call is signed, at the sidecar's address, where a published port leads
        asked = [(g, route) for g in PORTS for route in ("/v1/agents", "/health", "/v1/nothing")]
        unsigned = {pair: http_json(f"http://127.0.0.1:{PORTS[pair[0]]}{pair[1]}", headers={}, timeout=3)
                    for pair in asked}
        healthy = {g: run(["docker", "inspect", "--format", "{{.State.Health.Status}}", container(f"grange-{g}")],
                          check=False).stdout.strip() for g in PORTS}
        record("every call is signed",
               all(status == 401 and (body or {}).get("refusal_reason") == "call_not_signed"
                   for status, body in unsigned.values())
               and set(healthy.values()) == {"healthy"} and all(health(g).get("status") == "ok" for g in PORTS),
               f"{len(unsigned)} unsigned calls: {sorted({status for status, _ in unsigned.values()})}; each "
               f"grange's own health check: {healthy}; /health in a signed call answers on all three")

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
        # the two granges themselves (R6.19). A full list does not mean that has happened:
        # `a` can hold b's entry from `c`. A grange that started before a peer was
        # listening marks its address failed and tries it again after its next discovery
        # refresh (R6.20), so this waits up to two of them. Without the wait the ping was
        # answered 404 now and then.
        def b_is_bound_on_a() -> bool:
            return any(p.get("id") == "b" for p in mesh("a").get("peers", []))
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
        from_b = probe_from("ts-b", ips["a"], sender="b")
        net = f"{PROJECT}_tailnet-lab"
        from_bridge = probe_from(net, bridge_ip("ts-a"))
        host = http_json("http://127.0.0.1:7789/v1/gossip", "POST", {}, timeout=2, signed=False)[0]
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
        rows = [r for r in mesh("a").get("refusals", []) if r["source"] == stranger]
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
        logs = run(COMPOSE + ["logs", "--no-color", "--tail", "30"], check=False).stdout
        if not os.environ.get("KEEP_STACK"):
            compose("down", "-v", "-t", "3", timeout=120)
        SHOP.close()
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
