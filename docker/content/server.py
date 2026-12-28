"""agent-grange: wires the pieces of the grange package together.

Started by entrypoint.py after the launch-time freshness check (startup step
1), which exec's this file, so it runs as process 1 and handles SIGTERM
itself. Startup, per requirements 6.1:

  2. read configuration; a missing or invalid GRANGE_ID refuses (exit 78)
  3. tailnet mode only: wait up to 60 s for the sidecar's tailnet IPv4
  4. load the TLS key from its volume, or make it, and make the certificate
     (R5.50); bind the local API, encrypted (R5.49), to loopback and the
     container's bridge address, and the gossip listener to its one address;
     never to all interfaces
  5. discovery once, then repairs with up to FANOUT peers, at most 5 s
  6. serve

Tailnet mode (GRANGE_PEERS empty) is the real one: peers by tag through the
sidecar's LocalAPI, gossip bound to the tailnet IPv4 only, tailnet sources
only, and the whois identity check (R5.12, R5.13, R6.8). Plain mode
(GRANGE_PEERS set, R6.9) is for testing only: no tailnet, the gossip listener
on the bridge address, sources limited to that network, no identity check.
"""
from __future__ import annotations

import ipaddress
import os
import signal
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import freshness
from grange import api_gossip, freshness_watch, runtime, tls
from grange.api_local import LocalApp, make_handler
from grange.clock import SystemClock
from grange.config import (EX_CONFIG, TAILNET_WAIT_SECONDS, TS_SOCKET_PATH, Config, ConfigError,
                           check_signatures)
from grange.discovery import (LocalAPI, StaticDiscovery, TailscaleDiscovery, is_tailnet_ip,
                              wait_for_tailnet)
from grange.gossip import Core
from grange.httpbase import Server, TlsServer, Watchdog
from grange.netaddr import default_route_address, in_networks, local_api_addresses, local_networks
from grange.state import Store
from grange.stats import Stats
from grange.tailnet import NoSidecar, Relay
from grange.ticker import Ticker


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def refuse(reason: str) -> None:
    log(f"REFUSING TO START: {reason}")
    sys.exit(EX_CONFIG)


def bind(addr: str, port: int, handler, what: str, context=None, watchdog=None) -> Server:
    try:
        if context is not None:
            return TlsServer((addr, port), handler, context, watchdog)
        return Server((addr, port), handler)
    except OSError as e:
        refuse(f"cannot bind the {what} to {addr}:{port}: {e}")


def serve(server: Server, name: str) -> None:
    threading.Thread(target=server.serve_forever, name=name, daemon=True).start()


def main() -> None:
    # 2. configuration
    try:
        cfg = Config.from_env()
        check_signatures(cfg)
    except ConfigError as e:
        refuse(str(e))

    fresh_cfg = freshness.Config.from_env()
    build = {"repo": fresh_cfg.repo, "branch": os.environ.get("GIT_BRANCH", "unknown"),
             "commit": fresh_cfg.built, "dirty": fresh_cfg.dirty}
    fresh_state = freshness_watch.start(fresh_cfg, log)

    clock = SystemClock()
    store = Store(cfg, clock, log)
    stats = Stats(clock)

    # 3. and 4.: where gossip listens, who may talk to it, how peers are found
    if cfg.plain_mode:
        gossip_addr = default_route_address()
        if gossip_addr is None:
            refuse("plain mode needs a bridge address for the gossip listener; none found")
        own_address = f"{socket.gethostname()}:{cfg.gossip_port}"
        networks = local_networks()
        allow = lambda ip: in_networks(ip, networks)      # noqa: E731
        discovery = StaticDiscovery(cfg.peers)
        resolve = runtime.Resolver()
        identity = None                          # R5.13 is not run in plain mode (R6.9)
        sidecar = NoSidecar()
    else:
        # 3. tailnet mode: the sidecar's address, or refuse after 60 s
        # Every call to the sidecar's daemon goes through the relay (R9.14, R5.26).
        sidecar = Relay(LocalAPI(TS_SOCKET_PATH), cfg.ts_tag, cfg.gossip_port, clock)
        discovery = TailscaleDiscovery(sidecar, cfg.ts_tag, cfg.gossip_port)
        gossip_addr = wait_for_tailnet(discovery, TAILNET_WAIT_SECONDS, log)
        if gossip_addr is None:
            refuse(f"the Tailscale sidecar reported no tailnet IPv4 address within "
                   f"{TAILNET_WAIT_SECONDS:.0f}s (socket {TS_SOCKET_PATH})")
        own_address = f"{gossip_addr}:{cfg.gossip_port}"
        allow = is_tailnet_ip                    # R5.12: tailnet sources only
        identity = discovery.is_grange           # R5.13: the device must carry TS_TAG
        resolve = None

    # 4. the TLS key, made at the first start and kept in its volume (R5.50)
    try:
        held = tls.setup(tls.DIRECTORY, cfg.grange_id)
    except tls.TlsError as e:
        refuse(str(e))
    if held.made:
        log(f"made a new TLS key in {tls.DIRECTORY}: {held.public_key_hash}")

    pool = ThreadPoolExecutor(max_workers=2 * cfg.fanout, thread_name_prefix="gossip")
    core = Core(store, cfg, clock, runtime.HttpTransport(cfg, pool), discovery, own_address,
                stats=stats, resolve=resolve, log=log)
    fresh_state.subscribe(core.set_stale)       # R5.16: a stale image stops sending
    if fresh_state.is_stale():
        core.set_stale(True)

    ticker = Ticker(store, clock, on_resume=core.on_resume, log=log)
    app = api_gossip.GossipApp(store, core, stats, cfg, allow, identity=identity, log=log)
    local = LocalApp(store, stats, build, fresh_cfg, fresh_state,
                     core=core, gossip_app=app, ticker=ticker, sidecar=sidecar,
                     tls_public_key_hash=held.public_key_hash)
    # R5.48: the listener on loopback answers `GET /health` unsigned, for the grange's own health
    # check, and the one on the bridge address, which the published port reaches, answers nothing unsigned.
    watchdog = Watchdog()
    local_servers = [bind(a, cfg.api_port, make_handler(local, health_unsigned=ipaddress.ip_address(a).is_loopback),
                          "local API", held.context, watchdog) for a in local_api_addresses()]
    serve(bind(gossip_addr, cfg.gossip_port, api_gossip.make_handler(app, fresh_cfg, fresh_state),
               "gossip listener"), "gossip")       # gossip serves at once: peers' follow-ups arrive here

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    # 5. discovery and the startup repairs
    runtime.startup(core, log)

    # 6. serve
    for server in local_servers:
        serve(server, f"api-{server.server_address[0]}")
    ticker.start()
    scheduler = runtime.Scheduler(core, clock, log).start()
    where = ", ".join(f"{s.server_address[0]}:{s.server_address[1]}" for s in local_servers)
    mode = (f"plain mode as {own_address}, peers {', '.join(cfg.peers)}" if cfg.plain_mode
            else f"tailnet mode as {own_address}, peers by tag {cfg.ts_tag}")
    log(f"grange {cfg.grange_id!r} incarnation {store.incarnation} serving the local API on {where}, "
        f"encrypted, with TLS key {held.public_key_hash}; {mode}")

    stop.wait()
    log("SIGTERM: leaving the mesh")
    scheduler.stop()
    ticker.stop()
    runtime.shutdown(core, log)
    sys.stderr.flush()
    os._exit(0)                                  # do not wait on a worker still inside an exchange


if __name__ == "__main__":
    main()
