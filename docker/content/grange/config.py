"""Configuration: every grange key of requirements section 7, with its default.

Configuration is environment only. An empty value means the default. The
defaults live here and nowhere else; compose passes keys through from `.env`
without repeating them. The freshness keys are read by freshness.py, as
before. TS_AUTHKEY and HEADSCALE_URL are the sidecar's, not the grange's.

The caps of R4.3 and R5.17, the 72 hours of R4.20, the 16 groups of R5.39, and
the resume gap of R6.22 are constants, not keys.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, replace
from typing import Optional

from . import keys

# ------------------------------------------------------------- protocol constants
PROTO = 5                       # 5: read-only agents' key entries, and their digest in a repair (R4.24, R5.40)

MAX_STRING_BYTES = 256          # R4.3: every string of an agent
MAX_AGENTS = 200                # R4.3: agents in one statement
MAX_STATEMENT_BODY_BYTES = 1 << 20   # R5.1: PUT /v1/statement
MAX_KEY_BODY_BYTES = 1 << 13    # R5.29: PUT /v1/key; an entry is about 5 KB
MAX_GOSSIP_BYTES = 1 << 20      # R5.17: one gossip request or response
MAX_STATEMENTS_PER_MESSAGE = 200     # R5.17
MAX_KEY_ENTRIES_PER_MESSAGE = 200    # R5.17
MAX_DIGEST_ENTRIES = 1000       # R5.17: entries in `lead_agent_digest`
MAX_READ_ONLY_DIGEST_ENTRIES = 1000   # R5.17: entries in `read_only_agent_digest`
MAX_GRANGES = 1000              # R5.17: entries in `granges`, and granges held in a group, the own one included
MAX_LEAD_AGENTS = 1000          # R5.17: lead agents a grange remembers a key entry for, in a group
MAX_READ_ONLY_AGENTS = 1000     # R5.17: read-only agents a grange remembers a key entry for, in a group
MAX_CALL_BODY_BYTES = 1 << 20   # R5.46: the most any route of the local API takes, checked before the signature
SIGNED_AT_WINDOW_MS = 60 * 1000   # R5.46: how far a call's time of signing may be from this grange's clock
REQUEST_SECONDS = 60.0          # R5.49: how long a caller has to send a request to the local API whole
MAX_GROUPS = 16                 # R5.39: groups one grange carries
MAX_EXPIRES_AHEAD_MS = 72 * 3600 * 1000   # R4.20: how far ahead of this grange's clock a statement may expire
RESUME_GAP_SECONDS = 5.0        # R6.22
WAIT_MAX_SECONDS = 30.0         # R5.7: long-poll wait default and maximum
STARTUP_REPAIR_SECONDS = 5.0    # 6.1 step 5
LEAVE_WAIT_SECONDS = 2.0        # R6.16
TAILNET_WAIT_SECONDS = 60.0     # 6.1 step 3
ERROR_TEXT_MAX = 200            # R5.22: a refusal's reason kept in the ledger
MAX_REFUSALS = 256              # R5.25: sets of reason, source, and group kept
TAILNET_FRESH_SECONDS = 2.0     # R5.26: how long a read of the daemon stays current
TAILNET_READ_SECONDS = 2.0      # R5.26: the status and the counters together
PING_SECONDS = 2.0              # R5.27: how long a ping may wait for its pong
MAX_PEER_PARAM = 256            # R5.27: the `peer` query parameter
TS_SOCKET_PATH = "/var/run/tailscale/tailscaled.sock"   # where compose mounts the sidecar's socket

EX_CONFIG = 78                  # same exit code as the freshness refusal

# 1 to 56 characters from lowercase letters, digits, and hyphens, neither
# starting nor ending with a hyphen, so grange-<id> is a valid hostname. Held to
# it are this grange's own id at startup (section 7), every id another grange
# sends (R5.28), a lead agent's id (R4.11), and a group's name (R5.39).
GRANGE_ID_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,54}[a-z0-9])?")


def is_grange_id(text: str) -> bool:
    """The whole text, so that an id with a line break after it is not one."""
    return GRANGE_ID_RE.fullmatch(text) is not None


class ConfigError(ValueError):
    """A one-line reason the grange refuses to start."""


@dataclass(frozen=True)
class Config:
    grange_id: str
    port: int = 7788                    # GRANGE_PORT: published on the host, on `publish_address`
    publish_address: str = "127.0.0.1"  # GRANGE_PUBLISH_ADDRESS: the host's address compose publishes it on (R8.18)
    gossip_port: int = 7789             # GRANGE_GOSSIP_PORT
    # GRANGE_GROUPS, or GRANGE_GROUP with GRANGE_SUPERUSER_PUBLIC_KEY (R5.39): ((name, key), ...), in
    # the order given. The key is the group's super user's public key as text, or "" for none.
    groups: tuple = (("default", ""),)
    ts_tag: str = "tag:grange"          # TS_TAG
    peers: tuple = ()                   # GRANGE_PEERS: ("host:port", ...); plain mode when non-empty
    heartbeat_s: float = 10.0           # HEARTBEAT_SECONDS
    expire_s: float = 60.0              # EXPIRE_SECONDS
    forget_s: float = 600.0             # FORGET_SECONDS
    repair_s: float = 3.0               # REPAIR_SECONDS
    discovery_s: float = 30.0           # DISCOVERY_SECONDS
    fanout: int = 5                     # FANOUT
    connect_timeout_s: float = 1.0      # CONNECT_TIMEOUT_SECONDS
    exchange_timeout_s: float = 3.0     # EXCHANGE_TIMEOUT_SECONDS
    api_port: int = 8080                # PORT: the API port inside the container (image ENV)

    @property
    def plain_mode(self) -> bool:
        """R6.9: GRANGE_PEERS set means no tailnet, testing only."""
        return bool(self.peers)

    @property
    def group_names(self) -> tuple:
        return tuple(name for name, _ in self.groups)

    def carries(self, group) -> bool:
        return isinstance(group, str) and any(name == group for name, _ in self.groups)

    def superuser_key(self, group: str) -> str:
        """The public key this grange has for the super user of a group it
        carries, as text, or "" when it has none (R4.12)."""
        return dict(self.groups).get(group, "")

    def superuser_hash(self, group: str) -> Optional[str]:
        """What this grange sends as `group_superuser_public_key_hash` for a
        group, and holds every other grange of the group to (R5.34). None when
        it has no super user key for it."""
        key = self.superuser_key(group)
        return keys.key_hash(key) if key else None

    def with_(self, **changes) -> "Config":
        return replace(self, **changes)

    @classmethod
    def from_env(cls, env=None) -> "Config":
        env = os.environ if env is None else env

        def get(key: str) -> str:
            return (env.get(key) or "").strip()

        gid = get("GRANGE_ID")
        if not gid:
            raise ConfigError("GRANGE_ID is not set; put it in .env (see .env.example)")
        check_grange_id(gid)

        kw = {"grange_id": gid}
        ints = {"GRANGE_PORT": "port", "GRANGE_GOSSIP_PORT": "gossip_port", "FANOUT": "fanout", "PORT": "api_port"}
        floats = {
            "HEARTBEAT_SECONDS": "heartbeat_s",
            "EXPIRE_SECONDS": "expire_s", "FORGET_SECONDS": "forget_s",
            "REPAIR_SECONDS": "repair_s", "DISCOVERY_SECONDS": "discovery_s",
            "CONNECT_TIMEOUT_SECONDS": "connect_timeout_s",
            "EXCHANGE_TIMEOUT_SECONDS": "exchange_timeout_s",
        }
        for key, attr in ints.items():
            raw = get(key)
            if raw:
                kw[attr] = _parse_int(key, raw)
        for key, attr in floats.items():
            raw = get(key)
            if raw:
                kw[attr] = _parse_seconds(key, raw)
        if get("GRANGE_GROUPS"):
            kw["groups"] = parse_groups(get("GRANGE_GROUPS"))
        else:                                # one group, as a `.env` written for 1.1.0 has it (R5.39)
            name = get("GRANGE_GROUP") or "default"
            if not is_grange_id(name):
                raise ConfigError(f"GRANGE_GROUP={name!r} is invalid: {ID_RULE}")
            key = get("GRANGE_SUPERUSER_PUBLIC_KEY")
            kw["groups"] = ((name, parse_superuser_key(key) if key else ""),)
        if get("GRANGE_PUBLISH_ADDRESS"):
            kw["publish_address"] = parse_publish_address(get("GRANGE_PUBLISH_ADDRESS"))
        if get("TS_TAG"):
            kw["ts_tag"] = _parse_name("TS_TAG", get("TS_TAG"))
        if get("GRANGE_PEERS"):
            kw["peers"] = parse_peers(get("GRANGE_PEERS"))

        cfg = cls(**kw)
        for attr in ("port", "gossip_port", "api_port"):
            value = getattr(cfg, attr)
            if not 1 <= value <= 65535:
                raise ConfigError(f"{_key_of(attr)}={value} is not a TCP port (1 to 65535)")
        if cfg.fanout < 1:
            raise ConfigError(f"FANOUT={cfg.fanout} must be at least 1")
        return cfg


ID_RULE = "use 1 to 56 lowercase letters, digits, or hyphens, not starting or ending with a hyphen"


def check_grange_id(gid: str) -> None:
    if not is_grange_id(gid):
        raise ConfigError(f"GRANGE_ID={gid!r} is invalid: {ID_RULE}")


def parse_publish_address(raw: str) -> str:
    """GRANGE_PUBLISH_ADDRESS (R8.18): an IPv4 address in the usual four
    numbers, which compose publishes GRANGE_PORT on. Compose reads the value
    itself, so the grange holds it only to refuse what is not one: a name, an
    IPv6 address, or anything with a port or a mask on it."""
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        raise ConfigError(f"GRANGE_PUBLISH_ADDRESS={raw!r} is not an IPv4 address: use 127.0.0.1, another IPv4 "
                          f"address of this machine, or 0.0.0.0 for all of them") from None


def parse_superuser_key(raw: str, where: str = "GRANGE_SUPERUSER_PUBLIC_KEY") -> str:
    """The value is not repeated in the refusal: it is 1762 characters long."""
    if keys.key_bytes(raw) is None:
        size = len(raw) if isinstance(raw, str) else 0
        raise ConfigError(
            f"{where} is not a key: use {keys.KEY_PREFIX} followed by the key's "
            f"{keys.KEY_BYTES} bytes in base64, {len(keys.KEY_PREFIX) + 4 * ((keys.KEY_BYTES + 2) // 3)} "
            f"characters in all; this value has {size}")
    return raw


def parse_groups(raw: str) -> tuple:
    """GRANGE_GROUPS (R5.39): one JSON object, each name a group and each
    value that group's super user's public key, or null. Anything else stops
    the grange at start with one line."""
    def pairs(items):
        seen = set()
        for name, _ in items:
            if name in seen:
                raise ConfigError(f"GRANGE_GROUPS names the group {name!r} twice")
            seen.add(name)
        return items
    try:
        items = json.loads(raw, object_pairs_hook=pairs)
    except ConfigError:
        raise
    except ValueError as e:
        raise ConfigError(f"GRANGE_GROUPS is not JSON: {e}") from None
    if not isinstance(items, list) or any(not isinstance(i, tuple) for i in items):
        raise ConfigError('GRANGE_GROUPS must be one JSON object, such as {"default": "ml-dsa-44:..."}')
    if not items:
        raise ConfigError("GRANGE_GROUPS names no group; a grange carries at least one")
    if len(items) > MAX_GROUPS:
        raise ConfigError(f"GRANGE_GROUPS names {len(items)} groups; a grange carries at most {MAX_GROUPS}")
    out = []
    for name, key in items:
        if not is_grange_id(name):
            raise ConfigError(f"GRANGE_GROUPS: the group name {name!r} is invalid: {ID_RULE}")
        if key is None:
            out.append((name, ""))
        elif isinstance(key, str):
            out.append((name, parse_superuser_key(key, f"GRANGE_GROUPS: the value for {name!r}")))
        else:
            raise ConfigError(f"GRANGE_GROUPS: the value for {name!r} must be a key or null")
    return tuple(out)


def check_signatures(cfg: "Config") -> None:
    """R8.2: a grange with a super user key checks one signature it knows the
    answer to, and does not start if the library cannot do that."""
    if not any(key for _, key in cfg.groups):
        return
    try:
        keys.self_test()
    except keys.NoOpenSSL as e:
        raise ConfigError(f"a super user key is set, but {e}") from None


def parse_peers(raw: str) -> tuple:
    """`host:port` entries separated by commas or whitespace."""
    peers = []
    for item in re.split(r"[\s,]+", raw.strip()):
        if not item:
            continue
        host, sep, port = item.rpartition(":")
        if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ConfigError(f"GRANGE_PEERS entry {item!r} is not host:port")
        peers.append(f"{host}:{int(port)}")
    return tuple(dict.fromkeys(peers))       # drop duplicates, keep order


def _parse_int(key: str, raw: str) -> int:
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"{key}={raw!r} is not an integer") from None


def _parse_seconds(key: str, raw: str) -> float:
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{key}={raw!r} is not a number of seconds") from None
    if not value > 0 or value != value or value == float("inf"):
        raise ConfigError(f"{key}={raw!r} must be a positive number of seconds")
    return value


def _parse_name(key: str, raw: str) -> str:
    if len(raw.encode()) > 256:
        raise ConfigError(f"{key} is longer than 256 bytes")
    return raw


def _key_of(attr: str) -> str:
    return {"port": "GRANGE_PORT", "gossip_port": "GRANGE_GOSSIP_PORT", "api_port": "PORT"}[attr]
