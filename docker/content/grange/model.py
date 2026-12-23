"""Data model (requirements section 4) and the validation every incoming body
passes before any field is used (R9.10).

A wrong type or malformed JSON is a 400; exceeding a size or count limit is a
413. Unknown fields are dropped, never rejected and never relayed, so nothing
but `owner`, `name`, and `state` can leave a machine for an agent (R4.4, R9.11).
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import NamedTuple, Optional

from . import keys
from .config import (MAX_AGENTS, MAX_BODIES_PER_MESSAGE, MAX_DIGEST_ENTRIES,
                     MAX_KEY_ENTRIES_PER_MESSAGE, MAX_STRING_BYTES, PROTO, is_grange_id)

HASH_FIELD = "superuser_public_key_hash"        # R5.34: in the top section of a gossip message
ENTRIES_FIELD = "key_entries"                   # R5.37: key entries beside the records

INT_LIMIT = 1 << 63


class ValidationError(ValueError):
    """Carries the HTTP status the API answers with: 400 or 413."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def bad(message: str) -> ValidationError:
    return ValidationError(400, message)


def too_big(message: str) -> ValidationError:
    return ValidationError(413, message)


# ------------------------------------------------------------------------- JSON

def _reject_constant(name: str):
    raise bad(f"{name} is not valid JSON")


def decode_json(raw: bytes):
    """Strict JSON: UTF-8, no NaN or Infinity."""
    try:
        text = raw.decode("utf-8")
        return json.loads(text, parse_constant=_reject_constant)
    except ValidationError:
        raise
    except (UnicodeDecodeError, ValueError) as e:
        raise bad(f"body is not valid JSON: {e}") from None


def encode_json(obj) -> bytes:
    """Compact UTF-8 JSON, as sent on the wire."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def json_size(obj) -> int:
    return len(encode_json(obj))


# ----------------------------------------------------------------- field checks

def _string(value, what: str, too_long=too_big) -> str:
    if not isinstance(value, str):
        raise bad(f"{what} must be a string")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:              # a lone surrogate, which JSON can spell as \ud800
        raise bad(f"{what} is not valid Unicode") from None
    if size > MAX_STRING_BYTES:
        raise too_long(f"{what} is longer than {MAX_STRING_BYTES} bytes")
    return value


def _id(value, what: str) -> str:
    """A grange's id, held to the rule for our own (R5.28): it goes on every
    board, and one with a control character in it would reach a terminal. The
    refusal does not repeat it, and is 400 however long the id is: the rule
    has its own length, so the cap on strings is not asked."""
    if not isinstance(value, str):
        raise bad(f"{what} must be a string")
    if not is_grange_id(value):
        raise bad(f"{what} is not a grange id: 1 to 56 lowercase letters, digits, or hyphens, "
                  "not starting or ending with a hyphen")
    return value


def _int(value, what: str, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise bad(f"{what} must be an integer")
    if not minimum <= value < INT_LIMIT:
        raise bad(f"{what} is out of range")
    return value


def _bool(value, what: str) -> bool:
    if not isinstance(value, bool):
        raise bad(f"{what} must be true or false")
    return value


def _age(value, what: str) -> Optional[float]:
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise bad(f"{what} must be a number or null")
    if not 0 <= value < 1e12:
        raise bad(f"{what} is out of range")
    return float(value)


def _object(value, what: str) -> dict:
    if not isinstance(value, dict):
        raise bad(f"{what} must be a JSON object")
    return value


def _list(value, what: str) -> list:
    if not isinstance(value, list):
        raise bad(f"{what} must be a list")
    return value


# ------------------------------------------------------------------------ agent

@dataclass(frozen=True)
class Agent:
    """One Claude Code session as farm sees it (4.1). `state` is opaque (R4.1)."""
    owner: str
    name: str
    state: str

    def to_json(self) -> dict:
        return {"owner": self.owner, "name": self.name, "state": self.state}


def parse_agent(value, what: str = "agent") -> Agent:
    obj = _object(value, what)
    fields = {}
    for key in ("owner", "name", "state"):
        if key not in obj:
            raise bad(f"{what} lacks {key!r}")
        fields[key] = _string(obj[key], f"{what}.{key}")
    return Agent(**fields)              # any other field is dropped here (R4.4)


def parse_agents(value, what: str = "agents") -> tuple:
    items = _list(value, what)
    if len(items) > MAX_AGENTS:
        raise too_big(f"{what} has {len(items)} entries; at most {MAX_AGENTS}")
    return tuple(parse_agent(item, f"{what}[{i}]") for i, item in enumerate(items))


def parse_farm_push(value) -> tuple:
    """PUT /v1/farm body: {"agents": [...]} (5.1)."""
    obj = _object(value, "body")
    if "agents" not in obj:
        raise bad("body lacks 'agents'")
    return parse_agents(obj["agents"])


def same_agents(a, b) -> bool:
    """Same entries the same number of times, in any order (R5.3)."""
    return Counter(a) == Counter(b)


# -------------------------------------------------------------------- key entry

@dataclass(frozen=True)
class KeyEntry:
    """A grange's public key with the super user's signature over it (4.4).
    The fields are named as the JSON names them."""
    group: str
    grange: str
    key_serial: int
    public_key: str
    sig: str
    format_version: int = keys.FORMAT_VERSION

    def to_json(self) -> dict:
        return {"signed": {"format_version": self.format_version, "group": self.group, "grange": self.grange,
                           "key_serial": self.key_serial, "public_key": self.public_key},
                "sig": self.sig}

    def signed_text(self) -> bytes:
        return keys.signed_text(self.format_version, self.group, self.grange, self.key_serial, self.public_key)

    def verified_by(self, superuser_key: str) -> bool:
        """R4.12. With no super user key nothing is verified."""
        if not superuser_key:
            return False
        return keys.verify(keys.key_bytes(superuser_key), keys.sig_bytes(self.sig), self.signed_text())


def parse_key_entry(value, what: str = "key") -> KeyEntry:
    """A well-formed entry (R4.11), or 400. The two long strings are held to
    their one length each, not to the cap on strings (R4.3), and a refusal
    repeats neither of them."""
    obj = _object(value, what)
    for name in ("signed", "sig"):
        if name not in obj:
            raise bad(f"{what} lacks {name!r}")
    signed = _object(obj["signed"], f"{what}.signed")
    for name in ("format_version", "group", "grange", "key_serial", "public_key"):
        if name not in signed:
            raise bad(f"{what}.signed lacks {name!r}")
    if _int(signed["format_version"], f"{what}.signed.format_version") != keys.FORMAT_VERSION:
        raise bad(f"{what}.signed.format_version must be {keys.FORMAT_VERSION}")
    group = _string(signed["group"], f"{what}.signed.group", too_long=bad)    # not well formed: 400
    grange = _id(signed["grange"], f"{what}.signed.grange")
    serial = _int(signed["key_serial"], f"{what}.signed.key_serial", minimum=1)
    if serial >= keys.SERIAL_LIMIT:
        raise bad(f"{what}.signed.key_serial is out of range")
    if keys.key_bytes(signed["public_key"]) is None:
        raise bad(f"{what}.signed.public_key is not a key: {keys.KEY_PREFIX} and {keys.KEY_BYTES} bytes in base64")
    if keys.sig_bytes(obj["sig"]) is None:
        raise bad(f"{what}.sig is not a signature: {keys.SIG_BYTES} bytes in base64")
    return KeyEntry(group=group, grange=grange, key_serial=serial, public_key=signed["public_key"], sig=obj["sig"])


# ----------------------------------------------------------------------- record

@dataclass(frozen=True)
class Record:
    """One grange's body plus the versions it travels with (4.2).

    On the wire `counter` and `farm_age_s` are the sender's stored liveness for
    that grange, which may be later than what the origin put in (4.2).
    """
    grange: str
    incarnation: int
    counter: int
    rev: int
    farm_age_s: Optional[float]
    farm_stale: bool
    leaving: bool
    agents: tuple
    proto: int = PROTO
    group: str = "default"
    key: Optional[KeyEntry] = None              # R4.13: a content field

    def content_version(self) -> tuple:
        return (self.incarnation, self.rev)

    def liveness_version(self) -> tuple:
        return (self.incarnation, self.counter)

    def to_json(self) -> dict:
        return {
            "proto": self.proto,
            "group": self.group,
            "grange": self.grange,
            "incarnation": self.incarnation,
            "counter": self.counter,
            "rev": self.rev,
            "farm_age_s": None if self.farm_age_s is None else round(self.farm_age_s, 1),
            "farm_stale": self.farm_stale,
            "leaving": self.leaving,
            "key": None if self.key is None else self.key.to_json(),
            "agents": [a.to_json() for a in self.agents],
        }


def parse_record(value, what: str = "record") -> Record:
    obj = _object(value, what)
    required = ("proto", "group", "grange", "incarnation", "counter", "rev",
                "farm_age_s", "farm_stale", "leaving", "key", "agents")
    for key in required:
        if key not in obj:
            raise bad(f"{what} lacks {key!r}")
    group = _string(obj["group"], f"{what}.group")
    grange = _id(obj["grange"], f"{what}.grange")
    entry = None if obj["key"] is None else parse_key_entry(obj["key"], f"{what}.key")
    if entry is not None and (entry.grange != grange or entry.group != group):
        raise bad(f"{what}.key is for another grange or group than its record")       # R4.13
    return Record(
        proto=_int(obj["proto"], f"{what}.proto"),
        group=group,
        grange=grange,
        key=entry,
        incarnation=_int(obj["incarnation"], f"{what}.incarnation"),
        counter=_int(obj["counter"], f"{what}.counter", minimum=1),
        rev=_int(obj["rev"], f"{what}.rev", minimum=1),
        farm_age_s=_age(obj["farm_age_s"], f"{what}.farm_age_s"),
        farm_stale=_bool(obj["farm_stale"], f"{what}.farm_stale"),
        leaving=_bool(obj["leaving"], f"{what}.leaving"),
        agents=parse_agents(obj["agents"], f"{what}.agents"),
    )


# ----------------------------------------------------------------------- digest

class DigestEntry(NamedTuple):
    """[incarnation, counter, rev, farm_age_s] for one grange id (5.3)."""
    incarnation: int
    counter: int
    rev: int
    farm_age_s: Optional[float]

    def to_json(self) -> list:
        age = None if self.farm_age_s is None else round(self.farm_age_s, 1)
        return [self.incarnation, self.counter, self.rev, age]

    def content_version(self) -> tuple:
        return (self.incarnation, self.rev)

    def liveness_version(self) -> tuple:
        return (self.incarnation, self.counter)


def parse_digest(value, what: str = "digest") -> dict:
    obj = _object(value, what)
    if len(obj) > MAX_DIGEST_ENTRIES:
        raise too_big(f"{what} has {len(obj)} entries; at most {MAX_DIGEST_ENTRIES}")
    out = {}
    for gid, entry in obj.items():
        gid = _id(gid, f"{what} key")
        items = _list(entry, f"{what}[{gid!r}]")
        if len(items) != 4:
            raise bad(f"{what}[{gid!r}] must be [incarnation, counter, rev, farm_age_s]")
        out[gid] = DigestEntry(
            _int(items[0], f"{what}[{gid!r}].incarnation"),
            _int(items[1], f"{what}[{gid!r}].counter", minimum=1),
            _int(items[2], f"{what}[{gid!r}].rev", minimum=1),
            _age(items[3], f"{what}[{gid!r}].farm_age_s"),
        )
    return out


# -------------------------------------------------------------- gossip message

@dataclass
class GossipMessage:
    """POST /v1/gossip body (5.3). A push has records, key entries, or both,
    and no digest; a repair request has a digest and no records; a repair
    response has both. Any of them may carry key entries beside the records
    (R5.37)."""
    proto: int
    group: str
    sender: str
    digest: Optional[dict]
    records: list
    superuser_hash: Optional[str] = None        # R5.34; None when the sender has no super user key
    key_entries: tuple = ()                     # R5.37: KeyEntry, in the order they are to be taken

    @property
    def is_repair(self) -> bool:
        return self.digest is not None

    def to_json(self) -> dict:
        body = {"proto": self.proto, "group": self.group, HASH_FIELD: self.superuser_hash, "from": self.sender}
        if self.digest is not None:
            body["digest"] = {gid: e.to_json() for gid, e in self.digest.items()}
        body["records"] = [r.to_json() for r in self.records]
        body[ENTRIES_FIELD] = [e.to_json() for e in self.key_entries]
        return body


def gossip_header(value):
    """(proto, group) as sent, before anything else is checked, so a mismatch
    can be answered with 409 (R5.11) even when the rest would not parse."""
    obj = _object(value, "body")
    return obj.get("proto"), obj.get("group")


def parse_gossip(value) -> GossipMessage:
    obj = _object(value, "body")
    for key in ("proto", "group", HASH_FIELD, "from", ENTRIES_FIELD):
        if key not in obj:
            raise bad(f"body lacks {key!r}")
    if obj[HASH_FIELD] is not None and not keys.is_key_hash(obj[HASH_FIELD]):
        raise bad(f"{HASH_FIELD} must be null, or {keys.HASH_PREFIX} and 64 hexadecimal digits")
    records = _list(obj.get("records", []), "records")
    if len(records) > MAX_BODIES_PER_MESSAGE:
        raise too_big(f"records has {len(records)} bodies; at most {MAX_BODIES_PER_MESSAGE}")
    entries = _list(obj[ENTRIES_FIELD], ENTRIES_FIELD)
    if len(entries) > MAX_KEY_ENTRIES_PER_MESSAGE:
        raise too_big(f"{ENTRIES_FIELD} has {len(entries)} entries; at most {MAX_KEY_ENTRIES_PER_MESSAGE}")
    group = _string(obj["group"], "group")
    key_entries = tuple(parse_key_entry(e, f"{ENTRIES_FIELD}[{i}]") for i, e in enumerate(entries))
    if any(e.group != group for e in key_entries):
        raise bad(f"{ENTRIES_FIELD} holds an entry for another group than the message's")      # R5.37
    digest = obj.get("digest")
    return GossipMessage(
        proto=_int(obj["proto"], "proto"),
        group=group,
        key_entries=key_entries,
        sender=_id(obj["from"], "from"),
        superuser_hash=obj[HASH_FIELD],
        digest=None if digest is None else parse_digest(digest),
        records=[parse_record(r, f"records[{i}]") for i, r in enumerate(records)],
    )
