"""Data model (requirements section 4) and the validation every incoming body
passes before any field is used (R9.10).

A wrong type or malformed JSON is a 400; a message over one of the caps of
R5.17 is a 413. Unknown fields are dropped, never rejected and never relayed,
so nothing but `github_account`, `agent_name`, and `state` can leave a machine
for an agent (R4.4, R9.11).

What travels (5.3): a gossip message holds `proto` and one group object. In
the object are the group's name, the hash of the super user key its sender has
for it, the sending grange, the list of granges, in a repair a digest of lead
agents and one of read-only agents, and key entries and statements.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import NamedTuple, Optional

from . import keys
from .config import (MAX_AGENTS, MAX_DIGEST_ENTRIES, MAX_GRANGES, MAX_KEY_ENTRIES_PER_MESSAGE,
                     MAX_READ_ONLY_DIGEST_ENTRIES, MAX_STATEMENTS_PER_MESSAGE, MAX_STRING_BYTES, PROTO,
                     is_grange_id)

GROUP_FIELD = "group"                           # R5.39: the one group object of a gossip message
HASH_FIELD = "group_superuser_public_key_hash"  # R5.34: which super user key the sender has for the group
SENDER_FIELD = "sending_grange"                 # the grange that sends this one message
GRANGES_FIELD = "granges"                       # R4.5: one entry for each grange
DIGEST_FIELD = "lead_agent_digest"              # R5.40: in a repair
READ_ONLY_DIGEST_FIELD = "read_only_agent_digest"   # R5.40: in a repair, beside the digest of lead agents
ENTRIES_FIELD = "key_entries"
STATEMENTS_FIELD = "lead_agent_statements"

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
    """Strict JSON: UTF-8, no NaN or Infinity. A body nested deeper than the
    reader goes is refused like any other that cannot be read (R9.10)."""
    try:
        text = raw.decode("utf-8")
        return json.loads(text, parse_constant=_reject_constant)
    except ValidationError:
        raise
    except RecursionError:
        raise bad("body is not valid JSON: it is nested too deep to read") from None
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
    """A grange's id, a lead agent's, or a group's name, held to the rule for
    our own id (R5.28): each is shown as it comes, and one with a control
    character in it would reach a terminal. The refusal does not repeat it,
    and is 400 however long it is: the rule has its own length, so the cap on
    strings is not asked."""
    if not isinstance(value, str):
        raise bad(f"{what} must be a string")
    if not is_grange_id(value):
        raise bad(f"{what} is not an id: 1 to 56 lowercase letters, digits, or hyphens, "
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


def _serial(value, what: str, minimum: int = 1) -> int:
    """An integer every JSON reader keeps exact (R4.11)."""
    value = _int(value, what, minimum)
    if value >= keys.SERIAL_LIMIT:
        raise bad(f"{what} is out of range")
    return value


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
    """One session as its lead agent reports it (4.1). All three are opaque
    strings (R4.1). An agent does not name its lead agent: the statement does."""
    github_account: str
    agent_name: str
    state: str

    def to_json(self) -> dict:
        return {"github_account": self.github_account, "agent_name": self.agent_name, "state": self.state}

    def fields(self) -> tuple:
        return (self.github_account, self.agent_name, self.state)


def parse_agent(value, what: str = "agent") -> Agent:
    obj = _object(value, what)
    fields = {}
    for key in ("github_account", "agent_name", "state"):
        if key not in obj:
            raise bad(f"{what} lacks {key!r}")
        fields[key] = _string(obj[key], f"{what}.{key}", too_long=bad)     # not well formed: 400 (R4.3)
    return Agent(**fields)              # any other field is dropped here (R4.4)


def parse_agents(value, what: str = "agents") -> tuple:
    items = _list(value, what)
    if len(items) > MAX_AGENTS:
        raise bad(f"{what} has {len(items)} agents; at most {MAX_AGENTS}")
    return tuple(parse_agent(item, f"{what}[{i}]") for i, item in enumerate(items))


def same_agents(a, b) -> bool:
    """Same agents the same number of times, in any order (R5.3)."""
    return Counter(a) == Counter(b)


# -------------------------------------------------------------------- key entry

@dataclass(frozen=True)
class KeyEntry:
    """A lead agent's public key, or a read-only agent's (R4.24), with the
    signature of its group's super user over it (4.4). `kind` says which of
    the two the key is for, and `agent_id` is the id the JSON gives under that
    kind's name, `lead_agent` or `read_only_agent`. With no key it is a
    removal (R4.23): the super user's word that the agent has no key from this
    serial on."""
    group: str
    agent_id: str
    key_serial: int
    public_key: Optional[str]           # None in a removal
    sig: str
    format_version: int = keys.FORMAT_VERSION
    kind: str = keys.LEAD_AGENT         # keys.LEAD_AGENT or keys.READ_ONLY_AGENT

    @property
    def removed(self) -> bool:
        return self.public_key is None

    @property
    def read_only(self) -> bool:
        return self.kind == keys.READ_ONLY_AGENT

    @property
    def lead_agent(self) -> str:
        """The id of a lead agent's entry, under the name its JSON gives it."""
        if self.kind != keys.LEAD_AGENT:
            raise AttributeError("a read-only agent's entry names no lead agent")
        return self.agent_id

    def public_key_hash(self) -> Optional[str]:
        """What /v1/mesh shows of the key (R5.20): its hash, or None for a removal."""
        return None if self.public_key is None else keys.key_hash(self.public_key)

    def to_json(self) -> dict:
        return {"signed": {"format_version": self.format_version, "group": self.group,
                           self.kind: self.agent_id, "key_serial": self.key_serial,
                           "public_key": self.public_key},
                "sig": self.sig}

    def signed_text(self) -> bytes:
        if self.public_key is None:
            return keys.removal_text(self.format_version, self.group, self.agent_id, self.key_serial, self.kind)
        return keys.signed_text(self.format_version, self.group, self.agent_id, self.key_serial, self.public_key,
                                self.kind)

    def verified_by(self, superuser_key: str) -> bool:
        """R4.12. With no super user key for the group nothing is verified. A
        removal is verified over its own text (R4.23)."""
        if not superuser_key:
            return False
        return keys.verify(keys.key_bytes(superuser_key), keys.sig_bytes(self.sig), self.signed_text())


def _signed(value, what: str, names: tuple) -> tuple:
    """(the `signed` object, `sig`) of an entry or a statement, with every
    field named present and the signature of the right length."""
    obj = _object(value, what)
    for name in ("signed", "sig"):
        if name not in obj:
            raise bad(f"{what} lacks {name!r}")
    signed = _object(obj["signed"], f"{what}.signed")
    for name in names:
        if name not in signed:
            raise bad(f"{what}.signed lacks {name!r}")
    if _int(signed["format_version"], f"{what}.signed.format_version") != keys.FORMAT_VERSION:
        raise bad(f"{what}.signed.format_version must be {keys.FORMAT_VERSION}")
    if keys.sig_bytes(obj["sig"]) is None:
        raise bad(f"{what}.sig is not a signature: {keys.SIG_BYTES} bytes in base64")
    return signed, obj["sig"]


def parse_key_entry(value, what: str = "key") -> KeyEntry:
    """A well-formed entry (R4.11), or 400. The two long strings are held to
    their one length each, and a refusal repeats neither of them. `public_key`
    is a key, or null in a removal (R4.23); the field is there either way. The
    entry names a lead agent or a read-only agent (R4.24): one with both
    names, or with neither, is not well formed."""
    signed, sig = _signed(value, what, ("format_version", "group", "key_serial", "public_key"))
    named = [kind for kind in keys.AGENT_KINDS if kind in signed]
    if len(named) != 1:
        raise bad(f"{what}.signed must have one of 'lead_agent' and 'read_only_agent', and has "
                  f"{'both' if named else 'neither'}")
    kind = named[0]
    group = _id(signed["group"], f"{what}.signed.group")
    agent_id = _id(signed[kind], f"{what}.signed.{kind}")
    serial = _serial(signed["key_serial"], f"{what}.signed.key_serial")
    if signed["public_key"] is not None and keys.key_bytes(signed["public_key"]) is None:
        raise bad(f"{what}.signed.public_key is not a key: {keys.KEY_PREFIX} and {keys.KEY_BYTES} bytes in base64, "
                  f"or null in a removal")
    return KeyEntry(group=group, agent_id=agent_id, key_serial=serial, public_key=signed["public_key"], sig=sig,
                    kind=kind)


# -------------------------------------------------------------------- statement

@dataclass(frozen=True)
class Statement:
    """A lead agent's list of its agents with its signature over it (4.5)."""
    group: str
    lead_agent: str
    key_serial: int
    statement_serial: int
    expires_at: int                     # milliseconds since 1970, UTC, by the lead agent's clock (R4.20)
    agents: tuple
    sig: str
    format_version: int = keys.FORMAT_VERSION

    def version(self) -> tuple:
        """R4.19: what makes one statement of a lead agent newer than another."""
        return (self.key_serial, self.statement_serial)

    def to_json(self) -> dict:
        return {"signed": {"format_version": self.format_version, "group": self.group,
                           "lead_agent": self.lead_agent, "key_serial": self.key_serial,
                           "statement_serial": self.statement_serial, "expires_at": self.expires_at,
                           "agents": [a.to_json() for a in self.agents]},
                "sig": self.sig}

    def signed_text(self) -> bytes:
        return keys.statement_text(self.format_version, self.group, self.lead_agent, self.key_serial,
                                   self.statement_serial, self.expires_at, (a.fields() for a in self.agents))

    def verified_by(self, entry: KeyEntry) -> bool:
        """R4.17: the signature checks against the key of the entry with this
        statement's key serial, for this lead agent in this group. A removal
        has no key, and verifies nothing (R4.23)."""
        if (entry is None or entry.kind != keys.LEAD_AGENT or entry.public_key is None
                or entry.key_serial != self.key_serial or entry.agent_id != self.lead_agent
                or entry.group != self.group):
            return False
        return keys.verify(keys.key_bytes(entry.public_key), keys.sig_bytes(self.sig), self.signed_text())


def parse_statement(value, what: str = "statement") -> Statement:
    """A well-formed statement (R4.16), or 400. A refusal does not repeat the
    signature."""
    signed, sig = _signed(value, what, ("format_version", "group", "lead_agent", "key_serial", "statement_serial",
                                        "expires_at", "agents"))
    return Statement(
        group=_id(signed["group"], f"{what}.signed.group"),
        lead_agent=_id(signed["lead_agent"], f"{what}.signed.lead_agent"),
        key_serial=_serial(signed["key_serial"], f"{what}.signed.key_serial"),
        statement_serial=_serial(signed["statement_serial"], f"{what}.signed.statement_serial"),
        expires_at=_serial(signed["expires_at"], f"{what}.signed.expires_at"),
        agents=parse_agents(signed["agents"], f"{what}.signed.agents"),
        sig=sig)


# ---------------------------------------------------------------------- granges

class GrangeEntry(NamedTuple):
    """All a grange says of itself (4.2): `[incarnation, counter, leaving]`."""
    incarnation: int
    counter: int
    leaving: bool = False

    def to_json(self) -> list:
        return [self.incarnation, self.counter, self.leaving]

    def version(self) -> tuple:
        """R4.5: the greater `(incarnation, counter)` is the newer entry."""
        return (self.incarnation, self.counter)


def parse_granges(value, what: str = GRANGES_FIELD) -> dict:
    obj = _object(value, what)
    if len(obj) > MAX_GRANGES:
        raise too_big(f"{what} has {len(obj)} entries; at most {MAX_GRANGES}")
    out = {}
    for gid, entry in obj.items():
        gid = _id(gid, f"an id in {what}")
        items = _list(entry, f"{what}[{gid!r}]")
        if len(items) != 3:
            raise bad(f"{what}[{gid!r}] must be [incarnation, counter, leaving]")
        out[gid] = GrangeEntry(_int(items[0], f"{what}[{gid!r}].incarnation"),
                               _int(items[1], f"{what}[{gid!r}].counter", minimum=1),
                               _bool(items[2], f"{what}[{gid!r}].leaving"))
    return out


def parse_lead_agent_digest(value, what: str = DIGEST_FIELD) -> dict:
    """lead agent id -> (key_serial, statement_serial) (R5.40). The statement
    serial is 0 when the sender has taken no statement under that key."""
    obj = _object(value, what)
    if len(obj) > MAX_DIGEST_ENTRIES:
        raise too_big(f"{what} has {len(obj)} entries; at most {MAX_DIGEST_ENTRIES}")
    out = {}
    for lead, entry in obj.items():
        lead = _id(lead, f"an id in {what}")
        items = _list(entry, f"{what}[{lead!r}]")
        if len(items) != 2:
            raise bad(f"{what}[{lead!r}] must be [key_serial, statement_serial]")
        out[lead] = (_serial(items[0], f"{what}[{lead!r}].key_serial"),
                     _serial(items[1], f"{what}[{lead!r}].statement_serial", minimum=0))
    return out


def parse_read_only_agent_digest(value, what: str = READ_ONLY_DIGEST_FIELD) -> dict:
    """read-only agent id -> key_serial (R5.40): a number alone, since a
    read-only agent has no statement."""
    obj = _object(value, what)
    if len(obj) > MAX_READ_ONLY_DIGEST_ENTRIES:
        raise too_big(f"{what} has {len(obj)} entries; at most {MAX_READ_ONLY_DIGEST_ENTRIES}")
    return {_id(agent, f"an id in {what}"): _serial(serial, f"{what}[{agent!r}]") for agent, serial in obj.items()}


# -------------------------------------------------------------- gossip message

@dataclass
class GossipMessage:
    """POST /v1/gossip body (5.3): `proto`, and one group object. A push has
    what changed and neither digest; a repair request has the sender's whole
    list of granges and its two digests, of lead agents and of read-only
    agents; a repair answer has those and the key entries and statements the
    requester lacks (R5.10)."""
    proto: int
    group: str                                  # the group object's `name`
    sender: str                                 # `sending_grange`
    granges: dict                               # grange id -> GrangeEntry
    digest: Optional[dict] = None               # lead agent id -> (key_serial, statement_serial); None in a push
    read_only_digest: Optional[dict] = None     # read-only agent id -> key_serial; None in a push (R5.40)
    key_entries: tuple = ()                     # of lead agents and of read-only agents (R4.24)
    statements: tuple = ()
    superuser_hash: Optional[str] = None        # R5.34; None when the sender has no super user key for the group

    @property
    def is_repair(self) -> bool:
        return self.digest is not None

    def to_json(self) -> dict:
        group = {"name": self.group, HASH_FIELD: self.superuser_hash, SENDER_FIELD: self.sender,
                 GRANGES_FIELD: {gid: e.to_json() for gid, e in self.granges.items()}}
        if self.digest is not None:
            group[DIGEST_FIELD] = {lead: list(pair) for lead, pair in self.digest.items()}
            group[READ_ONLY_DIGEST_FIELD] = dict(self.read_only_digest or {})
        group[ENTRIES_FIELD] = [e.to_json() for e in self.key_entries]
        group[STATEMENTS_FIELD] = [s.to_json() for s in self.statements]
        return {"proto": self.proto, GROUP_FIELD: group}


def gossip_header(value) -> tuple:
    """(proto, group name, hash) as sent, before anything else is checked, so
    that another `proto`, a group this grange does not carry, and another
    super user key can each be answered with 409 (R5.11, R5.34) even when the
    rest would not parse. A message with no group object, or whose group has
    no name that is an id, is malformed (R5.39)."""
    obj = _object(value, "body")
    proto = obj.get("proto")
    if proto != PROTO:
        return proto, None, None
    group = _object(obj.get(GROUP_FIELD), GROUP_FIELD) if GROUP_FIELD in obj else None
    if group is None:
        raise bad(f"body lacks {GROUP_FIELD!r}: a message is about one group")
    if "name" not in group:
        raise bad(f"{GROUP_FIELD} lacks 'name'")
    return proto, _id(group["name"], f"{GROUP_FIELD}.name"), group.get(HASH_FIELD)


def parse_gossip(value) -> GossipMessage:
    obj = _object(value, "body")
    for key in ("proto", GROUP_FIELD):
        if key not in obj:
            raise bad(f"body lacks {key!r}")
    group = _object(obj[GROUP_FIELD], GROUP_FIELD)
    for key in ("name", HASH_FIELD, SENDER_FIELD, GRANGES_FIELD, ENTRIES_FIELD, STATEMENTS_FIELD):
        if key not in group:
            raise bad(f"{GROUP_FIELD} lacks {key!r}")
    name = _id(group["name"], f"{GROUP_FIELD}.name")
    if group[HASH_FIELD] is not None and not keys.is_key_hash(group[HASH_FIELD]):
        raise bad(f"{HASH_FIELD} must be null, or {keys.HASH_PREFIX} and 64 hexadecimal digits")
    entries = _list(group[ENTRIES_FIELD], ENTRIES_FIELD)
    if len(entries) > MAX_KEY_ENTRIES_PER_MESSAGE:
        raise too_big(f"{ENTRIES_FIELD} has {len(entries)} entries; at most {MAX_KEY_ENTRIES_PER_MESSAGE}")
    statements = _list(group[STATEMENTS_FIELD], STATEMENTS_FIELD)
    if len(statements) > MAX_STATEMENTS_PER_MESSAGE:
        raise too_big(f"{STATEMENTS_FIELD} has {len(statements)} statements; at most {MAX_STATEMENTS_PER_MESSAGE}")
    key_entries = tuple(parse_key_entry(e, f"{ENTRIES_FIELD}[{i}]") for i, e in enumerate(entries))
    parsed = tuple(parse_statement(s, f"{STATEMENTS_FIELD}[{i}]") for i, s in enumerate(statements))
    if any(e.group != name for e in key_entries) or any(s.group != name for s in parsed):
        raise bad(f"a key entry or a statement is for another group than the one it sits in")      # R5.39
    digest, read_only_digest = group.get(DIGEST_FIELD), group.get(READ_ONLY_DIGEST_FIELD)
    if (digest is None) != (read_only_digest is None):
        raise bad(f"a repair carries both {DIGEST_FIELD} and {READ_ONLY_DIGEST_FIELD}, and a push neither (R5.10)")
    return GossipMessage(
        proto=_int(obj["proto"], "proto"),
        group=name,
        sender=_id(group[SENDER_FIELD], SENDER_FIELD),
        superuser_hash=group[HASH_FIELD],
        granges=parse_granges(group[GRANGES_FIELD]),
        digest=None if digest is None else parse_lead_agent_digest(digest),
        read_only_digest=None if read_only_digest is None else parse_read_only_agent_digest(read_only_digest),
        key_entries=key_entries,
        statements=parsed)
