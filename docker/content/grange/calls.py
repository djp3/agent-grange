"""A signed call to the local API (5.7): the six headers a call carries
(R5.44), the check of its signature in the order R5.46 gives, and what a key
of each kind may ask (R5.47).

A grange checks a call and remembers nothing of it: no session, no token, and
no list of calls it has seen. It signs nothing itself (R3.11), so its answer
carries no signature.
"""
from __future__ import annotations

import re
from typing import NamedTuple, Optional

from . import keys
from .config import SIGNED_AT_WINDOW_MS, is_grange_id
from .state import (GROUP_NOT_CARRIED, GROUP_WITHOUT_SUPERUSER_KEY, KEY_REMOVED, KEY_SERIAL_MISMATCH, NO_KEY_ENTRY,
                    SIGNATURE_INVALID, Refusal)

GROUP_HEADER = "Grange-Group"
KIND_HEADER = "Grange-Signer-Kind"
ID_HEADER = "Grange-Signer-Id"
SERIAL_HEADER = "Grange-Key-Serial"
SIGNED_AT_HEADER = "Grange-Signed-At"
SIGNATURE_HEADER = "Grange-Signature"
CHALLENGE = {"WWW-Authenticate": "Grange-Signature"}     # on every 401, as HTTP asks of one (R5.46)

# Why a call is refused, as a program reads it (R5.42), beside the codes a put shares with it.
CALL_NOT_SIGNED = "call_not_signed"
SIGNED_TOO_LONG_AGO = "signed_too_long_ago"
SIGNED_TOO_FAR_AHEAD = "signed_too_far_ahead"
KEY_KIND_NOT_ALLOWED = "key_kind_not_allowed"
NOT_THE_SIGNERS_GROUP = "not_the_signers_group"
NOT_THE_SIGNERS_STATEMENT = "not_the_signers_statement"

EVERY_KIND = keys.SIGNER_KINDS
# R5.47: the kinds of key that may make each call. A read-only agent's key reads and pings, and
# nothing that writes; a lead agent's also puts a statement; the super user's alone puts or removes
# a key entry.
MAY = {
    ("GET", "/health"): EVERY_KIND,
    ("GET", "/version"): EVERY_KIND,
    ("GET", "/v1/agents"): EVERY_KIND,
    ("GET", "/v1/mesh"): EVERY_KIND,
    ("GET", "/v1/mesh/gossip"): EVERY_KIND,
    ("GET", "/v1/tailnet"): EVERY_KIND,
    ("POST", "/v1/tailnet/ping"): EVERY_KIND,
    ("PUT", "/v1/statement"): (keys.LEAD_AGENT, keys.SUPERUSER),
    ("PUT", "/v1/key"): (keys.SUPERUSER,),
    ("DELETE", "/v1/key"): (keys.SUPERUSER,),
}
ROUTES: dict = {}                       # path -> the methods it accepts
for (_method, _path) in MAY:
    ROUTES[_path] = ROUTES.get(_path, ()) + (_method,)

_INTEGER = re.compile(r"[1-9][0-9]{0,15}")          # no sign, no leading zero, and at most the digits 2**53 has
_OWS = " \t"                                        # the space HTTP allows around a header's value
_WORDS = {keys.LEAD_AGENT: "lead agent", keys.READ_ONLY_AGENT: "read-only agent", keys.SUPERUSER: "super user"}


class Caller(NamedTuple):
    """Who signed a call: the group it is signed for, the kind of key, and
    for a lead agent's key or a read-only agent's the id and the key serial.
    A grange holds one only once the call's signature has checked (R5.46)."""
    group: str
    kind: str
    agent_id: Optional[str] = None
    key_serial: Optional[int] = None


def _unsigned(why: str) -> Refusal:
    return Refusal(401, f"the call is not signed: {why}", reason=CALL_NOT_SIGNED)


def _header(headers, name: str, wanted: bool = True) -> Optional[str]:
    """The one value of a header, without the space HTTP allows around it.
    A header that is missing, or there twice, makes the call not signed, and
    so does one that a call of this kind does not have (R5.44)."""
    # A request line with no HTTP version has no headers, and newer Pythons then give an empty dict.
    values = headers.get_all(name) or [] if hasattr(headers, "get_all") else []
    if not wanted:
        if values:
            raise _unsigned(f"a call signed with a super user's key has no {name} header")
        return None
    if not values:
        raise _unsigned(f"it has no {name} header")
    if len(values) > 1:
        raise _unsigned(f"it has the {name} header {len(values)} times")
    return values[0].strip(_OWS)


def _integer(text: str, name: str) -> int:
    if _INTEGER.fullmatch(text) is None or int(text) >= keys.SERIAL_LIMIT:
        raise _unsigned(f"{name} must be an integer from 1 to {keys.SERIAL_LIMIT - 1}, in decimal digits with no "
                        f"sign and no leading zero")
    return int(text)


def read_headers(headers) -> tuple:
    """(Caller, the time of signing, the signature's bytes) as a call's
    headers give them, or the 401 of a call that is not signed (R5.44).
    `headers` is the request's, read without regard to the case of a name.
    Nothing here says the signature checks. A refusal repeats no value."""
    group = _header(headers, GROUP_HEADER)
    kind = _header(headers, KIND_HEADER)
    if not is_grange_id(group):
        raise _unsigned(f"{GROUP_HEADER} must be a group's name: 1 to 56 lowercase letters, digits, or hyphens, "
                        f"not starting or ending with a hyphen")
    if kind not in keys.SIGNER_KINDS:
        raise _unsigned(f"{KIND_HEADER} must be one of {', '.join(keys.SIGNER_KINDS)}")
    by_an_agent = kind != keys.SUPERUSER
    agent_id = _header(headers, ID_HEADER, wanted=by_an_agent)
    serial = _header(headers, SERIAL_HEADER, wanted=by_an_agent)
    if by_an_agent:
        if not is_grange_id(agent_id):
            raise _unsigned(f"{ID_HEADER} must be an id: 1 to 56 lowercase letters, digits, or hyphens, not "
                            f"starting or ending with a hyphen")
        serial = _integer(serial, SERIAL_HEADER)
    signed_at = _integer(_header(headers, SIGNED_AT_HEADER), SIGNED_AT_HEADER)
    signature = keys.sig_bytes(_header(headers, SIGNATURE_HEADER))
    if signature is None:
        raise _unsigned(f"{SIGNATURE_HEADER} must be a signature: {keys.SIG_BYTES} bytes in base64")
    return Caller(group, kind, agent_id, serial), signed_at, signature


def check(store, headers, method: str, target, body: bytes) -> Caller:
    """The caller, when the call's signature checks (R5.46). Otherwise the
    Refusal, a 401 with its code, for the first of these that fails, in this
    order: the headers; the group, carried here with a super user key; for a
    lead agent's key or a read-only agent's, the entry remembered, which is
    no removal and has the call's serial; the signature, over the text of
    R5.45; and the time of signing, within 60 seconds of this grange's clock.
    The time comes after the signature, so that only a caller with a key is
    told this grange's clock. `target` is the request target as the request
    line has it, and `body` what arrived, empty when nothing did."""
    caller, signed_at, signature = read_headers(headers)
    cfg = store.cfg
    if not cfg.carries(caller.group):
        raise Refusal(401, f"this grange does not carry the group {caller.group!r}", reason=GROUP_NOT_CARRIED)
    key = cfg.superuser_key(caller.group)
    if not key:
        raise Refusal(401, f"this grange has no super user key for the group {caller.group!r}, so it can check no "
                           f"call for it", reason=GROUP_WITHOUT_SUPERUSER_KEY)
    if caller.kind != keys.SUPERUSER:
        who = f"the {_WORDS[caller.kind]} {caller.agent_id} in {caller.group}"
        entry = store.key_entry(caller.group, caller.agent_id, caller.kind)
        if entry is None:
            raise Refusal(401, f"this grange remembers no key entry for {who}", reason=NO_KEY_ENTRY)
        if entry.removed:
            raise Refusal(401, f"the key of {who} was removed, with serial {entry.key_serial}; its group's super "
                               f"user has to sign it a key again",
                          reason=KEY_REMOVED, key_serial_remembered=entry.key_serial)
        if entry.key_serial != caller.key_serial:
            raise Refusal(401, f"the call names key serial {caller.key_serial}, and this grange remembers key "
                               f"serial {entry.key_serial} for {who}",
                          reason=KEY_SERIAL_MISMATCH, key_serial_remembered=entry.key_serial)
        key = entry.public_key
    text = keys.call_text(caller.group, caller.kind, caller.agent_id, caller.key_serial, signed_at, method, target,
                          body)
    if not keys.verify(keys.key_bytes(key), signature, text):
        raise Refusal(401, "the call's signature does not check against the signer's key, over the method, the "
                           "request target, and the body as they arrived", reason=SIGNATURE_INVALID)
    now = store.now_ms()
    if signed_at < now - SIGNED_AT_WINDOW_MS:
        raise Refusal(401, f"the call was signed at {signed_at}, more than {SIGNED_AT_WINDOW_MS // 1000} seconds "
                           f"before this grange's clock, which reads {now} (milliseconds since 1970)",
                      reason=SIGNED_TOO_LONG_AGO, signed_at=signed_at, grange_clock=now)
    if signed_at > now + SIGNED_AT_WINDOW_MS:
        raise Refusal(401, f"the call was signed at {signed_at}, more than {SIGNED_AT_WINDOW_MS // 1000} seconds "
                           f"ahead of this grange's clock, which reads {now} (milliseconds since 1970)",
                      reason=SIGNED_TOO_FAR_AHEAD, signed_at=signed_at, grange_clock=now)
    return caller


def may(caller: Caller, method: str, path: str) -> None:
    """R5.47: a key of the caller's kind may make this call, or the 403 that
    names the kinds that may. For a route and a method there are."""
    kinds = MAY[(method, path)]
    if caller.kind not in kinds:
        raise Refusal(403, f"a {_WORDS[caller.kind]}'s key may not ask for {method} {path}; "
                           f"{' or '.join('a ' + _WORDS[kind] + chr(39) + 's' for kind in kinds)} may",
                      reason=KEY_KIND_NOT_ALLOWED, signer_kind=caller.kind, signer_kinds_allowed=list(kinds))


def same_group(caller: Caller, group: str, what: str) -> None:
    """R5.47: a call is about the group it is signed for and no other, or 403.
    `what` names what gave the other group: `group=`, or what the call carries."""
    if group != caller.group:
        raise Refusal(403, f"the call is signed for the group {caller.group!r}, and {what} names another",
                      reason=NOT_THE_SIGNERS_GROUP, group=caller.group)


def own_statement(caller: Caller, lead_agent: str) -> None:
    """R5.47: a lead agent's key puts that lead agent's statement, or 403.
    The super user's key puts any statement of the group."""
    if caller.kind == keys.LEAD_AGENT and lead_agent != caller.agent_id:
        raise Refusal(403, f"the call is signed with the key of the lead agent {caller.agent_id}, and the "
                           f"statement names another lead agent", reason=NOT_THE_SIGNERS_STATEMENT)
