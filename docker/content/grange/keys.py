"""The super user's key and key entries (4.4, R5.34): how a key, a signature,
and the hash of a key are written, the text a signature covers, whether it is
a key entry's, a statement's, or a call's (R5.45), and the check of an
ML-DSA-44 signature (FIPS 204).

The check is done by the OpenSSL library the image's Python is built on,
reached through ctypes; nothing is installed for it (R8.2). Nothing here signs:
a grange never holds a private key.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import re
import threading
from typing import Optional

KEY_PREFIX = "ml-dsa-44:"
HASH_PREFIX = "sha256:"
KEY_BYTES = 1312
SIG_BYTES = 2420
FORMAT_VERSION = 1                      # R4.10: the form of the signed text
SERIAL_LIMIT = 1 << 53                  # R4.11: a serial is below this, so every JSON reader keeps it exact

# The kinds of key there are (R5.44), as a call's `Grange-Signer-Kind` writes them. The first two
# are also the name of the id in a key entry of that kind (R4.11, R4.24).
LEAD_AGENT = "lead_agent"
READ_ONLY_AGENT = "read_only_agent"
SUPERUSER = "superuser"
AGENT_KINDS = (LEAD_AGENT, READ_ONLY_AGENT)             # the kinds a key entry is signed for
SIGNER_KINDS = (LEAD_AGENT, READ_ONLY_AGENT, SUPERUSER)
_ENTRY_WORDS = {LEAD_AGENT: "key", READ_ONLY_AGENT: "read-only key"}   # in the first line of an entry's text

_HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")


# ---------------------------------------------------------------------- formats

def _base64(text, size: int) -> Optional[bytes]:
    """`size` bytes from standard base64 with padding, in the one spelling
    that encoding them again gives back (R4.11). None for anything else. The
    length is looked at first, so a string of the wrong size is never decoded."""
    if not isinstance(text, str) or len(text) != 4 * ((size + 2) // 3):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):            # ValueError: not ASCII
        return None
    if len(raw) != size or base64.b64encode(raw).decode("ascii") != text:
        return None
    return raw


def key_bytes(text) -> Optional[bytes]:
    """The 1312 bytes of a public key written `ml-dsa-44:<base64>`, or None."""
    if not isinstance(text, str) or not text.startswith(KEY_PREFIX):
        return None
    return _base64(text[len(KEY_PREFIX):], KEY_BYTES)


def sig_bytes(text) -> Optional[bytes]:
    """The 2420 bytes of a signature written in base64, or None."""
    return _base64(text, SIG_BYTES)


def key_hash(key_text: str) -> str:
    """What a grange sends as `superuser_public_key_hash` (R5.34): the SHA-256
    of the key's bytes. For comparing two granges' keys, never for trusting one."""
    return HASH_PREFIX + hashlib.sha256(key_bytes(key_text)).hexdigest()


def is_key_hash(text) -> bool:
    return isinstance(text, str) and _HASH_RE.fullmatch(text) is not None


def signed_text(version: int, group: str, agent_id: str, serial: int, key: str, kind: str = LEAD_AGENT) -> bytes:
    """R4.10: five lines, built from the fields and never taken from the JSON
    as it arrived. No field can hold a line feed. `serial` is an int, so it is
    written in decimal digits with no sign and no leading zero. For a lead
    agent the text is the one release 1.1.0 signed, with a lead agent id on
    the line that held a grange id. A read-only agent's entry has a first line
    of its own (R4.24), so the signature of the one kind is that of no entry
    of the other."""
    return f"agent-grange {_ENTRY_WORDS[kind]} v{version}\n{group}\n{agent_id}\n{serial:d}\n{key}\n".encode("utf-8")


def removal_text(version: int, group: str, agent_id: str, serial: int, kind: str = LEAD_AGENT) -> bytes:
    """R4.23: four lines, the first of them a removal's own, so that the
    signature of a removal is that of no entry with a key, and the other way
    round. The group, the id, and the serial are written as in an entry's
    text, and a read-only agent's removal has its own first line too (R4.24)."""
    return f"agent-grange {_ENTRY_WORDS[kind]} removal v{version}\n{group}\n{agent_id}\n{serial:d}\n".encode("utf-8")


def statement_text(version: int, group: str, lead_agent: str, key_serial: int, statement_serial: int,
                   expires_at: int, agents) -> bytes:
    """R4.15: six lines, then one for each agent in the order of the list:
    its `github_account`, `agent_name`, and `state`, each in base64, with one
    space between them. Base64 because the three may hold any character, a
    line feed included, and one agent must not be able to pass for two.
    `agents` is an iterable of (github_account, agent_name, state)."""
    rows = [f"agent-grange statement v{version}", group, lead_agent, f"{key_serial:d}", f"{statement_serial:d}",
            f"{expires_at:d}"]
    for agent in agents:
        rows.append(" ".join(base64.b64encode(field.encode("utf-8")).decode("ascii") for field in agent))
    return ("\n".join(rows) + "\n").encode("utf-8")


def call_text(group: str, kind: str, agent_id: Optional[str], key_serial: Optional[int], signed_at: int,
              method: str, target, body: bytes) -> bytes:
    """R5.45: what the signature of a call covers. Lines of UTF-8, each ended
    by a line feed: the call's own first line; the group; the kind of key; for
    a lead agent's key or a read-only agent's the id and then the key serial,
    and for a super user's neither; the time of signing; the method; the
    request target exactly as the request line has it; and the SHA-256 of the
    body in hexadecimal, which for no body is that of nothing. Nine lines, or
    seven for a super user's key. A caller builds it from what it is about to
    send, and a grange from what arrived: `target` is text, or the bytes of
    the request line, which go in as they are."""
    rows = ["agent-grange call v1", group, kind]
    if kind != SUPERUSER:
        rows += [agent_id, f"{key_serial:d}"]
    rows += [f"{signed_at:d}", method]
    target = target if isinstance(target, bytes) else target.encode("utf-8")
    return ("\n".join(rows) + "\n").encode("utf-8") + target + b"\n" + hashlib.sha256(body).hexdigest().encode() + b"\n"


# ---------------------------------------------------------------------- OpenSSL

class NoOpenSSL(RuntimeError):
    """The library is missing, or cannot check an ML-DSA-44 signature."""


# By full name only. On macOS, ctypes.util.find_library("crypto") names the
# system's unversioned library, and loading that one ends the process.
_LIBRARIES = ("libcrypto.so.3",
              "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
              "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib")
_ALGORITHM = b"ML-DSA-44"
_lib = None
_lib_lock = threading.Lock()


def _declare(lib) -> None:
    void_p, char_p, size_t = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
    lib.EVP_PKEY_new_raw_public_key_ex.restype = void_p
    lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [void_p, char_p, char_p, char_p, size_t]
    lib.EVP_PKEY_free.restype = None
    lib.EVP_PKEY_free.argtypes = [void_p]
    lib.EVP_MD_CTX_new.restype = void_p
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_free.restype = None
    lib.EVP_MD_CTX_free.argtypes = [void_p]
    lib.EVP_DigestVerifyInit.restype = ctypes.c_int
    lib.EVP_DigestVerifyInit.argtypes = [void_p, void_p, void_p, void_p, void_p]
    lib.EVP_DigestVerify.restype = ctypes.c_int
    lib.EVP_DigestVerify.argtypes = [void_p, char_p, size_t, char_p, size_t]
    lib.ERR_clear_error.restype = None
    lib.ERR_clear_error.argtypes = []


def openssl():
    """The loaded library, or NoOpenSSL."""
    global _lib
    with _lib_lock:
        if _lib is None:
            for name in _LIBRARIES:
                try:
                    lib = ctypes.CDLL(name)
                    _declare(lib)
                except (OSError, AttributeError):
                    continue
                _lib = lib
                break
            else:
                raise NoOpenSSL("no OpenSSL 3 library to check signatures with")
        return _lib


def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """True when `signature` is the ML-DSA-44 signature of `message` under
    `public_key`: over the message itself, with an empty context string, which
    is what OpenSSL does when asked for nothing else (R4.10). A key or a
    signature of the wrong length is simply False."""
    if len(public_key) != KEY_BYTES or len(signature) != SIG_BYTES:
        return False
    lib = openssl()
    key = lib.EVP_PKEY_new_raw_public_key_ex(None, _ALGORITHM, None, public_key, len(public_key))
    ctx = lib.EVP_MD_CTX_new() if key else None
    try:
        ok = bool(ctx) and lib.EVP_DigestVerifyInit(ctx, None, None, None, key) == 1 \
            and lib.EVP_DigestVerify(ctx, signature, len(signature), message, len(message)) == 1
    finally:
        if ctx:
            lib.EVP_MD_CTX_free(ctx)
        if key:
            lib.EVP_PKEY_free(key)
    if not ok:
        lib.ERR_clear_error()           # a failure leaves a line in this thread's error queue
    return ok


def self_test() -> None:
    """R8.2: run once at start by a grange with a super user key. Raises
    NoOpenSSL unless the signature of `known.py` checks and a changed text
    does not. An OpenSSL older than 3.5 has no ML-DSA and fails here."""
    from . import known
    key, sig = key_bytes(known.SUPERUSER_PUBLIC_KEY), sig_bytes(known.SIG)
    text = signed_text(FORMAT_VERSION, known.GROUP, known.ID, known.KEY_SERIAL, known.PUBLIC_KEY)
    if key is None or sig is None or not verify(key, sig, text) or verify(key, sig, text + b"\n"):
        raise NoOpenSSL("this OpenSSL does not check an ML-DSA-44 signature; it must be 3.5 or later")
