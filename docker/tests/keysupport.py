"""Making ML-DSA-44 keys and signatures for the tests. Grange itself only
checks them (keys.py); this is the other half, kept out of the image's code.
"""
from __future__ import annotations

import base64
import ctypes
import json
import unittest
from pathlib import Path

from grange import calls, keys
from grange.calls import Caller
from grange.model import Agent, KeyEntry, Statement

# The key entry of requirements 4.4 and the statement of 4.5, whole, with the super user's public
# key the entry verifies against.
EXAMPLE = json.loads((Path(__file__).resolve().parent / "statement_example.json").read_text())


def available() -> bool:
    try:
        keys.self_test()
    except keys.NoOpenSSL:
        return False
    return True


needs_openssl = unittest.skipUnless(available(), "no OpenSSL 3.5 here to make or check an ML-DSA-44 signature")


def _lib():
    lib = keys.openssl()
    void_p, char_p, size_t = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
    lib.EVP_PKEY_CTX_new_from_name.restype = void_p
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [void_p, char_p, char_p]
    lib.EVP_PKEY_CTX_free.argtypes = [void_p]
    lib.EVP_PKEY_keygen_init.argtypes = [void_p]
    lib.EVP_PKEY_generate.argtypes = [void_p, ctypes.POINTER(void_p)]
    lib.EVP_PKEY_get_raw_public_key.argtypes = [void_p, char_p, ctypes.POINTER(size_t)]
    lib.EVP_DigestSignInit.argtypes = [void_p, void_p, void_p, void_p, void_p]
    lib.EVP_DigestSign.argtypes = [void_p, char_p, ctypes.POINTER(size_t), char_p, size_t]
    return lib


class Signer:
    """One ML-DSA-44 key pair, made for a test."""

    def __init__(self):
        lib = self.lib = _lib()
        ctx = lib.EVP_PKEY_CTX_new_from_name(None, b"ML-DSA-44", None)
        self._key = ctypes.c_void_p()
        assert ctx and lib.EVP_PKEY_keygen_init(ctx) == 1
        assert lib.EVP_PKEY_generate(ctx, ctypes.byref(self._key)) == 1
        lib.EVP_PKEY_CTX_free(ctx)
        size = ctypes.c_size_t(keys.KEY_BYTES)
        raw = ctypes.create_string_buffer(keys.KEY_BYTES)
        assert lib.EVP_PKEY_get_raw_public_key(self._key, raw, ctypes.byref(size)) == 1
        self.public = keys.KEY_PREFIX + base64.b64encode(raw.raw).decode("ascii")

    def sign(self, message: bytes) -> str:
        lib, ctx = self.lib, self.lib.EVP_MD_CTX_new()
        assert lib.EVP_DigestSignInit(ctx, None, None, None, self._key) == 1
        size = ctypes.c_size_t(keys.SIG_BYTES)
        sig = ctypes.create_string_buffer(keys.SIG_BYTES)
        assert lib.EVP_DigestSign(ctx, sig, ctypes.byref(size), message, len(message)) == 1
        lib.EVP_MD_CTX_free(ctx)
        return base64.b64encode(sig.raw[:size.value]).decode("ascii")

    def entry(self, lead_agent: str, group: str = "default", public_key: str = None, key_serial: int = 1,
              kind: str = keys.LEAD_AGENT) -> KeyEntry:
        """A key entry for `lead_agent`, signed by this key as its group's
        super user. `public_key` is the lead agent's; one is made when none is
        given. With `kind` it is a read-only agent's entry (R4.24), and the
        id a read-only agent's."""
        public_key = public_key or Signer().public
        text = keys.signed_text(keys.FORMAT_VERSION, group, lead_agent, key_serial, public_key, kind)
        return KeyEntry(group=group, agent_id=lead_agent, key_serial=key_serial, public_key=public_key,
                        sig=self.sign(text), kind=kind)

    def removal(self, lead_agent: str, group: str = "default", key_serial: int = 2,
                kind: str = keys.LEAD_AGENT) -> KeyEntry:
        """A removal of `lead_agent`'s key (R4.23), signed by this key as its
        group's super user: a key entry with no key, over a text of its own.
        With `kind` it removes a read-only agent's key (R4.24)."""
        text = keys.removal_text(keys.FORMAT_VERSION, group, lead_agent, key_serial, kind)
        return KeyEntry(group=group, agent_id=lead_agent, key_serial=key_serial, public_key=None,
                        sig=self.sign(text), kind=kind)

    def read_only_entry(self, agent_id: str, group: str = "default", public_key: str = None,
                        key_serial: int = 1) -> KeyEntry:
        """A read-only agent's key entry (R4.24), signed by this key as its group's super user."""
        return self.entry(agent_id, group, public_key, key_serial, keys.READ_ONLY_AGENT)

    def read_only_removal(self, agent_id: str, group: str = "default", key_serial: int = 2) -> KeyEntry:
        return self.removal(agent_id, group, key_serial, keys.READ_ONLY_AGENT)

    def call_headers(self, caller: Caller, signed_at: int, method: str, target: str, body: bytes = b"") -> dict:
        """The headers of a call signed with this key (R5.44): the signature
        is over the text of R5.45, built from what is about to be sent.
        `caller` says which group, which kind of key, and for a lead agent's
        or a read-only agent's key which id and which serial."""
        text = keys.call_text(caller.group, caller.kind, caller.agent_id, caller.key_serial, signed_at, method,
                              target, body)
        headers = {calls.GROUP_HEADER: caller.group, calls.KIND_HEADER: caller.kind}
        if caller.kind != keys.SUPERUSER:
            headers[calls.ID_HEADER] = caller.agent_id
            headers[calls.SERIAL_HEADER] = str(caller.key_serial)
        headers[calls.SIGNED_AT_HEADER] = str(signed_at)
        headers[calls.SIGNATURE_HEADER] = self.sign(text)
        return headers

    def superuser(self, group: str = "default") -> Caller:
        """This key as the caller it is when it signs a call as a group's super user."""
        return Caller(group, keys.SUPERUSER)

    def statement(self, lead_agent: str, statement_serial: int, expires_at: int, agents=(), group: str = "default",
                  key_serial: int = 1) -> Statement:
        """A statement signed by this key as the lead agent's own."""
        agents = tuple(agents)
        text = keys.statement_text(keys.FORMAT_VERSION, group, lead_agent, key_serial, statement_serial, expires_at,
                                   (a.fields() for a in agents))
        return Statement(group=group, lead_agent=lead_agent, key_serial=key_serial, statement_serial=statement_serial,
                         expires_at=expires_at, agents=agents, sig=self.sign(text))


class Lead:
    """A lead agent for a test: its id, its key, and the key entry a super
    user signed for it."""
    kind = keys.LEAD_AGENT

    def __init__(self, superuser: Signer, lead_agent: str, group: str = "default", key_serial: int = 1):
        self.superuser, self.id, self.group, self.key_serial = superuser, lead_agent, group, key_serial
        self.signer = Signer()
        self.entry = superuser.entry(lead_agent, group, self.signer.public, key_serial, self.kind)
        self.serial = 0
        self.newest = key_serial              # the serial of the newest entry signed for it, a removal or not

    def removal(self) -> KeyEntry:
        """A removal of this lead agent's key, with the next key serial
        (R4.23). The lead agent keeps its key pair, and what it signs goes on
        naming the serial that key had."""
        self.newest += 1
        return self.superuser.removal(self.id, self.group, self.newest, self.kind)

    def new_key(self) -> KeyEntry:
        """A new key pair, and its entry with the next key serial."""
        self.signer = Signer()
        self.newest += 1
        self.key_serial = self.newest
        self.serial = 0
        self.entry = self.superuser.entry(self.id, self.group, self.signer.public, self.key_serial, self.kind)
        return self.entry

    @property
    def caller(self) -> Caller:
        """Who this agent is when it signs a call with its key (R5.44)."""
        return Caller(self.group, self.kind, self.id, self.key_serial)

    def call_headers(self, signed_at: int, method: str, target: str, body: bytes = b"") -> dict:
        """The headers of a call this agent signs with its own key."""
        return self.signer.call_headers(self.caller, signed_at, method, target, body)

    def statement(self, expires_at: int, agents=(), serial: int = None) -> Statement:
        """The next statement, or the one with the serial given."""
        self.serial = serial if serial is not None else self.serial + 1
        return self.signer.statement(self.id, self.serial, expires_at, agents, self.group, self.key_serial)


class Reader(Lead):
    """A read-only agent for a test (R4.24): its id, its key, and the key
    entry a super user signed for it. It signs calls and nothing else, so its
    statements are for showing that none is taken."""
    kind = keys.READ_ONLY_AGENT


def agent(name: str, state: str = "busy", account: str = "djp3") -> Agent:
    return Agent(github_account=account, agent_name=name, state=state)
