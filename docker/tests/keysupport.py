"""Making ML-DSA-44 keys and signatures for the tests. Grange itself only
checks them (keys.py); this is the other half, kept out of the image's code.
"""
from __future__ import annotations

import base64
import ctypes
import json
import unittest
from pathlib import Path

from grange import keys
from grange.model import KeyEntry

EXAMPLE = json.loads((Path(__file__).resolve().parent / "key_example.json").read_text())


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

    def entry(self, grange: str, group: str = "default", public_key: str = None, key_serial: int = 1) -> KeyEntry:
        """A key entry for `grange`, signed by this key. `public_key` is the
        grange's; one is made when none is given."""
        public_key = public_key or Signer().public
        text = keys.signed_text(keys.FORMAT_VERSION, group, grange, key_serial, public_key)
        return KeyEntry(group=group, grange=grange, key_serial=key_serial, public_key=public_key, sig=self.sign(text))
