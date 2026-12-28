"""The encrypted port (R3.15, 5.8): a grange's TLS key, the certificate made
from it, the server's side of a connection and a caller's.

The key is ML-DSA-44 (R5.50). The grange makes it at its first start with the
image's `openssl` command and keeps it in its volume, and nothing else it
keeps. The certificate is made again at every start, held in memory, and
says nothing a caller goes by: a caller holds a grange to the key's hash, as
`ssh` holds a host to its key (R5.51), so the certificate is never checked
against an authority, a name, or a date.

A connection is TLS 1.3 with the key exchange X25519MLKEM768 and no other,
and the grange proves its key with an ML-DSA-44 signature and no other
(R5.49). No session ticket is given, so every connection proves the key again.

This module is also what the repo's own callers use, the health check and the
tools: the hash of the key a certificate carries, and a connection held to
one hash.
"""
from __future__ import annotations

import hashlib
import http.client
import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Optional

DIRECTORY = Path("/var/lib/grange-tls")      # the volume `grange-tls` (R8.1)
PRIVATE_KEY_NAME = "tls_private_key.pem"
PUBLIC_KEY_NAME = "tls_public_key.der"       # the public half, as SubjectPublicKeyInfo
GROUP = "X25519MLKEM768"                     # R5.49: ML-KEM-768 (FIPS 203) joined with X25519
SIGALG = "mldsa44"                           # R5.49: ML-DSA-44 (FIPS 204)
CERTIFICATE_DAYS = 365                       # R5.50: a year; no caller looks at it
HASH_PREFIX = "sha256:"
KEY_BYTES = 1312

# A SubjectPublicKeyInfo of an ML-DSA-44 key, up to the key's 1312 bytes: the
# algorithm id-ml-dsa-44 (2.16.840.1.101.3.4.3.17) with no parameters, and a
# bit string with no unused bits. It is the same for every such key.
SPKI_HEAD = bytes.fromhex("30820532300b06096086480165030403110382052100")


class TlsError(Exception):
    """The grange cannot serve its port encrypted; it refuses to start (R8.2)."""


class KeyRefused(Exception):
    """A grange showed a key its caller does not hold it to; nothing was sent."""

    def __init__(self, message: str, shown: Optional[str] = None, expected: Optional[str] = None):
        super().__init__(message)
        self.shown, self.expected = shown, expected


# ---------------------------------------------------------------------- the hash of a key

def raw_key(spki: bytes) -> Optional[bytes]:
    """The 1312 bytes of an ML-DSA-44 key from its SubjectPublicKeyInfo, or None."""
    if len(spki) != len(SPKI_HEAD) + KEY_BYTES or not spki.startswith(SPKI_HEAD):
        return None
    return spki[len(SPKI_HEAD):]


def key_hash(raw: bytes) -> str:
    """R5.50: `sha256:` and the SHA-256 of the key's bytes, as R5.34 writes a key's hash."""
    return HASH_PREFIX + hashlib.sha256(raw).hexdigest()


def _element(der: bytes, at: int) -> tuple:
    """(tag, where the content starts, where it ends) of the DER element at `at`."""
    if at + 2 > len(der):
        raise ValueError("cut short")
    tag, first = der[at], der[at + 1]
    at += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or at + count > len(der):
            raise ValueError("a length this reader does not take")
        length = int.from_bytes(der[at:at + count], "big")
        at += count
    if at + length > len(der):
        raise ValueError("cut short")
    return tag, at, at + length


def spki_of_certificate(der: bytes) -> Optional[bytes]:
    """The SubjectPublicKeyInfo of an X.509 certificate in DER, or None. Only
    the fields before it are walked, and only as far as their lengths."""
    try:
        tag, start, end = _element(der, 0)                   # Certificate
        if tag != 0x30 or end != len(der):
            return None
        tag, at, _ = _element(der, start)                    # TBSCertificate
        if tag != 0x30:
            return None
        tag, _, end = _element(der, at)
        if tag == 0xA0:                                      # [0] version
            at = end
            tag, _, end = _element(der, at)
        if tag != 0x02:                                      # serialNumber
            return None
        at = end
        for _ in range(4):                                   # signature, issuer, validity, subject
            tag, _, end = _element(der, at)
            if tag != 0x30:
                return None
            at = end
        tag, _, end = _element(der, at)                      # subjectPublicKeyInfo
        return der[at:end] if tag == 0x30 else None
    except ValueError:
        return None


def hash_of_certificate(der: Optional[bytes]) -> Optional[str]:
    """The hash of the ML-DSA-44 key a certificate carries, or None when it
    carries another kind of key or is no certificate this reader can walk."""
    spki = spki_of_certificate(der) if der else None
    raw = raw_key(spki) if spki is not None else None
    return key_hash(raw) if raw is not None else None


# ---------------------------------------------------------------------- the grange's own key

def _openssl(*args: str) -> bytes:
    command = shutil.which("openssl")
    if command is None:
        raise TlsError("there is no `openssl` command to make the TLS key with (R5.50)")
    done = subprocess.run([command, *args], capture_output=True, timeout=60)
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise TlsError(f"`openssl {args[0]}` failed: {said[-1] if said else done.returncode}; "
                       f"the image's OpenSSL must be 3.5 or later (R8.2)")
    return done.stdout


def make_key(directory: Path) -> None:
    """A new ML-DSA-44 key pair in `directory`, readable by this user alone.
    The public half is put in place first, so a start cut short leaves no
    private key without its public half."""
    private, public = directory / PRIVATE_KEY_NAME, directory / PUBLIC_KEY_NAME
    new_private, new_public = directory / f".new-{PRIVATE_KEY_NAME}", directory / f".new-{PUBLIC_KEY_NAME}"
    old = os.umask(0o077)
    try:
        _openssl("genpkey", "-algorithm", "ML-DSA-44", "-out", str(new_private))
        _openssl("pkey", "-in", str(new_private), "-pubout", "-outform", "DER", "-out", str(new_public))
    finally:
        os.umask(old)
    os.replace(new_public, public)
    os.replace(new_private, private)


def public_key_hash(directory: Path) -> str:
    """The hash of the key whose public half is kept in `directory`. What the
    health check holds the grange to (R5.48), and what `make up` prints."""
    spki = (directory / PUBLIC_KEY_NAME).read_bytes()
    raw = raw_key(spki)
    if raw is None:
        raise TlsError(f"{directory / PUBLIC_KEY_NAME} is not the public half of an ML-DSA-44 key")
    return key_hash(raw)


def load_key(directory: Path) -> tuple:
    """(the private key file, the key's hash, whether it was made now). A
    directory with no key gets one (R5.50). One whose key others can read, or
    whose two halves do not belong together, is refused: `make new-tls-key`
    makes a new pair."""
    private, public = directory / PRIVATE_KEY_NAME, directory / PUBLIC_KEY_NAME
    made = False
    if not private.exists():
        if not directory.is_dir() or not os.access(directory, os.W_OK | os.X_OK):
            raise TlsError(f"{directory} is not a directory this grange can write its TLS key to; "
                           f"the volume grange-tls is mounted there (R5.50)")
        make_key(directory)
        made = True
    if private.stat().st_mode & 0o077:
        raise TlsError(f"{private} can be read by others than the grange; `make new-tls-key` makes a new key")
    derived = _openssl("pkey", "-in", str(private), "-pubout", "-outform", "DER")
    raw = raw_key(derived)
    if raw is None:
        raise TlsError(f"{private} is not an ML-DSA-44 key; `make new-tls-key` makes one")
    if not public.exists() or public.read_bytes() != derived:
        raise TlsError(f"{public} is not the public half of {private}; `make new-tls-key` makes a new pair")
    return private, key_hash(raw), made


def make_certificate(private: Path, grange_id: str) -> bytes:
    """R5.50: a certificate in PEM, signed with the key itself, naming the
    grange, good for a year."""
    return _openssl("x509", "-new", "-key", str(private), "-subj", f"/CN={grange_id}",
                    "-days", str(CERTIFICATE_DAYS))


def _load_chain(context: ssl.SSLContext, certificate: bytes, private: Path) -> None:
    """The certificate from memory where the system has a file for that, so
    nothing is written (R8.12); elsewhere, as on a developer's Mac in the
    tests, from a file that is gone once it is read."""
    if hasattr(os, "memfd_create"):
        fd = os.memfd_create("grange-tls-certificate", os.MFD_CLOEXEC)
        try:
            os.write(fd, certificate)
            context.load_cert_chain(f"/proc/self/fd/{fd}", str(private))
        finally:
            os.close(fd)
        return
    with tempfile.TemporaryDirectory(prefix="grange-tls-") as where:
        path = Path(where) / "certificate.pem"
        path.write_bytes(certificate)
        context.load_cert_chain(str(path), str(private))


def server_context(private: Path, certificate: bytes) -> ssl.SSLContext:
    """R5.49: TLS 1.3 alone, X25519MLKEM768 alone, ML-DSA-44 alone, no
    session tickets."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if not hasattr(context, "set_groups") or not hasattr(context, "set_server_sigalgs"):
        raise TlsError("this Python's ssl module cannot hold a connection to one key exchange "
                       "(SSLContext.set_groups, Python 3.15 or later); the image is python:3.15-slim (R8.2)")
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        context.set_groups(GROUP)
        context.set_server_sigalgs(SIGALG)
    except (ssl.SSLError, ValueError) as e:
        raise TlsError(f"this OpenSSL ({ssl.OPENSSL_VERSION}) cannot offer {GROUP} with {SIGALG}; "
                       f"it must be 3.5 or later (R8.2): {e}") from None
    context.num_tickets = 0
    try:
        _load_chain(context, certificate, private)
    except ssl.SSLError as e:
        raise TlsError(f"this OpenSSL ({ssl.OPENSSL_VERSION}) cannot serve an ML-DSA-44 key (R8.2): {e}") from None
    return context


class Held:
    """What a grange serves its port with: the context, and the hash of its key."""

    def __init__(self, context: ssl.SSLContext, public_key_hash: str, made: bool):
        self.context, self.public_key_hash, self.made = context, public_key_hash, made


def setup(directory: Path, grange_id: str) -> Held:
    """6.1 step 4: load the TLS key, or make it, and make the certificate."""
    private, hashed, made = load_key(directory)
    return Held(server_context(private, make_certificate(private, grange_id)), hashed, made)


# ---------------------------------------------------------------------- a caller

def client_context() -> ssl.SSLContext:
    """A caller's side (R5.51): TLS 1.3, X25519MLKEM768 where this Python can
    be held to it (on an older one OpenSSL 3.5 offers it first anyway), and
    no check of the certificate itself: the key's hash is checked instead,
    once the handshake is done."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(context, "set_groups"):
        context.set_groups(GROUP)
    return context


def held_to(expected: str) -> Callable[[str], None]:
    """A check for HeldConnection that takes one hash and refuses any other."""
    def check(shown: str) -> None:
        if shown != expected:
            raise KeyRefused(f"the grange shows TLS key {shown}, and it is held to {expected}", shown, expected)
    return check


class HeldConnection(http.client.HTTPSConnection):
    """An HTTPS connection held to one TLS key. Once the handshake is done,
    and before anything is sent, `check` is given the hash of the key the
    grange's certificate carries, and raises to refuse it. A connection that
    http.client opens again is checked again."""

    def __init__(self, host: str, port: int, check: Callable[[str], None], timeout: float = 10.0):
        super().__init__(host, port, timeout=timeout, context=client_context())
        self._check = check
        self.shown_hash: Optional[str] = None

    def connect(self) -> None:
        super().connect()
        try:
            shown = hash_of_certificate(self.sock.getpeercert(binary_form=True))
            if shown is None:
                raise KeyRefused(f"what answers at {self.host}:{self.port} shows no ML-DSA-44 key")
            self.shown_hash = shown
            self._check(shown)
        except BaseException:
            self.close()
            raise
