#!/usr/bin/env python3
"""The grange's TLS key, from the Makefile (R5.50), run inside the grange's
container as its user:

  python3 /app/tls_key.py hash   print the hash a caller confirms
  python3 /app/tls_key.py new    put a new key pair in the volume; the grange
                                 serves it from its next start (`make new-tls-key`
                                 starts it again)
"""
import sys

from grange import tls

if len(sys.argv) != 2 or sys.argv[1] not in ("hash", "new"):
    print("usage: tls_key.py hash|new", file=sys.stderr)
    sys.exit(2)
try:
    if sys.argv[1] == "new":
        tls.make_key(tls.DIRECTORY)
    print(tls.public_key_hash(tls.DIRECTORY))
except (OSError, tls.TlsError) as e:
    print(f"the TLS key in {tls.DIRECTORY}: {e}", file=sys.stderr)
    sys.exit(1)
