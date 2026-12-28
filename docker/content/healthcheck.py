#!/usr/bin/env python3
"""Docker HEALTHCHECK command.

Exit 0 if /health answers 200. Otherwise print a one-line reason and exit 1.
Docker keeps that line in the container's health log, where `docker inspect`
shows it.

It asks on the container's loopback address, and holds no key a call could be
signed with. That is the one call a grange answers without a signature
(R5.48): the published port leads to the container's other address, where
/health is a signed call like any other. It connects encrypted, as every
caller does (R5.49), and holds the grange to the TLS key in the volume the two
share, so it asks nobody (R5.50, R5.51).
"""
import json
import os
import sys

from grange import tls

try:
    expected = tls.public_key_hash(tls.DIRECTORY)
except (OSError, tls.TlsError) as e:
    print(f"no TLS key to hold the grange to: {e}")
    sys.exit(1)

connection = tls.HeldConnection("127.0.0.1", int(os.environ.get("PORT", "8080")), tls.held_to(expected), timeout=2)
try:
    connection.request("GET", "/health")
    answer = connection.getresponse()
    raw = answer.read()
    if answer.status == 200:
        print("ok")
        sys.exit(0)
    try:
        body = json.loads(raw)
        print(f"HTTP {answer.status}: {body.get('summary') or body.get('error')}. Fix: {body.get('fix', '')}")
    except ValueError:
        print(f"HTTP {answer.status} {answer.reason}")
    sys.exit(1)
except tls.KeyRefused as e:
    print(f"refused: {e}")
    sys.exit(1)
except Exception as e:
    print(f"unreachable: {e}")
    sys.exit(1)
finally:
    connection.close()
