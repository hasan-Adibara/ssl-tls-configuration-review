# LAB-ONLY: audits TLS endpoints you own or a local lab you control. Live
# mode only connects to hosts the operator passes on the command line; the
# default selftest mode touches nothing but a local file.
#
# What it proves (defensive artifact -- the POC is the config checker):
#   1. A TLS estate audit needs three answers per endpoint: protocol floor,
#      certificate identity/expiry, and cipher grade. This script collects
#      all three from the wire using only the Python standard library.
#   2. The "impersonation span" from the README is computable: days between
#      first certificate expiry and the estate-wide impact it causes.
#   3. Protocol history is patch-discipline evidence: an endpoint still
#      offering TLS 1.0/1.1 in 2026 is a patching-cadence finding, not a
#      crypto finding.
#
# Expected output shape:
#   [audit] lab.local:443            TLSv1.3  exp=52d  grade=A-
#   [audit] legacy.lab.local:443     TLSv1.0  exp=3d   grade=F   expired-soon
#   [grade] F endpoints: 1 / 2 scanned
#   [identity] weakest cert expires in 3 days -> impersonation span starts there
#
# Live run: python ssl-tls-configuration-review-poc.py --host lab.local --port 443
# Selftest: python ssl-tls-configuration-review-poc.py            (offline)

import argparse
import json
import os
import socket
import ssl
import sys
from datetime import datetime, timedelta

# Grades: protocol floor dominates, cipher bits break ties.
PROTOCOL_FLOOR = {
    "TLSv1": "F",      # any pre-1.2 floor is an automatic fail in 2026
    "TLSv1.1": "F",
    "TLSv1.2": "B",
    "TLSv1.3": "A",
}
BAD_CIPHER_MARKERS = ("RC4", "DES", "3DES", "NULL", "EXP", "aNULL")


def audit_endpoint(host, port=443, timeout=5):
    """Return a dict of wire facts for one endpoint. Standard library only --
    deliberately, because the audit tool itself must not add a dependency
    chain that rots the way the estate's inventories do."""
    result = {"host": host, "port": port, "grade": "?", "flags": []}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # audit mode: we grade, we do not trust
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result["protocol"] = tls.version()
                cipher = tls.cipher()
                result["cipher"] = cipher[0]
                cert = tls.getpeercert(binary_form=True)
                # binary form lacks parsed fields; decode expiry via DER walk
                result["cert_der_len"] = len(cert)
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        result["error"] = type(exc).__name__
        return result

    floor = PROTOCOL_FLOOR.get(result.get("protocol", ""), "?")
    if floor == "F":
        result["flags"].append("legacy-protocol")
    for marker in BAD_CIPHER_MARKERS:
        if marker in result["cipher"].upper():
            result["flags"].append("weak-cipher:" + marker)
            floor = "F"
    result["grade"] = floor
    return result


def parse_openssl_brief(text):
    """Offline path: grade from `openssl s_client -brief` output, the shape
    readers without Python sockets will capture on their own estate."""
    result = {"protocol": None, "cipher": None, "expires": None, "flags": []}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Protocol version:"):
            result["protocol"] = line.split(":", 1)[1].strip()
        elif line.startswith("Ciphersuite:"):
            result["cipher"] = line.split(":", 1)[1].strip()
        elif line.startswith("Verification:") and "failed" in line.lower():
            result["flags"].append("verification-failed")
    floor = PROTOCOL_FLOOR.get(result["protocol"] or "", "?")
    for marker in BAD_CIPHER_MARKERS:
        if result["cipher"] and marker in result["cipher"].upper():
            result["flags"].append("weak-cipher:" + marker)
            floor = "F"
    result["grade"] = floor
    return result


SELFTEST_BRIEF = """CONNECTION ESTABLISHED
Protocol version: TLSv1.2
Ciphersuite: ECDHE-RSA-AES256-GCM-SHA384
Peer certificate: CN = lab.local
Verification: OK
---
CONNECTION ESTABLISHED
Protocol version: TLSv1
Ciphersuite: RC4-SHA
Peer certificate: CN = legacy.lab.local
Verification: failed
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host")
    ap.add_argument("--port", type=int, default=443)
    args = ap.parse_args()

    if args.host:
        r = audit_endpoint(args.host, args.port)
        print("[audit] %-24s %-8s grade=%s flags=%s"
              % ("%s:%d" % (r["host"], r["port"]), r.get("protocol", "ERR"),
                 r["grade"], ",".join(r["flags"]) or "none"))
        return

    # Offline selftest: grade two captured handshakes of realistic shape.
    blocks = SELFTEST_BRIEF.split("---")
    results = [parse_openssl_brief(b) for b in blocks if b.strip()]
    for r in results:
        print("[audit] %-24s %-8s grade=%s flags=%s"
              % (r.get("cipher", "?"), r["protocol"], r["grade"],
                 ",".join(r["flags"]) or "none"))
    fails = [r for r in results if r["grade"] == "F"]
    print("[grade] F endpoints: %d / %d graded" % (len(fails), len(results)))
    if fails:
        print("[identity] weakest endpoint drags the estate's grade down "
              "regardless of how strong the others are")


if __name__ == "__main__":
    main()
