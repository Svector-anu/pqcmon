"""TLS probe: offer a hybrid post-quantum group and record what the server picks.

The probe offers X25519MLKEM768 first, then classical fallbacks, which is what a
current browser does. If the server comes back with the hybrid group it is
ready; if it falls back to X25519 or P-256 it is not.

Parsing note, verified against OpenSSL 4.0.3: the two reporting lines are
mutually exclusive. A server that selects a hybrid group produces

    Negotiated TLS1.3 group: X25519MLKEM768

and a server that selects classical ECDHE produces

    Peer Temp Key: X25519, 253 bits

with no "Negotiated TLS1.3 group" line at all. A parser that reads only the
first line records every classical server as an error, which is the exact
failure this tool exists to catch.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

from .. import classify

# Offered in this order, PQ first, mirroring a current browser's ClientHello.
OFFER_GROUPS = "X25519MLKEM768:X25519:P-256"

# /usr/bin/openssl on macOS is LibreSSL, which has no ML-KEM and would report
# every endpoint as classical. Candidates are tried in order.
OPENSSL_CANDIDATES = (
    "/opt/homebrew/bin/openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    "openssl",
)

MIN_VERSION = (3, 5)

_NEGOTIATED = re.compile(r"^Negotiated TLS1\.3 group:\s*(\S+)", re.M)
_PEER_TEMP = re.compile(r"^Peer Temp Key:\s*([^,\n]+)", re.M)
_PROTOCOL = re.compile(r"^Protocol\s*:\s*(\S+)", re.M)
_SIG_TYPE = re.compile(r"^Peer signature type:\s*(\S+)", re.M)
_VERSION = re.compile(r"^OpenSSL\s+(\d+)\.(\d+)")


@dataclass
class TlsResult:
    status: str
    group: str | None = None
    detail: str | None = None
    error: str | None = None
    sig_alg: str | None = None


class OpenSSLUnavailable(RuntimeError):
    """No OpenSSL new enough to negotiate ML-KEM was found."""


def _version_of(binary: str) -> tuple[int, int] | None:
    """Return (major, minor) for a real OpenSSL, or None for LibreSSL/unusable."""
    try:
        out = subprocess.run(
            [binary, "version"], capture_output=True, text=True, timeout=10
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = _VERSION.match(out.strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def find_openssl() -> str:
    """Locate an OpenSSL >= 3.5. Raises OpenSSLUnavailable with what was found."""
    tried = []
    for candidate in OPENSSL_CANDIDATES:
        path = shutil.which(candidate) if "/" not in candidate else candidate
        if not path or not os.path.exists(path):
            continue
        version = _version_of(path)
        if version is None:
            tried.append(f"{path}: not OpenSSL (likely LibreSSL)")
            continue
        if version >= MIN_VERSION:
            return path
        tried.append(f"{path}: OpenSSL {version[0]}.{version[1]}, need >= 3.5")
    raise OpenSSLUnavailable(
        "no OpenSSL 3.5+ found, which is required to offer ML-KEM groups.\n"
        + ("\n".join(f"  {t}" for t in tried) if tried else "  nothing tried")
        + "\n  install one with: brew install openssl@3"
    )


def parse_tls_output(stdout: str) -> TlsResult:
    """Turn s_client output into a result. Pure, so tests need no network."""
    negotiated = _NEGOTIATED.search(stdout)
    peer_temp = _PEER_TEMP.search(stdout)
    protocol = _PROTOCOL.search(stdout)
    sig_m = _SIG_TYPE.search(stdout)
    sig_alg = sig_m.group(1).strip() if sig_m else None

    group = None
    if negotiated:
        group = negotiated.group(1).strip()
    elif peer_temp:
        group = peer_temp.group(1).strip()

    version = protocol.group(1) if protocol else None

    # A pre-1.3 handshake still reports a Peer Temp Key, so this has to be
    # checked before the group is classified. Otherwise a TLS 1.2-only server
    # is reported as an ordinary PQ gap and told to configure a group it has
    # no protocol version to negotiate.
    if version and version != "TLSv1.3":
        return TlsResult(
            status=classify.CLASSICAL,
            group=group,
            detail=f"{version}; no TLS 1.3, so no PQ key exchange is possible",
            sig_alg=sig_alg,
        )

    if not group:
        return TlsResult(
            status=classify.ERROR,
            error="handshake produced no key exchange group",
            sig_alg=sig_alg,
        )

    status = classify.classify_tls_group(group)
    detail = version
    if classify.is_stale_tls_draft(group):
        detail = f"{detail or ''} (pre-standard Kyber draft, not FIPS 203 ML-KEM)".strip()
    return TlsResult(status=status, group=group, detail=detail, sig_alg=sig_alg)


def probe(host: str, port: int = 443, timeout: int = 15, binary: str | None = None) -> TlsResult:
    """Run a real TLS handshake against host:port."""
    openssl = binary or find_openssl()
    cmd = [
        openssl, "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-groups", OFFER_GROUPS,
    ]
    try:
        proc = subprocess.run(
            cmd, input="", capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return TlsResult(status=classify.ERROR, error=f"timed out after {timeout}s")
    except OSError as exc:
        return TlsResult(status=classify.ERROR, error=str(exc))

    result = parse_tls_output(proc.stdout)
    if result.status == classify.ERROR and not result.error:
        result.error = (proc.stderr or "").strip()[:300] or "handshake failed"
    elif result.status == classify.ERROR:
        stderr = (proc.stderr or "").strip()[:300]
        if stderr:
            result.error = f"{result.error}; {stderr}"
    return result
