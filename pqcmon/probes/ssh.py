"""SSH probe: read the key exchange algorithms the server advertises.

The verdict comes from the server's KEXINIT proposal, not from the algorithm
that ends up negotiated. That distinction is the whole point of this probe.

Measured on OpenSSH 10.3p1 with no KexAlgorithms configured anywhere, the
client's own proposal begins:

    ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,...

Because negotiation picks the client's first acceptable entry, probing
github.com negotiates ecdh-sha2-nistp256 even though the server advertises
mlkem768x25519-sha256 at the head of its own list. Reporting that as "not PQ
ready" would be wrong, and would be wrong in the direction that makes an
operator do unnecessary work. So the probe asks the server what it offers.

The negotiated value is still recorded, because a server that offers ML-KEM
while the estate's clients never select it is a real and separate finding.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

from .. import classify

# PQ first so that `negotiated` is meaningful, with classical fallbacks so the
# handshake still completes against a classical-only server and we can read its
# proposal rather than collecting a bare "no matching key exchange method".
CLIENT_KEX = (
    "mlkem768x25519-sha256,"
    "sntrup761x25519-sha512@openssh.com,"
    "curve25519-sha256,"
    "ecdh-sha2-nistp256,"
    "diffie-hellman-group14-sha256"
)

_PEER_MARKER = "peer server KEXINIT proposal"
_KEX_LINE = re.compile(r"KEX algorithms:\s*(.+)")
_NEGOTIATED = re.compile(r"^debug1: kex: algorithm:\s*(\S+)", re.M)
_REMOTE_VERSION = re.compile(r"remote software version\s*(.+)")


@dataclass
class SshResult:
    status: str
    group: str | None = None          # negotiated algorithm
    offered: list[str] = field(default_factory=list)
    detail: str | None = None
    error: str | None = None


def parse_ssh_output(stderr: str) -> SshResult:
    """Turn `ssh -vv` output into a result. Pure, so tests need no network."""
    offered: list[str] = []

    # The output contains the client's proposal too; take the block that
    # follows the peer-server marker, never the first KEX line in the stream.
    marker = stderr.find(_PEER_MARKER)
    if marker != -1:
        after = stderr[marker:]
        m = _KEX_LINE.search(after)
        if m:
            offered = [a.strip() for a in m.group(1).split(",") if a.strip()]

    negotiated_m = _NEGOTIATED.search(stderr)
    negotiated = negotiated_m.group(1) if negotiated_m else None

    version_m = _REMOTE_VERSION.search(stderr)
    detail = f"remote: {version_m.group(1).strip()}" if version_m else None

    if not offered:
        reason = _failure_reason(stderr)
        return SshResult(
            status=classify.ERROR,
            group=negotiated,
            detail=detail,
            error=reason or "server sent no readable KEXINIT proposal",
        )

    status = classify.classify_ssh_offer(offered)
    if status == classify.PQ and classify.ssh_uses_only_legacy_pq(offered):
        detail = f"{detail + '; ' if detail else ''}only sntrup761, no ML-KEM"
    if negotiated and classify.normalise(negotiated) not in classify.SSH_PQ_KEX:
        if status == classify.PQ:
            detail = (
                f"{detail + '; ' if detail else ''}"
                f"server offers PQ but this client negotiated {negotiated}"
            )
    return SshResult(
        status=status, group=negotiated, offered=offered, detail=detail
    )


def _failure_reason(stderr: str) -> str | None:
    """Pull the most useful one-line explanation out of a failed connection."""
    patterns = (
        "Connection refused",
        "Connection timed out",
        "Could not resolve hostname",
        "No route to host",
        "Operation timed out",
        "no matching key exchange method found",
        "Permission denied",
        "Connection closed by",
        "Network is unreachable",
    )
    for line in stderr.splitlines():
        for p in patterns:
            if p.lower() in line.lower():
                return line.strip()[:300]
    return None


def probe(host: str, port: int = 22, timeout: int = 20) -> SshResult:
    """Open a real SSH connection far enough to read the server's KEXINIT."""
    cmd = [
        "ssh", "-vv",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={max(5, timeout - 5)}",
        "-o", "PreferredAuthentications=none",
        "-o", f"KexAlgorithms={CLIENT_KEX}",
        "-p", str(port),
        f"pqcmon-probe@{host}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return SshResult(status=classify.ERROR, error=f"timed out after {timeout}s")
    except OSError as exc:
        return SshResult(status=classify.ERROR, error=str(exc))

    # ssh always exits non-zero here: authentication is deliberately refused.
    # The KEXINIT has already been exchanged by that point, so the exit code
    # carries no information and is ignored.
    return parse_ssh_output(proc.stderr)
