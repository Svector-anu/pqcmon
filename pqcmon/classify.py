"""Which key exchange groups count as post-quantum, and how to label them.

The tables are the single source of truth for the whole tool: the probes record
whatever string the wire gave us, and only this module decides what it means.
"""

from __future__ import annotations

PQ = "pq"
CLASSICAL = "classical"
ERROR = "error"

# TLS 1.3 named groups. OpenSSL reports these either as
# "Negotiated TLS1.3 group: <name>" (hybrid/PQ) or "Peer Temp Key: <name>, N bits"
# (classical ECDHE). Keys are lowercased for comparison.
TLS_PQ_GROUPS = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x448mlkem1024",
    "mlkem512",
    "mlkem768",
    "mlkem1024",
}

# Pre-standard Kyber drafts. These are post-quantum in spirit but are NOT
# FIPS 203 ML-KEM, and current browsers have dropped them. Treated as a gap,
# with a distinct fix note, because "we already did PQC" is the dangerous answer.
TLS_STALE_PQ_GROUPS = {
    "x25519kyber768draft00",
    "x25519kyber512draft00",
    "p256kyber768draft00",
}

# SSH key exchange algorithms (OpenSSH names).
SSH_PQ_KEX = {
    "mlkem768x25519-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}

# sntrup761 is a real hybrid PQ exchange and is safe, but OpenSSH has moved its
# default to ML-KEM. Flagged separately so an operator can choose to modernise.
SSH_LEGACY_PQ_KEX = {
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}


# Post-quantum signature algorithms (FIPS 204 / 205 and the hybrids around
# them). Essentially nothing on the public web uses these yet, which is exactly
# why a signature finding must not be folded into the key-exchange verdict: it
# would turn every endpoint red for a gap nobody can currently close.
PQ_SIGNATURE_ALGS = {
    "mldsa44", "mldsa65", "mldsa87",
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    "slhdsa", "slh-dsa",
    "falcon512", "falcon1024",
    "ecdsa_p256_mldsa44", "ed25519_mldsa44",
}


def normalise(group: str) -> str:
    return (group or "").strip().lower()


def classify_signature(sig_alg: str | None) -> str:
    """PQ or CLASSICAL for a handshake signature algorithm.

    Reported alongside the key exchange verdict, never merged into it.
    """
    s = normalise(sig_alg or "")
    if not s:
        return ERROR
    return PQ if s in PQ_SIGNATURE_ALGS else CLASSICAL


def classify_tls_group(group: str) -> str:
    """Return PQ or CLASSICAL for a TLS group name. Stale drafts are not PQ."""
    g = normalise(group)
    if not g:
        return ERROR
    if g in TLS_PQ_GROUPS:
        return PQ
    return CLASSICAL


def is_stale_tls_draft(group: str) -> bool:
    return normalise(group) in TLS_STALE_PQ_GROUPS


def classify_ssh_offer(offered: list[str]) -> str:
    """Classify an SSH server by the kex algorithms it OFFERS.

    This is deliberately based on the server's advertised list rather than on
    whatever got negotiated. A client whose own preference order puts a
    classical algorithm first will negotiate classical against a server that
    fully supports ML-KEM, so the negotiated value answers a question about the
    client, not about the server being monitored.
    """
    if not offered:
        return ERROR
    normalised = {normalise(a) for a in offered}
    return PQ if normalised & SSH_PQ_KEX else CLASSICAL


def ssh_uses_only_legacy_pq(offered: list[str]) -> bool:
    """True when the server's only PQ option is sntrup761, with no ML-KEM."""
    normalised = {normalise(a) for a in offered}
    pq = normalised & SSH_PQ_KEX
    return bool(pq) and pq <= SSH_LEGACY_PQ_KEX
