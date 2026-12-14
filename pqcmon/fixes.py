"""Per-finding remediation notes.

Each note carries a verify command as well as a config change. Version support
for these algorithms is moving quickly, so an operator should confirm what
their build actually offers rather than trusting a version number quoted here.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import classify


@dataclass
class Fix:
    code: str
    title: str
    why: str
    config: str
    verify: str


TLS_NO_PQ = Fix(
    code="tls-no-pq-group",
    title="TLS endpoint negotiates a classical group",
    why=(
        "The server selected a classical ECDHE group when a hybrid ML-KEM group "
        "was offered first. Traffic captured today can be stored and decrypted "
        "once a cryptographically relevant quantum computer exists."
    ),
    config="""\
Requires the server to be built against OpenSSL 3.5+ (or BoringSSL).

nginx (1.25+):
    ssl_protocols TLSv1.3 TLSv1.2;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;

Apache httpd (mod_ssl):
    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:P-256

HAProxy (3.0+):
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256

Caddy:
    No directive needed. Upgrade to a build whose Go runtime enables
    X25519MLKEM768 by default.

Behind a CDN:
    Most CDNs terminate TLS with a PQ group already. Check the origin link
    separately: this probe only sees the edge.""",
    verify=(
        "openssl s_client -connect HOST:443 -servername HOST "
        "-groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i 'group\\|Temp Key'"
    ),
)

TLS_NO_TLS13 = Fix(
    code="tls-no-tls13",
    title="TLS endpoint does not support TLS 1.3",
    why=(
        "Hybrid post-quantum key exchange is a TLS 1.3 construct. Without "
        "TLS 1.3 there is no PQ option at all, so this must be fixed first."
    ),
    config="""\
nginx:
    ssl_protocols TLSv1.3 TLSv1.2;

Apache httpd:
    SSLProtocol -all +TLSv1.2 +TLSv1.3

Then apply the group configuration from tls-no-pq-group.""",
    verify="openssl s_client -connect HOST:443 -servername HOST -tls1_3 </dev/null",
)

TLS_STALE_DRAFT = Fix(
    code="tls-stale-kyber-draft",
    title="TLS endpoint offers a pre-standard Kyber draft",
    why=(
        "The negotiated group is a pre-standard Kyber draft, not FIPS 203 "
        "ML-KEM. Current browsers have dropped these drafts, so this reads as "
        "'already migrated' while actually being a gap."
    ),
    config="""\
Upgrade the TLS stack to one offering the standardised group, then pin it:

nginx:
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;

Remove any explicit X25519Kyber768Draft00 configuration.""",
    verify=(
        "openssl s_client -connect HOST:443 -servername HOST "
        "-groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i group"
    ),
)

SSH_NO_PQ = Fix(
    code="ssh-no-pq-kex",
    title="SSH server offers no post-quantum key exchange",
    why=(
        "The server's KEXINIT advertises only classical key exchange. SSH "
        "sessions are long-lived and often carry credentials, so they are a "
        "prime harvest-now-decrypt-later target."
    ),
    config="""\
/etc/ssh/sshd_config:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256

Confirm the build supports it before reloading, or you will lock yourself out:
    ssh -Q kex | grep -E 'mlkem|sntrup'

Then validate the config and reload (never restart blindly over SSH):
    sudo sshd -t && sudo systemctl reload sshd

Keep an existing session open until you have proved a new one connects.""",
    verify=(
        "ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 HOST 2>&1 "
        "| grep 'kex: algorithm'"
    ),
)

SSH_LEGACY_PQ = Fix(
    code="ssh-legacy-pq-only",
    title="SSH server offers sntrup761 but not ML-KEM",
    why=(
        "sntrup761x25519-sha512 is a genuine hybrid PQ exchange and is not "
        "broken, but OpenSSH has moved its default to ML-KEM. Standardising on "
        "the FIPS 203 algorithm is what a compliance questionnaire will ask for."
    ),
    config="""\
/etc/ssh/sshd_config, with ML-KEM first:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com

If `ssh -Q kex` does not list mlkem768x25519-sha256, upgrade OpenSSH first.
    sudo sshd -t && sudo systemctl reload sshd""",
    verify="ssh -Q kex | grep mlkem",
)

SSH_CLIENT_PREFERS_CLASSICAL = Fix(
    code="ssh-client-prefers-classical",
    title="Server offers PQ but the connecting client chose a classical kex",
    why=(
        "The server is ready; the client is not using it. OpenSSH clients have "
        "been observed listing ecdh-sha2-nistp256 ahead of mlkem768x25519-sha256 "
        "in their own proposal, so the session ends up classical even though "
        "both ends support ML-KEM. Server-side scanning alone will not show this."
    ),
    config="""\
/etc/ssh/ssh_config, or ~/.ssh/config on each client:
    Host *
        KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256

This is a fleet-wide client change, not a server change.""",
    verify="ssh -vv HOST 2>&1 | grep 'kex: algorithm'",
)

CDN_ORIGIN_UNCHECKED = Fix(
    code="cdn-origin-unchecked",
    title="Endpoint is behind a CDN and the origin has not been checked",
    why=(
        "The probe only reaches the edge. CDNs terminate TLS with a hybrid "
        "group almost everywhere, so this endpoint reads as ready while the "
        "edge-to-origin link may still be classical. That is the most likely "
        "way for this report to be wrong in the direction that matters."
    ),
    config="""\
The origin behind a CDN is not discoverable from outside, by design. Attach it
by hand once and it is scanned from then on:

    pqcmon origin HOST origin.internal.example
    pqcmon origin HOST 203.0.113.10:443

Then enforce post-quantum on the origin link at the CDN:

    Cloudflare:  SSL/TLS > Overview, set the mode to Full (strict).
    CloudFront:  OriginProtocolPolicy https-only, OriginSSLProtocols TLSv1.2.
    Fastly:      enable TLS to the backend and pin a minimum version.

The origin itself still needs the group configuration from tls-no-pq-group.""",
    verify="pqcmon status | grep -A1 HOST",
)

ERROR_UNREACHABLE = Fix(
    code="endpoint-unreachable",
    title="Endpoint could not be probed",
    why=(
        "No verdict was produced. An unreachable endpoint is not a passing "
        "endpoint, and is reported rather than hidden."
    ),
    config="""\
Check that the host resolves, the port is open, and any firewall or
allow-list permits the scanning host. For SSH, confirm the port is correct.""",
    verify="nc -vz HOST PORT",
)

ALL_FIXES = {
    f.code: f
    for f in (
        TLS_NO_PQ,
        TLS_NO_TLS13,
        TLS_STALE_DRAFT,
        SSH_NO_PQ,
        SSH_LEGACY_PQ,
        SSH_CLIENT_PREFERS_CLASSICAL,
        CDN_ORIGIN_UNCHECKED,
        ERROR_UNREACHABLE,
    )
}


def fix_for(
    kind: str,
    status: str,
    group: str | None,
    detail: str | None,
    cdn: str | None = None,
    has_origin: bool = False,
) -> Fix | None:
    """Pick the remediation note for one observation. None means no gap."""
    detail = detail or ""

    if status == classify.ERROR:
        return ERROR_UNREACHABLE

    if kind == "tls":
        if status == classify.CLASSICAL:
            if "no TLS 1.3" in detail:
                return TLS_NO_TLS13
            return TLS_NO_PQ
        if group and classify.is_stale_tls_draft(group):
            return TLS_STALE_DRAFT
        # A passing edge in front of an unexamined origin is a real gap, and
        # is only reported once the key exchange itself is clean.
        if cdn and not has_origin:
            return CDN_ORIGIN_UNCHECKED
        return None

    if kind == "ssh":
        if status == classify.CLASSICAL:
            return SSH_NO_PQ
        if "only sntrup761" in detail:
            return SSH_LEGACY_PQ
        if "this client negotiated" in detail:
            return SSH_CLIENT_PREFERS_CLASSICAL
        return None

    return None
