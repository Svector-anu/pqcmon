"""Detect whether a TLS endpoint is fronted by a CDN.

This matters because the probe only ever sees the edge. A CDN almost always
terminates TLS with a post-quantum group already, so an endpoint behind one
reports PQ while the link from the edge to the origin may still be classical.
Reporting that as "ready" is the most likely way for this tool to be wrong in
the dangerous direction.

The origin behind a CDN is not discoverable by design, so nothing here tries to
guess it. Detection only raises the question; an origin is attached by hand
with `pqcmon origin <host> <origin-host>`.
"""

from __future__ import annotations

import http.client
import ssl

# Matched against the Server response header, lowercased, by substring.
SERVER_SIGNATURES = {
    "cloudflare": "Cloudflare",
    "amazoncloudfront": "CloudFront",
    "akamaighost": "Akamai",
    "akamainetstorage": "Akamai",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "fastly": "Fastly",
    "varnish": "Fastly or Varnish",
    "ecacc": "Edgio",
    "ecs": "Edgio",
    "gws": "Google",
    "esf": "Google",
}

# Distinctive headers are more reliable than Server, which is often rewritten.
HEADER_SIGNATURES = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-vercel-id": "Vercel",
    "x-nf-request-id": "Netlify",
    "x-served-by": "Fastly",
    "x-akamai-transformed": "Akamai",
    "x-azure-ref": "Azure Front Door",
}


def detect(host: str, port: int = 443, timeout: int = 10) -> str | None:
    """Return a CDN name, or None if none was identified.

    Never raises: a failed detection is simply "unknown", and must not be
    allowed to fail the key exchange probe that actually matters.
    """
    try:
        context = ssl.create_default_context()
        # Identifying the edge does not require trusting it, and a cert problem
        # is a separate finding this tool does not claim to report.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=context
        )
        try:
            conn.request("HEAD", "/", headers={"User-Agent": "pqcmon"})
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}
        finally:
            conn.close()
    except Exception:
        return None

    for header, name in HEADER_SIGNATURES.items():
        if header in headers:
            return name

    server = (headers.get("server") or "").lower()
    for signature, name in SERVER_SIGNATURES.items():
        if signature in server:
            return name
    return None
