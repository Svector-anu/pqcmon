"""Run one scan over every active endpoint and record the results."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import cdn as cdn_detect
from . import classify, db
from .probes import ssh as ssh_probe
from .probes import tls as tls_probe


@dataclass
class ProbeOutcome:
    status: str
    group: str | None
    offered: str | None
    detail: str | None
    error: str | None
    sig_alg: str | None = None
    cdn: str | None = None


def _run_tls(host: str, port: int) -> ProbeOutcome:
    r = tls_probe.probe(host, port)
    # Only asked once the handshake worked: there is nothing to attribute to an
    # edge that did not answer.
    edge = cdn_detect.detect(host, port) if r.status != classify.ERROR else None
    return ProbeOutcome(r.status, r.group, None, r.detail, r.error, r.sig_alg, edge)


def _run_ssh(host: str, port: int) -> ProbeOutcome:
    r = ssh_probe.probe(host, port)
    return ProbeOutcome(
        r.status, r.group, ",".join(r.offered) if r.offered else None, r.detail, r.error
    )


DEFAULT_PROBES = {"tls": _run_tls, "ssh": _run_ssh}


def run_scan(
    conn: sqlite3.Connection,
    probes: dict | None = None,
    workers: int = 8,
) -> int:
    """Probe every active endpoint, store one observation each, return scan id.

    `probes` maps endpoint kind to a callable (host, port) -> ProbeOutcome.
    Tests pass fakes here so the core flow is exercised without a network.
    """
    probes = probes or DEFAULT_PROBES
    endpoints = db.active_endpoints(conn)
    scan_id = db.start_scan(conn)

    def probe_one(ep: sqlite3.Row) -> tuple[sqlite3.Row, ProbeOutcome]:
        fn = probes.get(ep["kind"])
        if fn is None:
            return ep, ProbeOutcome(
                classify.ERROR, None, None, None, f"no probe for kind {ep['kind']!r}"
            )
        try:
            return ep, fn(ep["host"], ep["port"])
        except Exception as exc:  # a probe must never abort the whole scan
            return ep, ProbeOutcome(classify.ERROR, None, None, None, str(exc))

    results = []
    if endpoints:
        with ThreadPoolExecutor(max_workers=min(workers, len(endpoints))) as pool:
            results = list(pool.map(probe_one, endpoints))

    # Writes are serialised here rather than inside the pool: one sqlite
    # connection is not safe to share across threads.
    for ep, outcome in results:
        db.record(
            conn,
            scan_id,
            ep["id"],
            outcome.status,
            group_name=outcome.group,
            offered=outcome.offered,
            detail=outcome.detail,
            error=outcome.error,
            sig_alg=outcome.sig_alg,
            cdn=outcome.cdn,
        )

    db.finish_scan(conn, scan_id)
    return scan_id
