"""JSON and CSV output.

The stated reason small teams look at this at all is a customer or compliance
questionnaire, and a questionnaire wants a file, not a terminal. Both formats
carry the evidence (the group actually negotiated, and when) rather than only
a verdict, so the answer can be checked rather than taken on trust.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3

from . import classify, db, fixes

COLUMNS = [
    "kind", "host", "port", "label", "status", "key_exchange",
    "signature", "signature_status", "cdn", "origin_of",
    "fix", "detail", "observed_at",
]


def _rows(conn: sqlite3.Connection) -> list[dict]:
    out = []
    endpoints = db.active_endpoints(conn)
    by_id = {e["id"]: e for e in endpoints}
    with_origin = {e["origin_of"] for e in endpoints if e["origin_of"]}
    for r in db.latest_observations(conn):
        fix = fixes.fix_for(
            r["kind"], r["status"], r["group_name"], r["detail"],
            cdn=r["cdn"], has_origin=r["endpoint_id"] in with_origin,
        )
        parent = by_id.get(r["origin_of"]) if r["origin_of"] else None
        out.append({
            "kind": r["kind"],
            "host": r["host"],
            "port": r["port"],
            "label": r["label"] or "",
            "status": r["status"],
            "key_exchange": r["group_name"] or "",
            "signature": r["sig_alg"] or "",
            "signature_status": (
                classify.classify_signature(r["sig_alg"]) if r["sig_alg"] else ""
            ),
            "cdn": r["cdn"] or "",
            "origin_of": f"{parent['host']}:{parent['port']}" if parent else "",
            "fix": fix.code if fix else "",
            "detail": r["detail"] or r["error"] or "",
            "observed_at": r["observed_at"],
        })
    return out


def to_json(conn: sqlite3.Connection, indent: int = 2) -> str:
    rows = _rows(conn)
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    payload = {
        "tool": "pqcmon",
        "summary": {
            "endpoints": len(rows),
            "post_quantum": counts.get(classify.PQ, 0),
            "classical": counts.get(classify.CLASSICAL, 0),
            "error": counts.get(classify.ERROR, 0),
            "behind_cdn_without_origin": sum(
                1 for r in rows if r["fix"] == "cdn-origin-unchecked"
            ),
        },
        "endpoints": rows,
    }
    return json.dumps(payload, indent=indent)


def to_csv(conn: sqlite3.Connection) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in _rows(conn):
        writer.writerow(row)
    return buf.getvalue()
