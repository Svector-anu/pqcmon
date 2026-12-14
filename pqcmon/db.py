"""SQLite storage: endpoints, scans, and one observation per endpoint per scan.

Findings and regressions are not stored. They are derived by querying
observations, so there is never a stored verdict that can drift out of step
with the evidence it came from.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path.home() / ".pqcmon" / "pqcmon.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoints (
    id        INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL CHECK (kind IN ('tls', 'ssh')),
    host      TEXT NOT NULL,
    port      INTEGER NOT NULL,
    label     TEXT,
    added_at  TEXT NOT NULL,
    active    INTEGER NOT NULL DEFAULT 1,
    origin_of INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
    UNIQUE (kind, host, port)
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS observations (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('pq', 'classical', 'error')),
    group_name  TEXT,
    offered     TEXT,
    detail      TEXT,
    error       TEXT,
    sig_alg     TEXT,
    cdn         TEXT
);

CREATE INDEX IF NOT EXISTS idx_obs_endpoint ON observations (endpoint_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations (scan_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Columns added after the first release. CREATE TABLE IF NOT EXISTS will not
# add a column to a table that already exists, so an existing database has to
# be widened explicitly or every query against it fails.
ADDED_COLUMNS = (
    ("endpoints", "origin_of", "INTEGER REFERENCES endpoints(id)"),
    ("observations", "sig_alg", "TEXT"),
    ("observations", "cdn", "TEXT"),
)


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, decl in ADDED_COLUMNS:
        existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
    conn.commit()


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    """Open the database, creating the file and schema if needed.

    Pass ':memory:' for tests.
    """
    if path is None:
        path = DEFAULT_DB
    if str(path) != ":memory:":
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def add_endpoint(
    conn: sqlite3.Connection,
    kind: str,
    host: str,
    port: int | None = None,
    label: str | None = None,
    origin_of: int | None = None,
) -> int:
    """Add an endpoint, or return the existing id if it is already tracked."""
    if kind not in ("tls", "ssh"):
        raise ValueError(f"kind must be 'tls' or 'ssh', got {kind!r}")
    if port is None:
        port = 443 if kind == "tls" else 22
    cur = conn.execute(
        "INSERT OR IGNORE INTO endpoints (kind, host, port, label, added_at, origin_of) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (kind, host, port, label, utcnow(), origin_of),
    )
    conn.commit()
    if cur.rowcount:
        return cur.lastrowid
    # Already tracked. INSERT OR IGNORE threw away everything but the key, so
    # an origin link passed here would be silently lost: apply it explicitly.
    row = conn.execute(
        "SELECT id FROM endpoints WHERE kind = ? AND host = ? AND port = ?",
        (kind, host, port),
    ).fetchone()
    if origin_of is not None:
        conn.execute(
            "UPDATE endpoints SET origin_of = ?, label = COALESCE(label, ?) WHERE id = ?",
            (origin_of, label, row["id"]),
        )
        conn.commit()
    return row["id"]


def find_endpoint(
    conn: sqlite3.Connection, host: str, kind: str | None = None
) -> sqlite3.Row | None:
    if kind:
        return conn.execute(
            "SELECT * FROM endpoints WHERE host = ? AND kind = ? ORDER BY id LIMIT 1",
            (host, kind),
        ).fetchone()
    return conn.execute(
        "SELECT * FROM endpoints WHERE host = ? ORDER BY id LIMIT 1", (host,)
    ).fetchone()


def origins_of(conn: sqlite3.Connection, endpoint_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM endpoints WHERE origin_of = ?", (endpoint_id,)
    ).fetchall()


def active_endpoints(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM endpoints WHERE active = 1 ORDER BY kind, host, port"
    ).fetchall()


def start_scan(conn: sqlite3.Connection) -> int:
    cur = conn.execute("INSERT INTO scans (started_at) VALUES (?)", (utcnow(),))
    conn.commit()
    return cur.lastrowid


def finish_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    conn.execute("UPDATE scans SET finished_at = ? WHERE id = ?", (utcnow(), scan_id))
    conn.commit()


def record(
    conn: sqlite3.Connection,
    scan_id: int,
    endpoint_id: int,
    status: str,
    group_name: str | None = None,
    offered: str | None = None,
    detail: str | None = None,
    error: str | None = None,
    sig_alg: str | None = None,
    cdn: str | None = None,
) -> int:
    cur = conn.execute(
        "INSERT INTO observations "
        "(scan_id, endpoint_id, observed_at, status, group_name, offered, detail, "
        " error, sig_alg, cdn) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (scan_id, endpoint_id, utcnow(), status, group_name, offered, detail,
         error, sig_alg, cdn),
    )
    conn.commit()
    return cur.lastrowid


def latest_observations(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """The most recent observation for every active endpoint."""
    return conn.execute(
        """
        SELECT e.id AS endpoint_id, e.kind, e.host, e.port, e.label, e.origin_of,
               o.status, o.group_name, o.offered, o.detail, o.error, o.observed_at,
               o.sig_alg, o.cdn
        FROM endpoints e
        JOIN observations o ON o.id = (
            SELECT id FROM observations
            WHERE endpoint_id = e.id ORDER BY id DESC LIMIT 1
        )
        WHERE e.active = 1
        ORDER BY e.kind, e.host, e.port
        """
    ).fetchall()


def history(conn: sqlite3.Connection, endpoint_id: int, limit: int = 50) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM observations WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?",
        (endpoint_id, limit),
    ).fetchall()


def scan_observations(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT o.*, e.kind, e.host, e.port, e.label
        FROM observations o JOIN endpoints e ON e.id = o.endpoint_id
        WHERE o.scan_id = ? ORDER BY e.kind, e.host, e.port
        """,
        (scan_id,),
    ).fetchall()


def recent_scans(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
