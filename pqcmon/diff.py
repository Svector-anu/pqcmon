"""Compare consecutive observations to find what changed, and what regressed.

A regression is the case worth waking someone for: an endpoint that was
negotiating a post-quantum group and no longer is. That is usually a rollback,
a config drift, or a failover onto an older node.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from . import classify


@dataclass
class Change:
    endpoint_id: int
    kind: str
    host: str
    port: int
    previous: str          # previous status
    current: str           # current status
    previous_group: str | None
    current_group: str | None
    observed_at: str

    @property
    def is_regression(self) -> bool:
        return self.previous == classify.PQ and self.current != classify.PQ

    @property
    def is_improvement(self) -> bool:
        return self.previous != classify.PQ and self.current == classify.PQ

    def describe(self) -> str:
        arrow = f"{self.previous} -> {self.current}"
        groups = ""
        if self.previous_group or self.current_group:
            groups = f" ({self.previous_group or '-'} -> {self.current_group or '-'})"
        return f"{self.kind}://{self.host}:{self.port}  {arrow}{groups}"


def changes_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[Change]:
    """Every endpoint whose status differs from its previous observation.

    Endpoints seen for the first time produce no change: there is nothing to
    compare against, and reporting a first sighting as a change would make the
    first scan of any estate one large false alarm.
    """
    rows = conn.execute(
        """
        SELECT o.id, o.endpoint_id, o.status, o.group_name, o.observed_at,
               e.kind, e.host, e.port
        FROM observations o
        JOIN endpoints e ON e.id = o.endpoint_id
        WHERE o.scan_id = ?
        """,
        (scan_id,),
    ).fetchall()

    changes: list[Change] = []
    for row in rows:
        previous = conn.execute(
            """
            SELECT status, group_name FROM observations
            WHERE endpoint_id = ? AND id < ?
            ORDER BY id DESC LIMIT 1
            """,
            (row["endpoint_id"], row["id"]),
        ).fetchone()
        if previous is None or previous["status"] == row["status"]:
            continue
        changes.append(
            Change(
                endpoint_id=row["endpoint_id"],
                kind=row["kind"],
                host=row["host"],
                port=row["port"],
                previous=previous["status"],
                current=row["status"],
                previous_group=previous["group_name"],
                current_group=row["group_name"],
                observed_at=row["observed_at"],
            )
        )
    return changes


def regressions(conn: sqlite3.Connection, scan_id: int) -> list[Change]:
    return [c for c in changes_for_scan(conn, scan_id) if c.is_regression]
