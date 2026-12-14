"""Email alerting for regressions.

Configured entirely through environment variables so that no credential is
ever written into the repository or the database:

    PQCMON_SMTP_HOST, PQCMON_SMTP_PORT (default 587)
    PQCMON_SMTP_USER, PQCMON_SMTP_PASSWORD
    PQCMON_ALERT_FROM, PQCMON_ALERT_TO (comma separated)

If the host or recipient is unset, alerting is simply off and the scan still
succeeds. A monitor that refuses to run because mail is not configured is
worse than one that runs quietly.
"""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from .diff import Change


class NotConfigured(RuntimeError):
    pass


def _config() -> dict:
    host = os.environ.get("PQCMON_SMTP_HOST")
    to = os.environ.get("PQCMON_ALERT_TO")
    if not host or not to:
        raise NotConfigured(
            "set PQCMON_SMTP_HOST and PQCMON_ALERT_TO to enable email alerts"
        )
    return {
        "host": host,
        "port": int(os.environ.get("PQCMON_SMTP_PORT", "587")),
        "user": os.environ.get("PQCMON_SMTP_USER"),
        "password": os.environ.get("PQCMON_SMTP_PASSWORD"),
        "sender": os.environ.get("PQCMON_ALERT_FROM") or os.environ.get("PQCMON_SMTP_USER"),
        "to": [a.strip() for a in to.split(",") if a.strip()],
    }


def is_configured() -> bool:
    try:
        _config()
        return True
    except NotConfigured:
        return False


def build_message(regressions: list[Change]) -> EmailMessage:
    lines = [
        "Post-quantum readiness regressed on the following endpoints.",
        "",
    ]
    for change in regressions:
        lines.append(f"  {change.describe()}")
        lines.append(f"      observed {change.observed_at}")
    lines += [
        "",
        "Run `pqcmon status --fixes` for the config change on each one.",
    ]
    msg = EmailMessage()
    msg["Subject"] = (
        f"[pqcmon] {len(regressions)} endpoint"
        f"{'s' if len(regressions) != 1 else ''} regressed from post-quantum"
    )
    msg.set_content("\n".join(lines))
    return msg


def send_regression_alert(regressions: list[Change]) -> bool:
    """Send one alert. Returns False when alerting is not configured."""
    if not regressions:
        return False
    try:
        cfg = _config()
    except NotConfigured:
        return False

    msg = build_message(regressions)
    msg["From"] = cfg["sender"]
    msg["To"] = ", ".join(cfg["to"])

    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=30) as server:
        server.starttls()
        if cfg["user"] and cfg["password"]:
            server.login(cfg["user"], cfg["password"])
        server.send_message(msg)
    return True
