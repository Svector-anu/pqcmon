"""Command line interface."""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from . import classify, db, diff, export, fixes, notify, scan, web
from .probes import sshclient
from .probes import tls as tls_probe

STATUS_LABEL = {"pq": "PQ ", "classical": "GAP", "error": "ERR"}


def parse_target(raw: str) -> tuple[str, str, int]:
    """'example.com' -> tls:443. 'ssh:host:2222' -> ssh:2222."""
    raw = raw.strip()
    kind = "tls"
    if raw.startswith(("tls:", "ssh:")):
        kind, raw = raw.split(":", 1)
    port = None
    if ":" in raw:
        raw, port_s = raw.rsplit(":", 1)
        if not port_s.isdigit():
            raise ValueError(f"port must be a number, got {port_s!r}")
        port = int(port_s)
    if not raw:
        raise ValueError("host is empty")
    return kind, raw, port or (443 if kind == "tls" else 22)


def cmd_add(args, conn) -> int:
    for target in args.targets:
        try:
            kind, host, port = parse_target(target)
        except ValueError as exc:
            print(f"skipped {target!r}: {exc}", file=sys.stderr)
            continue
        db.add_endpoint(conn, kind, host, port, args.label)
        print(f"tracking {kind}://{host}:{port}")
    return 0


def cmd_import(args, conn) -> int:
    """CSV columns: kind,host,port,label. Only host is required."""
    added = 0
    with open(args.path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            host = (row.get("host") or "").strip()
            if not host or host.startswith("#"):
                continue
            kind = (row.get("kind") or "tls").strip() or "tls"
            port_raw = (row.get("port") or "").strip()
            port = int(port_raw) if port_raw.isdigit() else None
            db.add_endpoint(conn, kind, host, port, (row.get("label") or "").strip() or None)
            added += 1
    print(f"imported {added} endpoints from {args.path}")
    return 0


def cmd_list(args, conn) -> int:
    rows = db.active_endpoints(conn)
    if not rows:
        print("no endpoints tracked. add one with: pqcmon add example.com")
        return 0
    for r in rows:
        label = f"  {r['label']}" if r["label"] else ""
        print(f"{r['id']:>4}  {r['kind']}://{r['host']}:{r['port']}{label}")
    return 0


def cmd_scan(args, conn) -> int:
    endpoints = db.active_endpoints(conn)
    if not endpoints:
        print("no endpoints tracked. add one with: pqcmon add example.com")
        return 1
    print(f"scanning {len(endpoints)} endpoints...")
    scan_id = scan.run_scan(conn)
    _print_scan(conn, scan_id, show_fixes=args.fixes)

    changes = diff.changes_for_scan(conn, scan_id)
    regressed = [c for c in changes if c.is_regression]
    if changes:
        print("\nchanges since last scan:")
        for c in changes:
            marker = "REGRESSED" if c.is_regression else "improved" if c.is_improvement else "changed"
            print(f"  {marker:<10} {c.describe()}")

    if regressed and not args.no_alert:
        # A mail failure must not change the outcome of the scan. The results
        # are already stored, and the exit code is what a cron job keys on.
        try:
            if notify.send_regression_alert(regressed):
                print(f"\nalert sent for {len(regressed)} regression(s)")
            else:
                print("\nregressions found but email alerting is not configured "
                      "(set PQCMON_SMTP_HOST and PQCMON_ALERT_TO)")
        except Exception as exc:
            print(f"\nregressions found but the alert could not be sent: {exc}",
                  file=sys.stderr)
    return 2 if regressed else 0


def _print_scan(conn, scan_id: int, show_fixes: bool = False) -> None:
    rows = db.scan_observations(conn, scan_id)
    with_origin = {e["origin_of"] for e in db.active_endpoints(conn) if e["origin_of"]}
    width = max((len(f"{r['kind']}://{r['host']}:{r['port']}") for r in rows), default=20)
    gaps = []
    for r in rows:
        target = f"{r['kind']}://{r['host']}:{r['port']}"
        group = r["group_name"] or r["error"] or "-"
        edge = f"  [{r['cdn']}]" if r["cdn"] else ""
        print(f"  {STATUS_LABEL[r['status']]}  {target:<{width}}  {group}{edge}")
        fix = fixes.fix_for(
            r["kind"], r["status"], r["group_name"], r["detail"],
            cdn=r["cdn"], has_origin=r["endpoint_id"] in with_origin,
        )
        if fix:
            gaps.append((target, fix))
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print(
        f"\n{counts.get('pq', 0)} post-quantum, "
        f"{counts.get('classical', 0)} classical, "
        f"{counts.get('error', 0)} error"
    )
    if show_fixes and gaps:
        seen = set()
        print("\nfixes:")
        for target, fix in gaps:
            if fix.code in seen:
                print(f"\n  {target}: see {fix.code} above")
                continue
            seen.add(fix.code)
            print(f"\n  {target}")
            print(f"  {fix.title} [{fix.code}]")
            print(f"  {fix.why}")
            for line in fix.config.splitlines():
                print(f"    {line}")
            print(f"    verify: {fix.verify}")


def cmd_status(args, conn) -> int:
    rows = db.latest_observations(conn)
    if not rows:
        print("no scans yet. run: pqcmon scan")
        return 1
    with_origin = {e["origin_of"] for e in db.active_endpoints(conn) if e["origin_of"]}
    width = max(len(f"{r['kind']}://{r['host']}:{r['port']}") for r in rows)
    for r in rows:
        target = f"{r['kind']}://{r['host']}:{r['port']}"
        group = r["group_name"] or r["error"] or "-"
        edge = f"  [{r['cdn']}]" if r["cdn"] else ""
        print(f"  {STATUS_LABEL[r['status']]}  {target:<{width}}  {group}{edge}")
        if r["detail"]:
            print(f"       {' ' * width}  {r['detail']}")
        if r["sig_alg"]:
            sig_status = classify.classify_signature(r["sig_alg"])
            note = "" if sig_status == classify.PQ else "  (classical, informational)"
            print(f"       {' ' * width}  signature: {r['sig_alg']}{note}")
    if args.fixes:
        seen = set()
        for r in rows:
            fix = fixes.fix_for(
                r["kind"], r["status"], r["group_name"], r["detail"],
                cdn=r["cdn"], has_origin=r["endpoint_id"] in with_origin,
            )
            if not fix or fix.code in seen:
                continue
            seen.add(fix.code)
            print(f"\n{fix.title} [{fix.code}]")
            print(f"  {fix.why}")
            for line in fix.config.splitlines():
                print(f"    {line}")
            print(f"    verify: {fix.verify}")
    return 0


def cmd_history(args, conn) -> int:
    row = conn.execute(
        "SELECT * FROM endpoints WHERE host = ? ORDER BY id LIMIT 1", (args.host,)
    ).fetchone()
    if row is None:
        print(f"not tracking {args.host!r}")
        return 1
    print(f"{row['kind']}://{row['host']}:{row['port']}")
    for obs in db.history(conn, row["id"], limit=args.limit):
        group = obs["group_name"] or obs["error"] or "-"
        print(f"  {obs['observed_at']}  {STATUS_LABEL[obs['status']]}  {group}")
    return 0


def cmd_verify(args, conn) -> int:
    """Re-probe one endpoint now and say whether a fix actually landed."""
    ep = db.find_endpoint(conn, args.host, args.kind)
    if ep is None:
        print(f"not tracking {args.host!r}", file=sys.stderr)
        return 1

    previous = db.history(conn, ep["id"], limit=1)
    before = previous[0] if previous else None
    target = f"{ep['kind']}://{ep['host']}:{ep['port']}"

    probe = scan.DEFAULT_PROBES[ep["kind"]]
    print(f"probing {target} ...")
    outcome = probe(ep["host"], ep["port"])

    # Recorded as a scan of its own so the history stays continuous and a
    # verified fix is visible later as the moment things changed.
    scan_id = db.start_scan(conn)
    db.record(
        conn, scan_id, ep["id"], outcome.status,
        group_name=outcome.group, offered=outcome.offered,
        detail=outcome.detail, error=outcome.error,
        sig_alg=outcome.sig_alg, cdn=outcome.cdn,
    )
    db.finish_scan(conn, scan_id)

    now = outcome.group or outcome.error or "-"
    if before is None:
        print(f"  {STATUS_LABEL[outcome.status]}  {target}  {now}")
        print("  no earlier observation to compare against")
        return 0 if outcome.status == classify.PQ else 1

    was = before["group_name"] or before["error"] or "-"
    print(f"  before  {STATUS_LABEL[before['status']]}  {was}")
    print(f"  now     {STATUS_LABEL[outcome.status]}  {now}")

    # Being post-quantum is the pass condition, whether or not it changed.
    # Checking "unchanged" first would report an already-ready endpoint as a
    # failed fix.
    if outcome.status == classify.PQ:
        if before["status"] == classify.PQ:
            print("\n  already post-quantum, unchanged.")
        else:
            print("\n  fix confirmed: this endpoint now negotiates a post-quantum group.")
        return 0

    if before["status"] == outcome.status and was == now:
        print("\n  unchanged. the fix has not taken effect.")
        fix = fixes.fix_for(ep["kind"], outcome.status, outcome.group, outcome.detail)
        if fix:
            print(f"  still: {fix.title} [{fix.code}]")
            print(f"  verify by hand: {fix.verify.replace('HOST', ep['host'])}")
        return 1

    print("\n  changed, but still not post-quantum.")
    return 1


def cmd_origin(args, conn) -> int:
    """Attach the origin behind a CDN so it gets scanned too."""
    edge = db.find_endpoint(conn, args.host, "tls")
    if edge is None:
        print(f"not tracking tls endpoint {args.host!r}", file=sys.stderr)
        return 1
    try:
        kind, host, port = parse_target(args.origin)
    except ValueError as exc:
        print(f"bad origin {args.origin!r}: {exc}", file=sys.stderr)
        return 1
    db.add_endpoint(
        conn, kind, host, port,
        label=f"origin of {edge['host']}", origin_of=edge["id"],
    )
    print(f"tracking {kind}://{host}:{port} as the origin behind {edge['host']}")
    return 0


def cmd_client(args, conn) -> int:
    """Survey this machine's SSH client preferences."""
    result = sshclient.survey(args.host)
    if result.error:
        print(f"  ERR  {result.error}", file=sys.stderr)
        return 1

    print(f"  {STATUS_LABEL[result.status]}  ssh client on this machine")
    print(f"       first choice: {result.first_choice}")
    print(f"       supports ML-KEM: {'yes' if result.supports_pq else 'no'}")
    print(f"       offers it for {args.host}: {'yes' if result.offers_pq else 'no'}")

    if result.status == classify.PQ:
        print("\n  this client prefers a post-quantum exchange.")
        return 0

    if result.supports_pq:
        print(
            "\n  this client can do ML-KEM but does not ask for it first, so "
            "sessions\n  from here are classical even against a ready server."
        )
    else:
        print("\n  this client cannot do ML-KEM at all. upgrade OpenSSH first.")
    fix = fixes.ALL_FIXES["ssh-client-prefers-classical"]
    for line in fix.config.splitlines():
        print(f"    {line}")
    return 1


def cmd_export(args, conn) -> int:
    text = export.to_json(conn) if args.format == "json" else export.to_csv(conn)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.out}")
    else:
        print(text, end="" if args.format == "csv" else "\n")
    return 0


def cmd_doctor(args, conn) -> int:
    ok = True
    try:
        path = tls_probe.find_openssl()
        print(f"  ok    openssl: {path}")
    except tls_probe.OpenSSLUnavailable as exc:
        print(f"  FAIL  {exc}")
        ok = False
    import shutil
    if shutil.which("ssh"):
        print(f"  ok    ssh: {shutil.which('ssh')}")
    else:
        print("  FAIL  ssh not found on PATH")
        ok = False
    print(
        f"  {'ok  ' if notify.is_configured() else 'off '}  "
        f"email alerts {'configured' if notify.is_configured() else 'not configured'}"
    )
    return 0 if ok else 1


def cmd_serve(args, conn) -> int:
    conn.close()
    web.serve(args.db, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pqcmon",
        description="Monitor domains and SSH hosts for post-quantum key exchange.",
    )
    p.add_argument("--db", default=None, help=f"database path (default {db.DEFAULT_DB})")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("add", help="track one or more endpoints")
    a.add_argument("targets", nargs="+", help="example.com, tls:example.com:443, ssh:host:22")
    a.add_argument("--label", default=None)
    a.set_defaults(func=cmd_add)

    i = sub.add_parser("import", help="track endpoints from a CSV (kind,host,port,label)")
    i.add_argument("path")
    i.set_defaults(func=cmd_import)

    sub.add_parser("list", help="list tracked endpoints").set_defaults(func=cmd_list)

    s = sub.add_parser("scan", help="probe every endpoint and record the result")
    s.add_argument("--fixes", action="store_true", help="print the config change for each gap")
    s.add_argument("--no-alert", action="store_true", help="never send email for this run")
    s.set_defaults(func=cmd_scan)

    st = sub.add_parser("status", help="latest result per endpoint")
    st.add_argument("--fixes", action="store_true")
    st.set_defaults(func=cmd_status)

    h = sub.add_parser("history", help="scan history for one host")
    h.add_argument("host")
    h.add_argument("--limit", type=int, default=20)
    h.set_defaults(func=cmd_history)

    v = sub.add_parser("verify", help="re-probe one endpoint and say if a fix landed")
    v.add_argument("host")
    v.add_argument("--kind", choices=("tls", "ssh"), default=None)
    v.set_defaults(func=cmd_verify)

    o = sub.add_parser("origin", help="attach the origin behind a CDN-fronted endpoint")
    o.add_argument("host", help="the edge host already tracked")
    o.add_argument("origin", help="origin.example.com, or host:port")
    o.set_defaults(func=cmd_origin)

    c = sub.add_parser("client", help="survey this machine's ssh client preferences")
    c.add_argument("--host", default="example.com",
                   help="which Host block to resolve against (no connection is made)")
    c.set_defaults(func=cmd_client)

    e = sub.add_parser("export", help="write the latest results as json or csv")
    e.add_argument("--format", choices=("json", "csv"), default="json")
    e.add_argument("--out", default=None, help="write to a file instead of stdout")
    e.set_defaults(func=cmd_export)

    sub.add_parser("doctor", help="check that the probes can run").set_defaults(func=cmd_doctor)

    sv = sub.add_parser("serve", help="serve the results page")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    conn = db.connect(Path(args.db) if args.db else None)
    try:
        return args.func(args, conn)
    finally:
        try:
            conn.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
