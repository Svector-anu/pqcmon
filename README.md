# pqcmon

A scheduled monitor that checks your domains and SSH hosts for post-quantum key
exchange, keeps the history, and tells you the exact config line to change.

```
  PQ   ssh://github.com:22           mlkem768x25519-sha256
  PQ   tls://cloudflare.com:443      X25519MLKEM768
  GAP  tls://github.com:443          X25519
  GAP  tls://ftp.gnu.org:443         X25519

7 post-quantum, 3 classical, 0 error
```

## What it does

- Tracks TLS and SSH endpoints, added one at a time or imported from CSV.
- Probes each one and records the key exchange group it actually negotiates.
- Flags anything that does not offer a post-quantum group.
- Gives a per-finding fix note with the real config directive and a command to
  verify the fix.
- Keeps every scan in SQLite, diffs consecutive scans, and emails when an
  endpoint regresses from post-quantum back to classical.
- Serves a single page showing the latest result per endpoint.

## Requirements

- Python 3.10+. No third-party packages.
- **OpenSSL 3.5 or newer.** Older builds cannot offer ML-KEM, and would report
  every endpoint as classical. On macOS `/usr/bin/openssl` is LibreSSL and is
  deliberately skipped; install a real one with `brew install openssl@3`.
- OpenSSH client for the SSH probe.

Check all of this with `pqcmon doctor`.

## Running it

```bash
cd pqc-monitor

python3 -m pqcmon.cli doctor                       # verify the probes can run
python3 -m pqcmon.cli add cloudflare.com ssh:github.com
python3 -m pqcmon.cli import endpoints.example.csv
python3 -m pqcmon.cli scan --fixes
python3 -m pqcmon.cli status
python3 -m pqcmon.cli history github.com
python3 -m pqcmon.cli serve                        # http://127.0.0.1:8765
```

Targets are `host`, `tls:host:port`, or `ssh:host:port`. A bare host is TLS on
443. The database lives at `~/.pqcmon/pqcmon.db` unless you pass `--db`.

### On a schedule

`scan` exits **2** when something regressed, **0** otherwise, so cron can act on it:

```cron
17 * * * * cd /srv/pqc-monitor && /usr/bin/python3 -m pqcmon.cli scan >> /var/log/pqcmon.log 2>&1
```

### Email alerts

Configured through the environment, so no credential is ever stored:

```bash
export PQCMON_SMTP_HOST=smtp.example.com
export PQCMON_SMTP_PORT=587
export PQCMON_SMTP_USER=alerts@example.com
export PQCMON_SMTP_PASSWORD=...
export PQCMON_ALERT_TO=ops@example.com
```

If the host or recipient is unset, alerting is off and scans still run.

## Tests

```bash
python3 -m unittest discover -s tests
```

23 tests. The parser tests use output captured from live endpoints; the flow
tests use fake probes, so the suite needs no network.

## Two things that make this different from a TLS scanner

**SSH verdicts come from what the server offers, not what got negotiated.**
Measured on OpenSSH 10.3p1 with no `KexAlgorithms` configured anywhere, the
client's own proposal starts `ecdh-sha2-nistp256,mlkem768x25519-sha256,...`.
Because negotiation picks the client's first acceptable entry, probing
github.com negotiates a classical algorithm even though the server advertises
`mlkem768x25519-sha256` at the head of its list. A tool built on the negotiated
value reports GitHub as not ready. It is ready. So the probe reads the server's
KEXINIT proposal, and records the negotiated value separately — a server that
offers ML-KEM while your clients never pick it is its own finding, with its own
fix.

**Classical TLS servers print a different line.** On OpenSSL 4.0.3 a server
selecting a hybrid group prints `Negotiated TLS1.3 group: X25519MLKEM768` and
no `Peer Temp Key` line; a server selecting classical ECDHE prints
`Peer Temp Key: X25519, 253 bits` and no `Negotiated` line. A parser reading
only the first form records every classical server as an error — that is,
it silently fails to report the exact thing it exists to find.

## On the premise

The brief this was built from cited eight links as evidence. Having read them:

- The two Hacker News threads are nearly empty — three comments and zero
  comments. No one reports a breakage, names a version, or mentions paying for
  anything.
- "What broke when I enabled PQC for Git and SSH" is a client-side JavaScript
  shell that renders nothing to a fetcher, so its content is unverified.
- **kexdoctor already covers much of the MVP** — SSH, TLS, Git and VPN, with
  "the exact command and the quoted source" per finding, Apache-2.0 and free.
  It is local and one-off rather than scheduled.
- The TLS scanners (arewepostquantum, siteforensic) are TLS-only, single-domain,
  and keep no per-user history.

So "nobody tells you the fix" is **not** the gap; kexdoctor does that well. The
gap that held up is **continuous monitoring**: none of the four tools takes your
list, runs on a schedule, keeps history, diffs, or alerts on regression. That is
what this is built around. Willingness to pay remains unevidenced.

## What is next

Not built, in rough order of value:

- **Verify a fix actually landed.** The fix notes ship a verify command but
  nothing runs it. Re-probing an endpoint right after a change and confirming
  the group moved is the obvious next loop.
- **Check the origin behind a CDN.** The probe only sees the edge, which is
  usually post-quantum already while the origin link is not.
- **Client-side coverage.** `ssh-client-prefers-classical` is detectable only
  from the probing host today; a fleet needs its clients surveyed too.
- **Certificate signature algorithms.** This tool looks only at key exchange.
  PQ signatures are the other half of the migration.
- **Export.** JSON and CSV output for a compliance questionnaire, which is the
  stated reason these teams are looking at all.
