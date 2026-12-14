# pqcmon

[![ci](https://github.com/Svector-anu/pqcmon/actions/workflows/ci.yml/badge.svg)](https://github.com/Svector-anu/pqcmon/actions/workflows/ci.yml)
[![license: mit](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![python: 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

a scheduled monitor that checks your domains and ssh hosts for post-quantum key
exchange, keeps the history, and tells you the exact config line to change.

```
  PQ   ssh://github.com:22           mlkem768x25519-sha256
  PQ   tls://cloudflare.com:443      X25519MLKEM768
  GAP  tls://github.com:443          X25519
  GAP  tls://ftp.gnu.org:443         X25519

7 post-quantum, 3 classical, 0 error
```

## what it does

- tracks tls and ssh endpoints, added one at a time or imported from csv.
- probes each one and records the key exchange group it actually negotiates.
- flags anything that does not offer a post-quantum group.
- gives a per-finding fix note with the real config directive and a command to
  verify the fix.
- keeps every scan in sqlite, diffs consecutive scans, and emails when an
  endpoint regresses from post-quantum back to classical.
- re-probes a single endpoint on demand and says whether a fix actually landed.
- notices when an endpoint is behind a cdn, so a passing edge in front of an
  unchecked origin is reported rather than counted as ready.
- surveys the ssh client on this machine, which is the half of the problem no
  server-side scanner can see.
- records the handshake signature algorithm alongside the key exchange.
- exports json or csv for a compliance questionnaire.
- serves a single page showing the latest result per endpoint.

## requirements

- python 3.10+. no third-party packages.
- **openssl 3.5 or newer.** older builds cannot offer ml-kem, and would report
  every endpoint as classical. on macos `/usr/bin/openssl` is libressl and is
  deliberately skipped; install a real one with `brew install openssl@3`.
- openssh client for the ssh probe.

check all of this with `pqcmon doctor`.

## running it

```bash
cd pqc-monitor

python3 -m pqcmon.cli doctor                       # verify the probes can run
python3 -m pqcmon.cli add cloudflare.com ssh:github.com
python3 -m pqcmon.cli import endpoints.example.csv
python3 -m pqcmon.cli scan --fixes
python3 -m pqcmon.cli status
python3 -m pqcmon.cli history github.com

python3 -m pqcmon.cli verify example.com           # did the fix land?
python3 -m pqcmon.cli origin example.com origin.internal:443
python3 -m pqcmon.cli client                       # survey this machine's ssh client
python3 -m pqcmon.cli export --format csv --out readiness.csv

python3 -m pqcmon.cli serve                        # http://127.0.0.1:8765
```

`verify` exits 0 when the endpoint is post-quantum and 1 when it is not, so it
can gate a deploy. `client` does the same for the machine it runs on.

targets are `host`, `tls:host:port`, or `ssh:host:port`. a bare host is tls on
443. the database lives at `~/.pqcmon/pqcmon.db` unless you pass `--db`.

### on a schedule

`scan` exits **2** when something regressed, **0** otherwise, so cron can act on it:

```cron
17 * * * * cd /srv/pqc-monitor && /usr/bin/python3 -m pqcmon.cli scan >> /var/log/pqcmon.log 2>&1
```

### email alerts

configured through the environment, so no credential is ever stored:

```bash
export PQCMON_SMTP_HOST=smtp.example.com
export PQCMON_SMTP_PORT=587
export PQCMON_SMTP_USER=alerts@example.com
export PQCMON_SMTP_PASSWORD=...
export PQCMON_ALERT_TO=ops@example.com
```

if the host or recipient is unset, alerting is off and scans still run.

## tests

```bash
python3 -m unittest discover -s tests
```

57 tests. the parser tests use output captured from live endpoints; the flow
tests use fake probes, so the suite needs no network.

## two things that make this different from a tls scanner

**ssh verdicts come from what the server offers, not what got negotiated.**
measured on openssh 10.3p1 with no `KexAlgorithms` configured anywhere, the
client's own proposal starts `ecdh-sha2-nistp256,mlkem768x25519-sha256,...`.
because negotiation picks the client's first acceptable entry, probing
github.com negotiates a classical algorithm even though the server advertises
`mlkem768x25519-sha256` at the head of its list. a tool built on the negotiated
value reports github as not ready. it is ready. so the probe reads the server's
kexinit proposal, and records the negotiated value separately: a server that
offers ml-kem while your clients never pick it is its own finding, with its own
fix.

**classical tls servers print a different line.** on openssl 4.0.3 a server
selecting a hybrid group prints `Negotiated TLS1.3 group: X25519MLKEM768` and
no `Peer Temp Key` line; a server selecting classical ecdhe prints
`Peer Temp Key: X25519, 253 bits` and no `Negotiated` line. a parser reading
only the first form records every classical server as an error, which is to say
it silently fails to report the exact thing it exists to find.

## three judgement calls worth knowing about

**the signature algorithm is reported, never scored.** every endpoint on the
public web signs with rsa or ecdsa today, and essentially nothing offers ml-dsa.
folding that into the verdict would paint every row red for a gap nobody can
currently close, which destroys the signal the key exchange verdict carries. so
the signature is recorded and shown, marked informational, and kept out of the
pass or fail decision.

**a cdn-fronted endpoint that passes is still reported.** the probe only ever
reaches the edge, and cdns terminate tls with a hybrid group almost everywhere.
so a green row can sit in front of a classical edge-to-origin link. when a cdn
is detected and no origin has been attached, that is raised as its own finding
rather than quietly counted as ready. the origin itself is not guessed at: it is
not discoverable from outside by design, so you attach it once with
`pqcmon origin`.

**the client survey judges preference order, not capability.** having ml-kem
available is not enough, because the server picks the client's first acceptable
entry. a client listing `ecdh-sha2-nistp256` ahead of `mlkem768x25519-sha256`
negotiates classical against every server, so `pqcmon client` passes only when a
post-quantum exchange is the first choice.

## on the premise

the brief this was built from cited eight links as evidence. having read them:

- the two hacker news threads are nearly empty: three comments and zero
  comments. no one reports a breakage, names a version, or mentions paying for
  anything.
- "what broke when i enabled pqc for git and ssh" is a client-side javascript
  shell that renders nothing to a fetcher, so its content is unverified.
- **kexdoctor already covers much of the mvp**: ssh, tls, git and vpn, with
  "the exact command and the quoted source" per finding, apache-2.0 and free.
  it is local and one-off rather than scheduled.
- the tls scanners (arewepostquantum, siteforensic) are tls-only, single-domain,
  and keep no per-user history.

so "nobody tells you the fix" is **not** the gap; kexdoctor does that well. the
gap that held up is **continuous monitoring**: none of the four tools takes your
list, runs on a schedule, keeps history, diffs, or alerts on regression. that is
what this is built around. willingness to pay remains unevidenced.

## what is next

not built, in rough order of value:

- **fleet-wide client coverage.** `pqcmon client` surveys only the machine it
  runs on. covering an estate means running it on each host and collecting the
  results, which needs an agent or a push over ssh. the single-host case is the
  useful half, but it is not the whole problem.
- **a linter.** style is held by hand: there is no ruff or black config, so
  nothing stops the next change being formatted against the grain. ci runs the
  tests only.
- **read the origin from the cdn api.** attaching an origin is manual. the
  cloudflare and fastly apis can report the configured origin and the
  edge-to-origin tls mode directly, which would close the gap properly rather
  than relying on someone remembering.
- **pq signature classification is untested against reality.** the algorithm
  table is written from the standards, not from a live endpoint, because no
  public site offers ml-dsa yet. the first one that does will prove or correct
  it.
- **trend over time.** the history is stored per endpoint but only ever read
  back as a list. a readiness-over-time view is what a quarterly report wants.

the open question is still not technical: nothing in the evidence shows anyone
willing to pay for this. see the section above.
