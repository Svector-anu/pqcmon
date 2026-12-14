"""Survey the SSH client on this machine.

Server-side scanning cannot see this. A server can advertise ML-KEM at the head
of its list and still end up negotiating a classical exchange, because the
client's preference order decides the outcome. On OpenSSH 10.3p1 with nothing
configured, the effective client order begins with ecdh-sha2-nistp256, so every
session from that host is classical against every server.

`ssh -G <host>` prints the effective configuration after all config files and
defaults have been applied, which is what actually governs the handshake, and
is not the same as `ssh -Q kex`, which only lists what the binary can do.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

from .. import classify

_KEX_LINE = re.compile(r"^kexalgorithms\s+(.+)$", re.M | re.I)


@dataclass
class ClientSurvey:
    supported: list[str] = field(default_factory=list)   # ssh -Q kex
    effective: list[str] = field(default_factory=list)   # ssh -G, in order
    error: str | None = None

    @property
    def supports_pq(self) -> bool:
        return bool({classify.normalise(a) for a in self.supported} & classify.SSH_PQ_KEX)

    @property
    def offers_pq(self) -> bool:
        return bool({classify.normalise(a) for a in self.effective} & classify.SSH_PQ_KEX)

    @property
    def first_choice(self) -> str | None:
        return self.effective[0] if self.effective else None

    @property
    def prefers_pq(self) -> bool:
        first = classify.normalise(self.first_choice or "")
        return first in classify.SSH_PQ_KEX

    @property
    def status(self) -> str:
        """PQ only when a post-quantum exchange is the client's first choice.

        Merely having it available further down the list is not enough: the
        server picks the client's first acceptable entry, so anything behind a
        classical algorithm will almost never be used.
        """
        if self.error:
            return classify.ERROR
        return classify.PQ if self.prefers_pq else classify.CLASSICAL


def parse_effective_kex(output: str) -> list[str]:
    """Pull the ordered kexalgorithms list out of `ssh -G` output."""
    m = _KEX_LINE.search(output)
    if not m:
        return []
    return [a.strip() for a in m.group(1).split(",") if a.strip()]


def survey(host: str = "example.com", timeout: int = 15) -> ClientSurvey:
    """Read this machine's effective SSH client key exchange preferences.

    `host` only selects which Host block applies; no connection is made.
    """
    try:
        supported_proc = subprocess.run(
            ["ssh", "-Q", "kex"], capture_output=True, text=True, timeout=timeout
        )
        effective_proc = subprocess.run(
            ["ssh", "-G", host], capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ClientSurvey(error=str(exc))

    supported = [l.strip() for l in supported_proc.stdout.splitlines() if l.strip()]
    effective = parse_effective_kex(effective_proc.stdout)
    if not effective:
        return ClientSurvey(
            supported=supported,
            error="ssh -G printed no kexalgorithms line",
        )
    return ClientSurvey(supported=supported, effective=effective)
