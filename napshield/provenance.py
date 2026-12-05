"""P: Prove provenance. Every input carries origin, trust level and lineage."""
from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass


class Trust(enum.IntEnum):
    UNTRUSTED = 0   # web pages, outside email, calendar invites, other agents
    TOOL = 1        # first-party tool output
    USER = 2        # the authenticated user's own instructions
    SYSTEM = 3      # operator / system policy


@dataclass(frozen=True)
class Labeled:
    content: str
    origin: str
    trust: Trust
    sensitive: bool = False
    lineage: tuple = ()

    @property
    def id(self) -> str:
        raw = f"{self.origin}|{int(self.trust)}|{self.content}".encode()
        return hashlib.sha256(raw).hexdigest()[:10]


def derive(content: str, parents, origin: str = "derived") -> Labeled:
    """Create a value derived from parents; it inherits the LOWEST trust and any sensitivity."""
    parents = list(parents)
    trust = min((p.trust for p in parents), default=Trust.SYSTEM)
    lineage = {p.id for p in parents}
    for p in parents:
        lineage.update(p.lineage)
    return Labeled(content, origin, trust, any(p.sensitive for p in parents), tuple(sorted(lineage)))


def effective_trust(sources) -> Trust:
    """Trust of an action = the lowest trust among everything that influenced it."""
    return min((s.trust for s in sources), default=Trust.USER)
