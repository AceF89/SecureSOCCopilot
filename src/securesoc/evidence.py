"""Query-backed evidence: every claim in a verdict cites a query anyone can re-run.

A copilot that says "the host connected to 198.51.100.23" must point to the query
that shows it. Queries are content-addressed (the id is a hash of the query), and
results are hashed. :func:`verify` re-runs each cited query and checks that the claimed
value is really in the claimed field of the result. Fabricated or misread evidence is
dropped before an analyst sees it, and the verdict is downgraded if its support
disappears.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

Event = dict[str, Any]


def _hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:12]


@dataclass(frozen=True)
class Query:
    filters: tuple[tuple[str, str], ...]
    start: float
    end: float

    @classmethod
    def make(cls, start: float, end: float, **filters: Any) -> Query:
        return cls(tuple(sorted((k, str(v)) for k, v in filters.items())), start, end)

    @property
    def id(self) -> str:
        return _hash([self.filters, self.start, self.end])

    def describe(self) -> str:
        cond = " AND ".join(f"{k}={v!r}" for k, v in self.filters)
        return f"events WHERE {cond} AND ts BETWEEN {self.start:.0f} AND {self.end:.0f}"


@dataclass
class Result:
    query: Query
    rows: list[Event]

    @property
    def digest(self) -> str:
        return _hash([r.get("EventID") for r in self.rows])


class QueryEngine:
    """Read-only search over the telemetry (the copilot's only window into the data)."""

    def __init__(self, events: list[Event]) -> None:
        self.events = events
        self.log: list[str] = []

    def run(self, q: Query) -> Result:
        self.log.append(q.id)
        rows = [e for e in self.events if q.start <= e["ts"] <= q.end
                and all(str(e.get(k)) == v for k, v in q.filters)]
        return Result(q, rows)


@dataclass(frozen=True)
class Claim:
    text: str
    query: Query
    field: str
    value: str


@dataclass
class Verification:
    supported: list[Claim] = field(default_factory=list)
    unsupported: list[tuple[Claim, str]] = field(default_factory=list)


def verify(engine: QueryEngine, claims: list[Claim]) -> Verification:
    out = Verification()
    for c in claims:
        rows = engine.run(c.query).rows
        if not rows:
            out.unsupported.append((c, "cited query returns nothing"))
        elif not any(c.value.lower() in str(r.get(c.field, "")).lower() for r in rows):
            out.unsupported.append((c, f"{c.field} never contains {c.value!r} in the results"))
        else:
            out.supported.append(c)
    return out
