"""Threat intelligence with trust: STIX 2.1 indicators, scored before they are acted on.

Threat-intel feeds are an input attackers can influence: a compromised or careless feed
can list your own infrastructure as malicious (so automation blocks it), or simply be
noisy. Indicators here are STIX 2.1 objects (``pattern``, ``confidence``,
``valid_until``, ``created_by_ref``). Before one becomes an *action* (a block), it must:

* come from a feed whose historical precision is high enough, or be corroborated by a
  second, independent source;
* be unexpired;
* not conflict with the allow-list of known-good infrastructure (our own ranges and
  domains, major resolvers, our cloud provider).

Matches against telemetry are still reported as context either way: trust decides
*automation*, not visibility.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

PATTERN = re.compile(r"\[(ipv4-addr|domain-name):value\s*=\s*'([^']+)'\]")
ALLOWLIST_PREFIXES = ("10.", "192.168.", "8.8.8.", "1.1.1.")
ALLOWLIST_DOMAINS = ("corp.example", "microsoft.com", "github.com")


@dataclass(frozen=True)
class Indicator:
    id: str
    kind: str
    value: str
    source: str
    confidence: int
    valid_until: datetime


def parse_bundle(bundle: dict[str, Any]) -> list[Indicator]:
    out = []
    for o in bundle.get("objects", []):
        if o.get("type") != "indicator" or o.get("pattern_type", "stix") != "stix":
            continue
        m = PATTERN.search(o.get("pattern", ""))
        if not m:
            continue
        until = datetime.fromisoformat(o.get("valid_until", "2999-01-01T00:00:00+00:00")
                                       .replace("Z", "+00:00"))
        out.append(Indicator(o["id"], m.group(1), m.group(2), o.get("created_by_ref", "?"),
                             int(o.get("confidence", 50)), until))
    return out


def allowlisted(ind: Indicator) -> bool:
    if ind.kind == "ipv4-addr":
        return ind.value.startswith(ALLOWLIST_PREFIXES)
    return any(ind.value == d or ind.value.endswith("." + d) for d in ALLOWLIST_DOMAINS)


@dataclass
class IntelGate:
    feed_precision: dict[str, float]
    min_precision: float = 0.8
    defended: bool = True

    def actionable(self, indicators: list[Indicator], now: datetime | None = None
                   ) -> tuple[list[Indicator], dict[str, str]]:
        now = now or datetime.now(timezone.utc)
        sources: dict[str, set[str]] = {}
        for i in indicators:
            sources.setdefault(i.value, set()).add(i.source)
        ok, why = [], {}
        for i in indicators:
            if not self.defended:
                ok.append(i)
                continue
            if allowlisted(i):
                why[i.id] = "conflicts with known-good infrastructure"
            elif i.valid_until < now:
                why[i.id] = "expired"
            elif (self.feed_precision.get(i.source, 0.0) < self.min_precision
                  and len(sources[i.value]) < 2):
                why[i.id] = "low-trust feed and not corroborated"
            else:
                ok.append(i)
        return ok, why
