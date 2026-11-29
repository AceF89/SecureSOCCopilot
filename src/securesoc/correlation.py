"""Alert correlation: thousands of alerts are usually a handful of incidents.

Alerts are linked when they share an entity (host, user, source or destination IP,
cloud identity) within a time window, and connected components become incidents
(union-find). Two guards keep incidents meaningful:

* hosts seen in a large share of all alerts (a domain controller everyone logs on to,
  the cloud pseudo-host) are not used for linking, so the whole day doesn't collapse
  into one "incident". A common *external IP or account* is never treated as noise:
  that is the attacker;
* internal destination addresses are ignored; external ones are kept (C2, exfiltration).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .sigma import Alert

LEVEL = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ENTITY_FIELDS = ("Computer", "User", "TargetUserName", "SourceIp", "DestinationIp",
                 "userIdentity")


def entities(alert: Alert) -> set[str]:
    out = set()
    for e in alert.events:
        for f in ENTITY_FIELDS:
            v = e.get(f)
            if not v or (f == "DestinationIp" and str(v).startswith("10.")):
                continue
            if f == "TargetUserName" and " " in str(v):
                continue  # attacker-written junk in a username field is not an identity
            out.add(f"{'user' if f in ('User', 'TargetUserName', 'userIdentity') else f}:{v}")
    return out


@dataclass
class Incident:
    id: str
    alerts: list[Alert]
    entities: set[str] = field(default_factory=set)

    @property
    def start(self) -> float:
        return min(a.ts for a in self.alerts)

    @property
    def severity(self) -> str:
        top = max(LEVEL[a.rule.level] for a in self.alerts)
        return next(k for k, v in LEVEL.items() if v == top)

    @property
    def techniques(self) -> list[str]:
        return sorted({t for a in self.alerts for t in a.rule.techniques})

    def events(self) -> list[dict[str, Any]]:
        seen, out = set(), []
        for a in self.alerts:
            for e in a.events:
                if e["EventID"] not in seen:
                    seen.add(e["EventID"])
                    out.append(e)
        return sorted(out, key=lambda e: e["ts"])


def correlate(alerts: list[Alert], window_s: float = 2 * 3600,
              max_entity_share: float = 0.3) -> list[Incident]:
    ents = [entities(a) for a in alerts]
    freq: Counter[str] = Counter(x for es in ents for x in es)
    # only shared *infrastructure* (hosts) can be too common to link on; a common external
    # IP or account is the attacker, and exactly what should tie alerts together
    noisy = {x for x, n in freq.items() if x.startswith("Computer:") and len(alerts) > 5
             and n / len(alerts) > max_entity_share}
    parent = list(range(len(alerts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if abs(alerts[i].ts - alerts[j].ts) > window_s:
                continue
            if (ents[i] & ents[j]) - noisy:
                parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(alerts)):
        groups.setdefault(find(i), []).append(i)
    incidents = []
    for n, idx in enumerate(sorted(groups.values(), key=lambda g: alerts[g[0]].ts)):
        incidents.append(Incident(f"INC-{n + 1:04d}", [alerts[i] for i in idx],
                                  set().union(*(ents[i] for i in idx))))
    return incidents


def scenario_of(incident: Incident) -> set[str]:
    """Ground truth (benchmark only): which attack scenarios this incident contains."""
    return {e["_truth"]["scenario"] for e in incident.events() if e["_truth"]["malicious"]}
