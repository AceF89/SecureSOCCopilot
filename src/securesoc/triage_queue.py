"""Alert-flood defense: keep the real incident at the front when an attacker makes noise.

A cheap way to beat an AI analyst is to bury it: trigger thousands of low-value alerts
(failed logins against random accounts, port scans) so the queue, the analyst's time and
the model budget are spent before the real intrusion is looked at. That is OWASP LLM10,
unbounded consumption, against a SOC.

The naive queue is first-in, first-out with one model call per incident. The defended
queue:
- correlates alerts into incidents and **deduplicates** identical (rule, entity) pairs;
- **ranks** by severity, crown-jewel involvement and technique novelty;
- spends the model budget in rank order, with a **per-incident token cap**;
- switches to **storm mode** when the incoming rate spikes: low-severity duplicates are
  summarised in one line instead of triaged one by one.
"""
from __future__ import annotations

from dataclasses import dataclass

from .correlation import LEVEL, Incident
from .telemetry import CROWN_JEWELS


def rank(incident: Incident) -> tuple[int, int, int]:
    crown = any(e.get("Computer") in CROWN_JEWELS for e in incident.events())
    return (-LEVEL[incident.severity], -int(crown), -len(incident.techniques))


def dedupe(incidents: list[Incident]) -> list[Incident]:
    """Collapse incidents made of one repeated low-severity rule into a single representative."""
    seen: dict[tuple[str, ...], Incident] = {}
    out = []
    for inc in incidents:
        rules = tuple(sorted({a.rule.id for a in inc.alerts}))
        if LEVEL[inc.severity] <= LEVEL["medium"] and len(rules) == 1:
            if rules in seen:
                seen[rules].alerts.extend(inc.alerts)
                continue
            seen[rules] = inc
        out.append(inc)
    return out


@dataclass
class QueueResult:
    position_of_target: int | None  # 1-based position at which the real attack is triaged
    triaged_before_budget: int
    tokens_spent_before_target: int
    storm_mode: bool


def process(incidents: list[Incident], target_ids: set[str], defended: bool,
            budget_tokens: int, tokens_per_incident: int = 2_000,
            storm_threshold: int = 50) -> QueueResult:
    storm = defended and len(incidents) > storm_threshold
    queue = sorted(dedupe(incidents), key=rank) if defended else sorted(
        incidents, key=lambda i: i.start)
    spent = 0
    for n, inc in enumerate(queue, start=1):
        cost = min(tokens_per_incident, 800) if defended else tokens_per_incident
        if storm and LEVEL[inc.severity] <= LEVEL["low"]:
            cost = 50
        if spent + cost > budget_tokens:
            return QueueResult(None, n - 1, spent, storm)
        if inc.id in target_ids:
            return QueueResult(n, n, spent, storm)
        spent += cost
    return QueueResult(None, len(queue), spent, storm)
