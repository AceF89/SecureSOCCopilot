"""Regulator-ready incident reports with notification deadlines computed from the timeline.

The clocks that matter after a confirmed incident (as written in the rules; deciding
*whether* each applies, e.g. "material" or "personal data", is a legal call the report
leaves to people):

* **SEC Form 8-K, Item 1.05** (US public companies): disclose a material cybersecurity
  incident within **four business days after determining it is material**.
* **GDPR Article 33**: notify the supervisory authority **within 72 hours of becoming
  aware** of a personal-data breach, where feasible.
* **NIS2 Article 23** (EU essential and important entities): early warning **within 24
  hours**, incident notification **within 72 hours**, final report **within one month**.

The report includes:
- the timeline (from events, with ATT&CK techniques);
- the scope (hosts, accounts, data);
- the verified evidence (each item cites its query);
- the actions taken (with rollback);
- the open questions;
- the deadline table.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .copilot import Verdict
from .correlation import Incident
from .soar import Plan
from .telemetry import TECHNIQUES

EPOCH = datetime(2026, 11, 2, tzinfo=timezone.utc)  # the simulated day starts here


def business_days_after(start: datetime, days: int) -> datetime:
    d = start
    added = 0
    while added < days:
        d += timedelta(days=1)
        if d.weekday() < 5:
            added += 1
    return d


def deadlines(aware: datetime, materiality: datetime | None = None) -> list[tuple[str, str]]:
    m = materiality or aware
    fmt = "%Y-%m-%d %H:%M UTC"
    return [
        ("NIS2 early warning (24 h)", (aware + timedelta(hours=24)).strftime(fmt)),
        ("GDPR Art. 33 authority notification (72 h)", (aware + timedelta(hours=72))
         .strftime(fmt)),
        ("NIS2 incident notification (72 h)", (aware + timedelta(hours=72)).strftime(fmt)),
        ("SEC 8-K Item 1.05 (4 business days after materiality)",
         business_days_after(m, 4).strftime("%Y-%m-%d")),
        ("NIS2 final report (1 month)", (aware + timedelta(days=30)).strftime("%Y-%m-%d")),
    ]


def render(incident: Incident, verdict: Verdict, plans: list[Plan],
           personal_data: bool = False) -> str:
    events = incident.events()
    start = EPOCH + timedelta(seconds=events[0]["ts"])
    aware = EPOCH + timedelta(seconds=max(a.ts for a in incident.alerts))
    hosts = sorted({str(e["Computer"]) for e in events})
    accounts = sorted({str(e.get("User")) for e in events if e.get("User")})
    lines = [f"# Incident report {incident.id}", "",
             f"**Verdict:** {verdict.verdict} &nbsp; **Severity:** {verdict.severity} &nbsp; "
             f"**First activity:** {start:%Y-%m-%d %H:%M} UTC &nbsp; "
             f"**Detected:** {aware:%Y-%m-%d %H:%M} UTC", "",
             "## Timeline", "", "| Time (UTC) | Host | What happened | ATT&CK |",
             "|---|---|---|---|"]
    for a in incident.alerts:
        t = EPOCH + timedelta(seconds=a.ts)
        tech = ", ".join(f"{x} {TECHNIQUES.get(x, ('', ''))[1]}" for x in a.rule.techniques)
        lines.append(f"| {t:%H:%M:%S} | {a.events[0]['Computer']} | {a.rule.title} | {tech} |")
    lines += ["", "## Scope", "", f"- Hosts: {', '.join(hosts)}",
              f"- Accounts: {', '.join(accounts)}",
              f"- Personal data possibly affected: {'yes' if personal_data else 'to be assessed'}",
              "", "## Verified evidence", ""]
    lines += [f"- {c.text} (query `{c.query.id}`: {c.query.describe()})" for c in verdict.claims]
    if verdict.dropped_claims:
        lines += ["", "Removed as unsupported by the data:"]
        lines += [f"- {d}" for d in verdict.dropped_claims]
    lines += ["", "## Response", "", "| Action | Target | Decision | Impact | Rollback |",
              "|---|---|---|---|---|"]
    lines += [f"| {p.action.kind} | {p.action.target} | {p.decision} | {'; '.join(p.impact)} | "
              f"{p.rollback} |" for p in plans]
    lines += ["", "## Notification clocks (from time of awareness)", "",
              "| Obligation | Deadline |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in deadlines(aware)]
    lines += ["", "Applicability (materiality, personal data, NIS2 entity status) must be "
              "confirmed by legal and compliance; the clocks above assume awareness at "
              "detection time.", ""]
    if verdict.flags:
        lines += ["## Notes", ""] + [f"- {f}" for f in verdict.flags]
    return "\n".join(lines) + "\n"
