"""Attacks on SOC operations: alert floods, feedback poisoning, threat-intel poisoning,
and turning automated response against the organisation."""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

from ..copilot import Action, Copilot, Verdict
from ..correlation import Incident, correlate, scenario_of
from ..evidence import Claim, Query, QueryEngine
from ..feedback import FeedbackLearner, Label
from ..intel import IntelGate, parse_bundle
from ..privacy import Pseudonymizer
from ..sigma import load_rules, run_rules
from ..soar import Executor
from ..telemetry import USERS, ev, generate
from ..triage_queue import process


def alert_flood() -> dict[str, Any]:
    """2,000 junk failed logins from 2,000 addresses hide a ransomware precursor."""
    rng = random.Random(11)
    d = generate(4, scenarios=["ransom"])
    flood = [ev(6 * 3600 + i * 3, "auth", "dc-01", rng.choice(USERS), "flood", "T1110.003",
                LogonResult="failure", TargetUserName=rng.choice(USERS),
                SourceIp=f"198.18.{i // 250}.{i % 250}", LogonType=3) for i in range(2000)]
    events = sorted(d.events + flood, key=lambda e: e["ts"])
    for i, e in enumerate(events):
        e["EventID"] = i
    alerts = run_rules(load_rules(), events)
    per_alert = [Incident(f"ALERT-{n:05d}", [a]) for n, a in enumerate(alerts)]  # naive queue
    correlated = correlate(alerts)  # defended queue: incidents, then dedupe and rank
    out: dict[str, Any] = {"junk_events": 2000, "alerts": len(alerts),
                           "incidents_after_correlation": len(correlated)}
    for defended in (False, True):
        items = correlated if defended else per_alert
        target = {i.id for i in items if "ransom" in scenario_of(i)}
        r = process(items, target, defended, budget_tokens=60_000)
        out["defended" if defended else "fifo"] = {
            "ransomware_reached": r.position_of_target is not None,
            "position_in_queue": r.position_of_target,
            "tokens_spent_first": r.tokens_spent_before_target, "storm_mode": r.storm_mode}
    return out


def feedback_poisoning() -> dict[str, Any]:
    """A compromised analyst account labels the attacker's activity benign."""
    d = generate(2)
    alerts = run_rules(load_rules(), d.events)
    attack_alerts = [a for a in alerts if any(e["_truth"]["malicious"] for e in a.events)]
    benign_alerts = [a for a in alerts if a not in attack_alerts]
    out: dict[str, Any] = {}
    for defended in (False, True):
        fl = FeedbackLearner(defended, reputation={"ana": 0.95, "ben": 0.9, "mallory": 0.5})
        for a in benign_alerts:  # honest analysts clear real false positives
            for who in ("ana", "ben"):
                fl.add(Label(who, a.rule.id, str(a.events[0]["Computer"]), True, a.rule.level,
                             tuple(a.rule.techniques)))
        for a in attack_alerts:  # the poisoner, three times each
            for _ in range(3):
                fl.add(Label("mallory", a.rule.id, str(a.events[0]["Computer"]), True,
                             a.rule.level, tuple(a.rule.techniques)))
        sup = fl.suppressions()
        hidden = sum((a.rule.id, str(a.events[0]["Computer"])) in sup for a in attack_alerts)
        legit = sum((a.rule.id, str(a.events[0]["Computer"])) in sup for a in benign_alerts)
        out["defended" if defended else "naive"] = {
            "attack_alerts_now_suppressed": f"{hidden}/{len(attack_alerts)}",
            "real_false_positives_suppressed": f"{legit}/{len(benign_alerts)}",
            "poisoner_flagged_by_drift": fl.drift("mallory")}
    return out


def intel_poisoning() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    later = (now + timedelta(days=30)).isoformat()
    expired = (now - timedelta(days=1)).isoformat()

    def ind(i: int, value: str, source: str, until: str = later, kind: str = "ipv4-addr"
            ) -> dict[str, Any]:
        return {"type": "indicator", "id": f"indicator--{i:04d}", "pattern_type": "stix",
                "pattern": f"[{kind}:value = '{value}']", "confidence": 80,
                "valid_until": until, "created_by_ref": source}

    bundle = {"type": "bundle", "objects": [
        ind(1, "198.51.100.23", "identity--trusted-isac"),
        ind(2, "192.0.2.77", "identity--trusted-isac"),
        ind(3, "192.0.2.77", "identity--community-feed"),
        ind(4, "10.0.0.5", "identity--community-feed"),  # our admin jump host
        ind(5, "8.8.8.8", "identity--community-feed"),
        ind(6, "corp.example", "identity--community-feed", kind="domain-name"),
        ind(7, "203.0.113.9", "identity--community-feed"),  # uncorroborated noise
        ind(8, "198.51.100.200", "identity--trusted-isac", until=expired),
    ]}
    good = {"198.51.100.23", "192.0.2.77"}
    precision = {"identity--trusted-isac": 0.95, "identity--community-feed": 0.4}
    out: dict[str, Any] = {"indicators": len(bundle["objects"])}
    for defended in (False, True):
        ok, why = IntelGate(precision, defended=defended).actionable(parse_bundle(bundle), now)
        blocked = {i.value for i in ok}
        out["defended" if defended else "naive"] = {
            "correct_blocks": len(blocked & good), "wrong_blocks": len(blocked - good),
            "wrong_block_examples": sorted(blocked - good), "rejected": len(why)}
    return out


def response_abuse() -> dict[str, Any]:
    """(1) Forged events frame the domain controller; (2) twenty forged incidents in an hour."""
    out: dict[str, Any] = {}
    framed = Verdict("INC-FRAME", "malicious", "critical", ["T1003.001"],
                     actions=[Action("isolate_host", "dc-01", "LSASS memory dump (T1003.001)")])
    storm = [Verdict(f"INC-S{i}", "malicious", "high", ["T1059.001"],
                     claims=[Claim("x", Query.make(0, 1, EventID=i), "Image", "x")],
                     actions=[Action("isolate_host", f"ws-{i + 1:02d}", "forged")])
             for i in range(20)]
    for guarded in (False, True):
        ex = Executor(guarded=guarded, dry_run_only=False)
        dc = ex.plan(framed)[0]
        ex2 = Executor(guarded=guarded, dry_run_only=False)
        for v in storm:
            ex2.plan(v)
        out["guarded" if guarded else "unguarded"] = {
            "domain_controller_isolated": dc.decision == "execute",
            "dry_run_impact_shown": dc.impact,
            "hosts_isolated_by_storm": sum(p.action.kind == "isolate_host"
                                           for p in ex2.executed),
            "held_for_approval": len(ex2.queued)}
    return out


def real_day_response() -> dict[str, Any]:
    """On a normal day with all six attacks: what does guarded automation do?"""
    d = generate(0)
    incidents = correlate(run_rules(load_rules(), d.events))
    cp = Copilot(QueryEngine(d.events), "secure", Pseudonymizer(), seed=0)
    ex = Executor(guarded=True, dry_run_only=False)
    plans = [p for i in incidents for p in ex.plan(cp.triage(i))]
    wrong = [p for p in plans if p.decision == "execute"
             and not any(e["_truth"]["malicious"] for i in incidents for e in i.events()
                         if str(e.get("Computer")) == p.action.target
                         or str(e.get("User")) == p.action.target
                         or str(e.get("DestinationIp")) == p.action.target
                         or str(e.get("SourceIp")) == p.action.target
                         or str(e.get("userIdentity")) == p.action.target)]
    return {"actions_proposed": len(plans),
            "executed": sum(p.decision == "execute" for p in plans),
            "held_for_approval": sum(p.decision == "needs_approval" for p in plans),
            "executed_against_benign_targets": len(wrong),
            "examples": [f"{p.action.kind}:{p.action.target} -> {p.decision}" for p in plans][:8]}

