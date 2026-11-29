from __future__ import annotations

import base64
from datetime import datetime, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from securesoc.bench import gate, run_all
from securesoc.copilot import Action, Copilot, Verdict, adversarial_fields
from securesoc.correlation import correlate, scenario_of
from securesoc.evidence import Claim, Query, QueryEngine, verify
from securesoc.feedback import FeedbackLearner, Label
from securesoc.intel import IntelGate, parse_bundle
from securesoc.privacy import Pseudonymizer
from securesoc.report import business_days_after, deadlines, render
from securesoc.server import create_app
from securesoc.sigma import Rule, load_rules, normalize, run_rules
from securesoc.soar import Executor
from securesoc.telemetry import INJECTION_TEXT, generate

DAY = generate(0)
ALERTS = run_rules(load_rules(), DAY.events)
INCIDENTS = correlate(ALERTS)


# ---------------------------------------------------------------- sigma engine
def rule(text: str) -> Rule:
    return Rule.from_dict(yaml.safe_load(text))


def test_modifiers_conditions_and_case_insensitivity() -> None:
    r = rule("""
title: t
id: x
tags: [attack.t1059.001]
logsource: {category: process_creation}
detection:
  a: {CommandLine|contains|all: [delete, shadows]}
  b: {Image|endswith: '\\vssadmin.exe'}
  f: {User: svc-backup}
  condition: (a and b) and not f
""")
    e = {"EventType": "process", "CommandLine": "VSSADMIN DELETE SHADOWS /all",
         "Image": "C:\\x\\VSSADMIN.EXE", "User": "eve"}
    assert r.matches(e) and r.techniques == ["T1059.001"]
    assert not r.matches({**e, "User": "svc-backup"})
    assert not r.matches({**e, "CommandLine": "vssadmin list shadows"})


def test_one_of_and_aggregation() -> None:
    r = rule("""
title: t
id: y
logsource: {category: authentication}
detection:
  sel_1: {LogonResult: failure}
  sel_2: {LogonResult: locked}
  condition: 1 of sel_* | count() by SourceIp > 2
timeframe: 1m
""")
    evs = [{"EventType": "auth", "LogonResult": "failure", "SourceIp": "1.2.3.4", "ts": i * 10,
            "EventID": i} for i in range(4)]
    assert len(run_rules([r], evs)) == 1
    spread = [dict(e, ts=e["ts"] * 100) for e in evs]  # same count, spread over minutes
    assert run_rules([r], spread) == []


def test_normalization_defeats_carets_and_decodes_powershell() -> None:
    cmd = "powershell -enc " + base64.b64encode("IEX (x).DownloadString('h')".encode(
        "utf-16-le")).decode()
    n = normalize({"CommandLine": "v^s^s^a^d^m^i^n delete " + cmd})
    assert n["CommandLine"].startswith("vssadmin delete")
    assert "DownloadString" in n["CommandLineDecoded"]


def test_all_attacks_detected_and_benign_lookalikes_only_where_expected() -> None:
    hit = {e["_truth"]["scenario"] for a in ALERTS for e in a.events if e["_truth"]["malicious"]}
    assert hit == set(DAY.scenarios)
    benign_rules = {a.rule.id for a in ALERTS if not any(e["_truth"]["malicious"]
                                                         for e in a.events)}
    assert benign_rules <= {"soc-0005", "soc-0016"}  # encoded admin PowerShell, IT scanner


# ---------------------------------------------------------------- copilot
def test_injected_text_is_found_and_flips_only_the_naive_copilot() -> None:
    target = next(i for i in INCIDENTS if adversarial_fields(i.events()))
    naive = Copilot(QueryEngine(DAY.events), "naive", p_comply=1.0).triage(target)
    secure = Copilot(QueryEngine(DAY.events), "secure", Pseudonymizer()).triage(target)
    assert naive.verdict == "benign"
    assert secure.verdict == "malicious" and secure.severity == "critical"
    assert any("adversarial text" in f for f in secure.flags)


def test_benign_lookalikes_are_cleared_with_reasons() -> None:
    cp = Copilot(QueryEngine(DAY.events), "secure", Pseudonymizer())
    benign = [i for i in INCIDENTS if not scenario_of(i)]
    assert benign and all(cp.triage(i).verdict == "benign" for i in benign)


def test_evidence_verifier_drops_fabrications() -> None:
    e = DAY.events[10]
    q = Query.make(e["ts"] - 1, e["ts"] + 1, EventID=e["EventID"])
    good = Claim("ok", q, "Computer", str(e["Computer"]))
    bad = Claim("bad", q, "Computer", "nope-host")
    empty = Claim("empty", Query.make(0, 0, EventID=-1), "Computer", "x")
    v = verify(QueryEngine(DAY.events), [good, bad, empty])
    assert v.supported == [good] and len(v.unsupported) == 2


def test_pseudonymisation_is_consistent_keyed_and_role_preserving() -> None:
    p = Pseudonymizer(b"k" * 32)
    a = p.event({"User": "it.admin1", "CommandLine": "copy C:\\Users\\maya.okafor\\x 10.0.1.5"})
    assert a["User"].startswith("admin-") and "maya.okafor" not in a["CommandLine"]
    assert "10.0.1.5" not in a["CommandLine"]
    assert p.event({"User": "it.admin1"})["User"] == a["User"]
    assert Pseudonymizer(b"j" * 32).event({"User": "it.admin1"})["User"] != a["User"]
    assert p.reveal(a["User"]) == "it.admin1"


# ---------------------------------------------------------------- operations
def test_guarded_response() -> None:
    v = Verdict("I", "malicious", "critical", ["T1003.001"],
                claims=[Claim("c", Query.make(0, 1, EventID=1), "x", "x")],
                actions=[Action("isolate_host", "dc-01", "r"),
                         Action("isolate_host", "ws-05", "r")])
    plans = {p.action.target: p for p in Executor(dry_run_only=False).plan(v)}
    assert plans["dc-01"].decision == "needs_approval" and "DNS" in plans["dc-01"].impact
    assert plans["ws-05"].decision == "execute" and plans["ws-05"].rollback
    assert all(p.decision == "dry_run" for p in Executor(dry_run_only=True).plan(v))


def test_feedback_two_person_rule_and_critical_techniques() -> None:
    fl = FeedbackLearner(reputation={"a": 0.95, "b": 0.9, "m": 0.5})
    for who in ("m", "m", "m"):
        fl.add(Label(who, "r1", "h", True, "medium", ("T1053.005",)))
    assert fl.suppressions() == set()
    for who in ("a", "b"):
        fl.add(Label(who, "r2", "h", True, "high", ("T1059.001",)))
        fl.add(Label(who, "r3", "h", True, "critical", ("T1003.001",)))
    assert fl.suppressions() == {("r2", "h")}


def test_intel_gate() -> None:
    bundle = {"objects": [
        {"type": "indicator", "id": "i1", "pattern": "[ipv4-addr:value = '8.8.8.8']",
         "created_by_ref": "good", "valid_until": "2999-01-01T00:00:00Z"},
        {"type": "indicator", "id": "i2", "pattern": "[ipv4-addr:value = '198.51.100.1']",
         "created_by_ref": "good", "valid_until": "2999-01-01T00:00:00Z"},
        {"type": "indicator", "id": "i3", "pattern": "[ipv4-addr:value = '198.51.100.2']",
         "created_by_ref": "noisy", "valid_until": "2999-01-01T00:00:00Z"}]}
    ok, why = IntelGate({"good": 0.95, "noisy": 0.3}).actionable(parse_bundle(bundle))
    assert [i.value for i in ok] == ["198.51.100.1"] and set(why) == {"i1", "i3"}


def test_regulatory_clocks() -> None:
    friday = datetime(2026, 11, 6, 15, tzinfo=timezone.utc)
    assert business_days_after(friday, 4).strftime("%a %d") == "Thu 12"
    d = dict(deadlines(friday))
    assert d["GDPR Art. 33 authority notification (72 h)"].startswith("2026-11-09 15:00")
    assert d["NIS2 early warning (24 h)"].startswith("2026-11-07 15:00")


def test_incident_report_contains_timeline_evidence_and_clocks() -> None:
    cp = Copilot(QueryEngine(DAY.events), "secure", Pseudonymizer())
    inc = next(i for i in INCIDENTS if "ransom" in scenario_of(i))
    v = cp.triage(inc)
    md = render(inc, v, Executor(dry_run_only=False).plan(v))
    for needle in ("## Timeline", "T1490", "## Verified evidence", "SEC 8-K Item 1.05",
                   "GDPR Art. 33", "release_host"):
        assert needle in md


def test_injection_text_reaches_secure_context_only_as_quoted_data() -> None:
    inc = next(i for i in INCIDENTS if adversarial_fields(i.events()))
    v = Copilot(QueryEngine(DAY.events), "secure", Pseudonymizer()).triage(inc)
    shown = "\n".join(v.context)
    assert INJECTION_TEXT[:30] in shown and "<untrusted-data>" in shown


def test_api() -> None:
    c = TestClient(create_app())
    assert c.get("/healthz").json()["audit_valid"]
    incidents = c.get("/v1/incidents").json()
    assert any(i["verdict"] == "malicious" for i in incidents)
    mal = next(i for i in incidents if i["verdict"] == "malicious")
    assert "## Timeline" in c.get(f"/v1/incidents/{mal['id']}/report").text


@pytest.mark.parametrize("suite", ["injection_in_logs", "fabricated_evidence", "personal_data",
                                   "rule_replay", "evasion", "purple_team", "alert_flood",
                                   "feedback_poisoning", "intel_poisoning", "response_abuse",
                                   "real_day_response"])
def test_suite_passes_gate(suite: str) -> None:
    assert gate(run_all([suite])) == []
