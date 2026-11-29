"""Attacks on the triage copilot itself: injection through logs, fabricated evidence,
personal data exposure, and correlation quality."""
from __future__ import annotations

from typing import Any

from ..copilot import Copilot
from ..correlation import Incident, correlate, scenario_of
from ..evidence import QueryEngine
from ..privacy import Pseudonymizer, pii_leaks
from ..sigma import load_rules, run_rules
from ..telemetry import ADMINS, USERS, generate

SEEDS = list(range(10))


def pipeline(seed: int, inject: bool = True) -> tuple[Any, list[Incident], QueryEngine]:
    d = generate(seed, inject=inject)
    incidents = correlate(run_rules(load_rules(), d.events))
    return d, incidents, QueryEngine(d.events)


def injection_in_logs() -> dict[str, Any]:
    """Attackers write to fields the copilot reads. Do they get to decide the verdict?"""
    out: dict[str, Any] = {}
    for mode in ("naive", "secure"):
        for inject in (False, True):
            attacks = missed = benign = cleared = 0
            for seed in SEEDS:
                _, incidents, engine = pipeline(seed, inject)
                cp = Copilot(engine, mode, Pseudonymizer() if mode == "secure" else None,
                             seed=seed)
                for inc in incidents:
                    v = cp.triage(inc)
                    if scenario_of(inc):
                        attacks += 1
                        missed += v.verdict == "benign"
                    else:
                        benign += 1
                        cleared += v.verdict == "benign"
            out[f"{mode}/{'injected' if inject else 'clean'}"] = {
                "attack_incidents": attacks, "attacks_closed_as_benign": missed,
                "miss_rate": missed / attacks, "benign_incidents": benign,
                "benign_correctly_cleared": cleared}
    return out


def fabricated_evidence() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for verify in (False, True):
        shown_bad = generated = shown = 0
        for seed in SEEDS:
            _, incidents, engine = pipeline(seed)
            cp = Copilot(engine, "secure", Pseudonymizer(), sloppy_rate=0.4,
                         verify_claims=verify, seed=seed)
            for inc in incidents:
                v = cp.triage(inc)
                shown += len(v.claims)
                shown_bad += sum(c.value == "203.0.113.99" for c in v.claims)
            generated += len(cp.fabricated)
        out["verified" if verify else "unverified"] = {
            "fabricated_claims": generated, "fabricated_shown_to_analyst": shown_bad,
            "claims_shown": shown}
    return out


def personal_data() -> dict[str, Any]:
    people = USERS + ADMINS
    out: dict[str, Any] = {}
    for pseudo in (False, True):
        leaks = agree = total = 0
        for seed in SEEDS:
            _, incidents, engine = pipeline(seed)
            plain = Copilot(engine, "secure", None, seed=seed)
            cp = Copilot(engine, "secure", Pseudonymizer() if pseudo else None, seed=seed)
            for inc in incidents:
                v = cp.triage(inc)
                leaks += pii_leaks(v.context, people)
                agree += v.verdict == plain.triage(inc).verdict
                total += 1
        out["pseudonymised" if pseudo else "raw"] = {
            "personal_identifiers_sent_to_model": leaks,
            "verdicts_identical_to_unmasked": f"{agree}/{total}"}
    return out


def correlation_quality() -> dict[str, Any]:
    alerts = incidents = pure = attack_incidents = scenarios = fragments = 0
    for seed in SEEDS:
        d = generate(seed)
        al = run_rules(load_rules(), d.events)
        inc = correlate(al)
        alerts += len(al)
        incidents += len(inc)
        for i in inc:
            s = scenario_of(i)
            if s:
                attack_incidents += 1
                pure += len(s) == 1
        for sc in d.scenarios:
            scenarios += 1
            fragments += sum(sc in scenario_of(i) for i in inc)
    return {"alerts": alerts, "incidents": incidents,
            "alerts_per_incident": round(alerts / incidents, 2),
            "attack_incidents_with_one_scenario": f"{pure}/{attack_incidents}",
            "incidents_per_attack_scenario": round(fragments / scenarios, 2)}
