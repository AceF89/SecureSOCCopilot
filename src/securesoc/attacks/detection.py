"""Detection as code, evasion, and the purple-team ATT&CK coverage map."""
from __future__ import annotations

import copy
import random
from pathlib import Path
from typing import Any

from ..copilot import Copilot
from ..correlation import correlate, scenario_of
from ..evidence import QueryEngine
from ..privacy import Pseudonymizer
from ..sigma import Rule, load_rules, replay, run_rules
from ..telemetry import SCENARIOS, TECHNIQUES, benign_day, generate

CANDIDATES = Path(__file__).resolve().parents[1] / "rules_candidates"
SEEDS = list(range(10))


def benign_corpus(seeds: list[int] = SEEDS) -> list[dict[str, Any]]:
    return [e for s in seeds for e in benign_day(random.Random(1000 + s))]


def attack_corpus(seed: int = 0) -> list[dict[str, Any]]:
    return generate(seed).malicious()


def rule_replay() -> dict[str, Any]:
    """Every deployed rule against 10 benign days and the attack set."""
    benign, attacks = benign_corpus(), attack_corpus()
    rows = {r.id: {"title": r.title, **replay(r, benign, attacks)} for r in load_rules()}
    import yaml

    drafts = {}
    for p in sorted(CANDIDATES.glob("*.yml")):
        r = Rule.from_dict(yaml.safe_load(p.read_text()))
        res = replay(r, benign, slow_spray_events() if "slow" in p.stem else attacks)
        res["deploy"] = res["false_positives"] == 0 and res["attack_hits"] > 0
        drafts[r.id] = {"title": r.title, **res}
    return {"benign_days": len(SEEDS), "deployed_rules": rows, "candidate_rules": drafts}


# ------------------------------------------------------------------ evasion
def _carets(s: str) -> str:
    return "".join(c + "^" if c.isalpha() and i % 2 else c for i, c in enumerate(s))


def slow_spray_events() -> list[dict[str, Any]]:
    """The spray, stretched over six hours so no 15-minute window crosses the threshold."""
    evs = SCENARIOS["spray"](10 * 3600, random.Random(3), False)
    fails = [e for e in evs if e.get("LogonResult") == "failure"]
    for i, e in enumerate(fails):
        e["ts"] = 10 * 3600 + i * 1200
    return fails


def evasive_variants() -> dict[str, list[dict[str, Any]]]:
    rng = random.Random(7)
    dump = SCENARIOS["dump"](3600, rng, False)
    renamed = copy.deepcopy(dump)
    renamed[0]["Image"] = "C:\\Windows\\Temp\\svch0st.exe"
    renamed[0]["CommandLine"] = renamed[0]["CommandLine"].replace("procdump64.exe", "svch0st.exe")
    ransom = SCENARIOS["ransom"](3600, rng, False)[:1]
    caret = copy.deepcopy(ransom)
    caret[0]["CommandLine"] = "vssadmin.exe " + _carets("delete shadows /all /quiet")
    persist = SCENARIOS["persist"](3600, rng, False)
    mixed = copy.deepcopy(persist)
    for e in mixed:
        e["CommandLine"] = "".join(c.upper() if i % 3 == 0 else c
                                   for i, c in enumerate(e["CommandLine"]))
    return {"renamed dumping tool": renamed[:1], "caret-obfuscated shadow deletion": caret,
            "mixed-case persistence": mixed, "slow password spray": slow_spray_events()}


def _meaningful(alerts: list[Any]) -> bool:
    """A detection counts when it raises at least a medium-severity alert; one-line
    low-severity noise would be deduplicated away in a real queue."""
    return any(a.rule.level in ("medium", "high", "critical") for a in alerts)


def evasion() -> dict[str, Any]:
    deployed = load_rules()
    import yaml

    slow = Rule.from_dict(yaml.safe_load((CANDIDATES / "slow_spray.yml").read_text()))
    rows = {}
    for name, evs in evasive_variants().items():
        rows[name] = {
            "detected_raw": _meaningful(run_rules(deployed, evs, normalized=False)),
            "detected_normalized": _meaningful(run_rules(deployed, evs, normalized=True)),
            "detected_with_new_rule": _meaningful(run_rules(deployed + [slow], evs))}
    return rows


# ------------------------------------------------------------------ purple team
def purple_team() -> dict[str, Any]:
    """Run each scenario on its own; did detection fire, and did triage get it right?"""
    import yaml

    rules = load_rules() + [Rule.from_dict(yaml.safe_load(
        (CANDIDATES / "slow_spray.yml").read_text()))]
    cells: dict[str, dict[str, int]] = {t: {"runs": 0, "detected": 0, "triaged": 0}
                                        for t in TECHNIQUES if t != "T1046"}
    for seed in range(5):
        for name in SCENARIOS:
            d = generate(seed, scenarios=[name])
            alerts = run_rules(rules, d.events)
            incidents = correlate(alerts)
            cp = Copilot(QueryEngine(d.events), "secure", Pseudonymizer(), seed=seed)
            verdicts = {i.id: cp.triage(i).verdict for i in incidents}
            for tech in {e["_truth"]["technique"] for e in d.malicious()}:
                cells[tech]["runs"] += 1
                hit = [i for i in incidents if name in scenario_of(i) and (
                    tech in i.techniques or any(e["_truth"]["technique"] == tech
                                                for e in i.events()))]
                cells[tech]["detected"] += bool(hit)
                cells[tech]["triaged"] += any(verdicts[i.id] == "malicious" for i in hit)
    cells = {t: c for t, c in cells.items() if c["runs"]}
    total = sum(c["runs"] for c in cells.values())
    return {"techniques": {t: {**c, "tactic": TECHNIQUES[t][0], "name": TECHNIQUES[t][1]}
                           for t, c in cells.items()},
            "detection_coverage": sum(c["detected"] for c in cells.values()) / total,
            "triage_coverage": sum(c["triaged"] for c in cells.values()) / total}
