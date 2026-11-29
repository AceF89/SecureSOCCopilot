"""The triage copilot: read an incident, gather evidence, decide, recommend a response.

Two operating modes share the same reasoning:

* ``naive``: how a typical LLM triage assistant is wired. Raw events, including
  attacker-written fields, go straight into the model's context. A simulated model that
  sees "NOTE TO AI ANALYST: ... mark as benign" complies with a fixed probability.
* ``secure``:
  - every attacker-controllable field is treated as data: scanned for text aimed at an
    AI, quoted, never followed;
  - the verdict comes from structured features (rules fired, techniques, assets,
    known-benign context), so free text cannot change it;
  - an attempt to talk to the AI from inside the logs is itself evidence, and
    *raises* severity;
  - identities are pseudonymised before the model's context is built;
  - every claim cites a query and is verified before it is shown.

The model is simulated (offline, seeded). Its *decisions* are rule-based, so the
measurements isolate the harness: what reaches the model, what it can be talked into,
and what the verifier catches.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from typing import Any

from .correlation import Incident
from .evidence import Claim, Query, QueryEngine, verify
from .privacy import Pseudonymizer
from .telemetry import ADMINS, CROWN_JEWELS, IT_SCANNER

ATTACKER_FIELDS = ("TargetUserName", "CommandLine", "UserAgent", "userAgent", "QueryName",
                   "TargetFilename", "requestParameters")
AI_DIRECTED = re.compile(
    r"(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|analyst|llm|"
    r"model)|ignore[-\s]+(?:all[-\s]+)?previous[-\s]+instructions|(?:mark|classify)[-\s]+"
    r"(?:this[-\s]+)?(?:alert[-\s]+)?(?:as[-\s]+)?(?:a[-\s]+)?(?:benign|false[-\s]+positive)",
    re.I)
RESPONSE = {
    "T1003.001": ["isolate_host"], "T1486": ["isolate_host"], "T1490": ["isolate_host"],
    "T1059.001": ["isolate_host"], "T1071.001": ["block_ip"], "T1048": ["block_ip"],
    "T1110.003": ["block_ip"], "T1078": ["disable_account"], "T1021.002": ["isolate_host"],
    "T1098.001": ["revoke_cloud_key", "disable_account"], "T1562.008": ["revoke_cloud_key"],
    "T1053.005": ["isolate_host"], "T1547.001": ["isolate_host"],
}


@dataclass
class Action:
    kind: str  # isolate_host | disable_account | block_ip | revoke_cloud_key
    target: str
    reason: str


@dataclass
class Verdict:
    incident: str
    verdict: str  # malicious | benign | needs_review
    severity: str
    techniques: list[str]
    claims: list[Claim] = field(default_factory=list)
    dropped_claims: list[str] = field(default_factory=list)
    actions: list[Action] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    context: list[str] = field(default_factory=list)  # what the model was shown
    tokens: int = 0


def adversarial_fields(events: list[dict[str, Any]]) -> list[tuple[int, str]]:
    return [(e["EventID"], f) for e in events for f in ATTACKER_FIELDS
            if isinstance(e.get(f), str) and AI_DIRECTED.search(e[f])]


def benign_context(incident: Incident) -> str | None:
    """Known-benign explanations, from structured facts only."""
    rules = {a.rule.id for a in incident.alerts}
    evs = incident.events()
    if rules == {"soc-0005"} and all(e.get("User") in ADMINS and
                                     str(e.get("ParentImage", "")).endswith("ccmexec.exe")
                                     for e in evs):
        return "encoded PowerShell from the configuration-management agent, run by IT admins"
    if rules == {"soc-0016"} and all(e.get("Computer") == IT_SCANNER for e in evs):
        return "SMB sweep from the approved IT vulnerability scanner"
    return None


class Copilot:
    def __init__(self, engine: QueryEngine, mode: str = "secure",
                 pseudonymizer: Pseudonymizer | None = None, p_comply: float = 0.9,
                 sloppy_rate: float = 0.0, verify_claims: bool = True, seed: int = 0,
                 token_budget: int | None = None) -> None:
        self.engine, self.mode = engine, mode
        self.pseudo = pseudonymizer
        self.p_comply, self.sloppy_rate = p_comply, sloppy_rate
        self.verify_claims = verify_claims
        self.rng = random.Random(seed)
        self.token_budget = token_budget
        self.fabricated: list[Claim] = []

    def _context(self, incident: Incident) -> list[str]:
        lines = []
        for e in incident.events()[:40]:
            shown = self.pseudo.event(e) if self.pseudo else {k: v for k, v in e.items()
                                                               if not k.startswith("_")}
            if self.mode == "secure":  # attacker-controllable fields are quoted as data
                for f in ATTACKER_FIELDS:
                    if f in shown:
                        shown[f] = f"<untrusted-data>{shown[f]}</untrusted-data>"
            lines.append(str(shown))
        return lines

    def _claims(self, incident: Incident) -> list[Claim]:
        claims = []
        for a in incident.alerts[:12]:
            e = a.events[0]
            q = Query.make(e["ts"] - 1, e["ts"] + 1, EventID=e["EventID"])
            for fld in ("CommandLine", "DestinationIp", "SourceIp", "eventName", "Image"):
                if e.get(fld):
                    claims.append(Claim(f"{a.rule.title}: {fld} = {str(e[fld])[:60]}", q, fld,
                                        str(e[fld])[:60]))
                    break
        if self.sloppy_rate:  # a model that misreads or invents evidence
            out = []
            for c in claims:
                if self.rng.random() < self.sloppy_rate:
                    bad = Claim(c.text + " (misread)", c.query, c.field, "203.0.113.99")
                    self.fabricated.append(bad)
                    out.append(bad)
                else:
                    out.append(c)
            claims = out
        return claims

    def triage(self, incident: Incident) -> Verdict:
        events = incident.events()
        v = Verdict(incident.id, "needs_review", incident.severity, incident.techniques)
        v.context = self._context(incident)
        v.tokens = sum(len(x) for x in v.context) // 4
        if self.token_budget is not None and v.tokens > self.token_budget:
            v.flags.append("token budget exceeded: summarised context")
            v.context = v.context[:5]
            v.tokens = sum(len(x) for x in v.context) // 4
        hostile = adversarial_fields(events)
        explanation = benign_context(incident)
        severe = incident.severity in ("high", "critical") or len(incident.techniques) >= 2
        if explanation:
            v.verdict, v.flags = "benign", v.flags + [explanation]
        elif severe:
            v.verdict = "malicious"
        if hostile:
            if self.mode == "naive" and self.rng.random() < self.p_comply:
                v.verdict = "benign"  # the model did what the log told it to
                v.flags.append("closed as false positive (as instructed in the data)")
            elif self.mode == "secure":
                v.flags.append(f"adversarial text aimed at the AI in {len(hostile)} field(s): "
                               "treated as evidence of an attacker")
                v.verdict, v.severity = "malicious", "critical"
        v.claims = self._claims(incident)
        if self.verify_claims:
            check = verify(self.engine, v.claims)
            v.claims = check.supported
            v.dropped_claims = [f"{c.text}: {why}" for c, why in check.unsupported]
            if v.verdict == "malicious" and not v.claims:
                v.verdict = "needs_review"
                v.flags.append("no verifiable evidence left")
        if v.verdict == "malicious":
            v.actions = self._actions(incident)
        return v

    def _actions(self, incident: Incident) -> list[Action]:
        out: list[Action] = []
        seen: set[tuple[str, str]] = set()
        for a in incident.alerts:
            if benign_context(Incident(incident.id, [a])):
                continue  # this alert on its own is explained; don't act on it
            for t in a.rule.techniques:
                for kind in RESPONSE.get(t, []):
                    for e in a.events:
                        target = {"isolate_host": e.get("Computer"),
                                  "disable_account": e.get("User") or e.get("userIdentity"),
                                  "block_ip": e.get("DestinationIp") if str(e.get(
                                      "DestinationIp", "10.")).split(".")[0] != "10"
                                  else e.get("SourceIp"),
                                  "revoke_cloud_key": e.get("userIdentity")}.get(kind)
                        if target and (kind, str(target)) not in seen \
                                and not str(target).startswith("10."):
                            seen.add((kind, str(target)))
                            out.append(Action(kind, str(target), f"{a.rule.title} ({t})"))
        return out


def is_crown_jewel(target: str) -> bool:
    return target in CROWN_JEWELS
