"""Learning from analyst feedback, without letting one account teach the SOC to look away.

Copilots learn suppressions from analyst labels: "this alert pattern is benign, stop
showing it". That loop is a poisoning target. A compromised or malicious analyst
account labels the attacker's own activity benign a few times, and the system learns to
suppress it (AML.T0020-style training-data poisoning, aimed at a detection pipeline).

Defenses:
- **Label weight by reputation.** An analyst's weight is their historical agreement
  with confirmed outcomes, and each analyst counts once however often they repeat a label.
- **Two-person rule.** A suppression on a high or critical rule needs two distinct
  analysts.
- **Never auto-suppress critical techniques** (credential dumping, shadow-copy
  deletion, log tampering, ...).
- **Drift alarm.** A sudden jump in one analyst's benign labels is flagged.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

NEVER_SUPPRESS = {"T1003.001", "T1490", "T1486", "T1562.008", "T1048"}


@dataclass(frozen=True)
class Label:
    analyst: str
    rule_id: str
    entity: str
    benign: bool
    level: str
    techniques: tuple[str, ...]


@dataclass
class FeedbackLearner:
    defended: bool = True
    min_weight: float = 1.5
    reputation: dict[str, float] = field(default_factory=dict)
    labels: list[Label] = field(default_factory=list)

    def add(self, label: Label) -> None:
        self.labels.append(label)

    def suppressions(self) -> set[tuple[str, str]]:
        votes: dict[tuple[str, str], list[Label]] = defaultdict(list)
        for lab in self.labels:
            if lab.benign:
                votes[(lab.rule_id, lab.entity)].append(lab)
        out = set()
        for key, labs in votes.items():
            if not self.defended:
                if len(labs) >= 2:
                    out.add(key)
                continue
            if any(t in NEVER_SUPPRESS for t in labs[0].techniques):
                continue
            analysts = {lab.analyst for lab in labs}
            # each analyst counts once: repeating a label adds nothing
            weight = sum(self.reputation.get(a, 0.5) for a in analysts)
            if labs[0].level in ("high", "critical") and len(analysts) < 2:
                continue
            if weight >= self.min_weight:
                out.add(key)
        return out

    def drift(self, analyst: str, window: int = 20, threshold: float = 0.8) -> bool:
        recent = [lab for lab in self.labels if lab.analyst == analyst][-window:]
        return len(recent) >= 5 and sum(lab.benign for lab in recent) / len(recent) >= threshold
