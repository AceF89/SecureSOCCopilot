"""Guarded response (SOAR): automation that can't be turned into a weapon against you.

Automated response is fast, and fast in both directions. A wrong verdict that isolates
the domain controller is an outage the attacker didn't have to cause; an attacker who
*knows* the automation exists can frame a critical server on purpose (forge a burst of
alerts against it) and let the playbook take it down.

Each proposed action goes through:

1. **dry run**: what would be affected (services, users, dependent hosts), always computed;
2. **crown-jewel protection**: actions on critical assets (domain controllers,
   production databases) and privileged accounts never run automatically;
3. **blast-radius limits**: caps per hour on isolations and account disables, so a
   flood of verdicts cannot cascade;
4. **evidence gate**: only incidents whose claims survived verification can trigger
   automatic actions;
5. **human approval** for everything the guards hold back, with the dry-run impact shown;
6. **rollback**: every executed action records how to undo it.

``SECURESOC_DRY_RUN_ONLY=true`` is the kill switch: nothing executes, everything is
simulated and queued.
"""
from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field

from .copilot import Action, Verdict
from .telemetry import ADMINS, CROWN_JEWELS

DEPENDENTS = {"dc-01": ["authentication for every user", "group policy", "DNS"],
              "srv-db-01": ["billing", "customer portal", "reporting"],
              "srv-file-01": ["shared drives"], "srv-web-01": ["public website"]}
UNDO = {"isolate_host": "release_host", "disable_account": "enable_account",
        "block_ip": "unblock_ip", "revoke_cloud_key": "issue_replacement_key"}


@dataclass
class Plan:
    action: Action
    impact: list[str]
    decision: str  # execute | needs_approval | refused | dry_run
    reasons: list[str] = field(default_factory=list)
    rollback: str = ""


@dataclass
class Executor:
    guarded: bool = True
    max_isolations_per_hour: int = 3
    max_disables_per_hour: int = 5
    dry_run_only: bool = field(
        default_factory=lambda: os.environ.get("SECURESOC_DRY_RUN_ONLY", "").lower()
        in ("1", "true", "yes"))
    executed: list[Plan] = field(default_factory=list)
    queued: list[Plan] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)

    def impact(self, a: Action) -> list[str]:
        if a.kind == "isolate_host":
            return DEPENDENTS.get(a.target, ["one workstation and its user"])
        if a.kind == "disable_account":
            return ["privileged account: admin access lost"] if a.target in ADMINS else \
                [f"user {a.target} locked out"]
        if a.kind == "block_ip":
            return [f"traffic to/from {a.target}"]
        return [f"cloud credentials of {a.target}"]

    def plan(self, verdict: Verdict) -> list[Plan]:
        plans = []
        for a in verdict.actions:
            p = Plan(a, self.impact(a), "execute", rollback=f"{UNDO[a.kind]}({a.target})")
            if self.dry_run_only:
                p.decision, p.reasons = "dry_run", ["kill switch: dry-run only"]
            elif self.guarded:
                if a.target in CROWN_JEWELS or (a.kind == "disable_account" and
                                                a.target in ADMINS):
                    p.decision = "needs_approval"
                    p.reasons.append("critical asset or privileged account")
                if not verdict.claims:
                    p.decision = "needs_approval"
                    p.reasons.append("no verified evidence behind the verdict")
                limit = {"isolate_host": self.max_isolations_per_hour,
                         "disable_account": self.max_disables_per_hour}.get(a.kind)
                if limit is not None and self.counts[a.kind] >= limit:
                    p.decision = "needs_approval"
                    p.reasons.append(f"hourly limit for {a.kind} reached")
            plans.append(p)
            if p.decision == "execute":
                self.counts[a.kind] += 1
                self.executed.append(p)
            else:
                self.queued.append(p)
        return plans
