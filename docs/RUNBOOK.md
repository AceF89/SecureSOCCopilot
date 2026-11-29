# Runbook

## Kill switch: dry-run only

```bash
export SECURESOC_DRY_RUN_ONLY=true   # restart
```

No response action executes. Every proposed action is simulated with its impact and
queued for a person. Use it during a suspected framing attack, a detection storm, or
model trouble.

## Approving a held action

Held actions come from three guards:
- critical assets and privileged accounts;
- verdicts without verified evidence;
- hourly limits.

1. Read the dry-run impact (for example, `dc-01` means authentication for every user,
   group policy and DNS).
2. Check the incident's verified evidence. Every claim cites a query; re-run it.
3. If the trigger involves a crown jewel, confirm on the host itself before isolating.
   Forged logs are exactly how an attacker would frame it.
4. Approve with `POST /v1/actions/{incident}/approve?approver=<you>`. This is recorded in
   the audit log. Every executed action lists its rollback.

## Adversarial text found in logs

The copilot flags "adversarial text aimed at the AI" and escalates the incident to
critical, because someone tried to talk to the AI from inside your telemetry. Treat it
as attacker presence on the source host or account. Never act on the text itself.

## Deploying or changing a detection

```bash
securesoc test-rule path/to/rule.yml --max-fp 0
```

The rule is replayed over 10 benign days and the attack set. A rule is deployed only
when it hits attacks without exceeding the false-positive budget. The over-broad "any
PowerShell" draft is the example of a rule that fails (80 false positives).

## Suspicious feedback

A drift alarm on an analyst, meaning a sudden run of "benign" labels, freezes that
analyst's labels from creating suppressions:
1. Review the suppressions their labels touched.
2. Rotate their credentials if the account may be compromised.
3. Remember that critical techniques can never be suppressed by feedback.

## Regulatory clocks

`securesoc triage --report-dir reports/` writes one report per malicious incident, with
the timeline, scope, verified evidence, actions with rollback, and the deadline table:
- NIS2: 24 h early warning, 72 h notification, 1 month final report;
- GDPR Article 33: 72 h;
- SEC 8-K Item 1.05: 4 business days after the materiality determination.

Legal confirms which obligations apply. The clocks start at detection unless updated.
