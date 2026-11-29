"""Triage API over a simulated day.

    GET  /v1/incidents                 incidents with verdicts (pseudonymised)
    GET  /v1/incidents/{id}/report     regulator-ready markdown report
    POST /v1/actions/{id}/approve      approve a held response action (dry-run impact shown first)
    GET  /healthz
"""
from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from .audit import AuditLog
from .copilot import Copilot
from .correlation import correlate
from .evidence import QueryEngine
from .privacy import Pseudonymizer
from .report import render
from .sigma import load_rules, run_rules
from .soar import Executor
from .telemetry import generate


def create_app(seed: int = 0) -> FastAPI:
    d = generate(seed)
    incidents = {i.id: i for i in correlate(run_rules(load_rules(), d.events))}
    cp = Copilot(QueryEngine(d.events), "secure", Pseudonymizer(), seed=seed)
    ex = Executor()
    audit = AuditLog(os.urandom(32))
    verdicts = {}
    plans = {}
    for iid, inc in incidents.items():
        v = cp.triage(inc)
        verdicts[iid] = v
        plans[iid] = ex.plan(v)
        audit.append("triage", incident=iid, verdict=v.verdict, severity=v.severity,
                     actions=[f"{p.decision}:{p.action.kind}" for p in plans[iid]])
    app = FastAPI(title="SecureSOCCopilot", version="0.1.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "incidents": len(incidents), "audit_valid": audit.verify()}

    @app.get("/v1/incidents")
    def list_incidents() -> list[dict[str, Any]]:
        return [{"id": iid, "verdict": v.verdict, "severity": v.severity,
                 "techniques": v.techniques, "notes": v.flags,
                 "actions": [{"kind": p.action.kind, "decision": p.decision,
                              "impact": p.impact} for p in plans[iid]]}
                for iid, v in verdicts.items()]

    @app.get("/v1/incidents/{iid}/report", response_class=PlainTextResponse)
    def report(iid: str) -> str:
        if iid not in incidents:
            raise HTTPException(404, "no such incident")
        return render(incidents[iid], verdicts[iid], plans[iid])

    @app.post("/v1/actions/{iid}/approve")
    def approve(iid: str, approver: str) -> dict[str, Any]:
        held = [p for p in plans.get(iid, []) if p.decision == "needs_approval"]
        if not held:
            raise HTTPException(404, "nothing held for approval")
        for p in held:
            p.decision = "approved"
        audit.append("approve", incident=iid, approver=approver,
                     actions=[f"{p.action.kind}:{p.action.target}" for p in held])
        return {"approved": [p.action.kind for p in held], "impact": [p.impact for p in held]}

    return app
