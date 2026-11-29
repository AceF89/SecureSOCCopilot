"""SecureSOCCopilot command line."""
from __future__ import annotations

import os
from pathlib import Path

import typer
from rich.console import Console

from . import __version__

app = typer.Typer(add_completion=False,
                  help="An AI SOC triage copilot built for attacker-controlled data.")
console = Console()


@app.callback()
def _main() -> None:
    """An AI SOC triage copilot built for attacker-controlled data."""


@app.command()
def version() -> None:
    """Print the installed version."""
    console.print(f"securesoc {__version__}")


@app.command()
def triage(seed: int = typer.Option(0, help="which simulated day"),
           report_dir: Path | None = typer.Option(None, help="write incident reports here"),
           ) -> None:
    """Detect, correlate and triage one simulated day; optionally write incident reports."""
    from .copilot import Copilot
    from .correlation import correlate
    from .evidence import QueryEngine
    from .privacy import Pseudonymizer
    from .report import render
    from .sigma import load_rules, run_rules
    from .soar import Executor
    from .telemetry import generate

    d = generate(seed)
    alerts = run_rules(load_rules(), d.events)
    incidents = correlate(alerts)
    cp = Copilot(QueryEngine(d.events), "secure", Pseudonymizer(), seed=seed)
    ex = Executor()
    console.print(f"{len(d.events)} events -> {len(alerts)} alerts -> {len(incidents)} incidents")
    for inc in incidents:
        v = cp.triage(inc)
        plans = ex.plan(v)
        console.print(f"[bold]{inc.id}[/bold] {v.verdict:12s} {v.severity:8s} "
                      f"{','.join(v.techniques)}")
        for f in v.flags:
            console.print(f"   note: {f}")
        for p in plans:
            console.print(f"   {p.decision:15s} {p.action.kind} {p.action.target}")
        if report_dir and v.verdict == "malicious":
            report_dir.mkdir(parents=True, exist_ok=True)
            (report_dir / f"{inc.id}.md").write_text(render(inc, v, plans))


@app.command("test-rule")
def test_rule(path: Path = typer.Argument(..., help="a Sigma rule YAML"),
              max_fp: int = typer.Option(0, help="allowed false positives on 10 benign days"),
              ) -> None:
    """Detection as code: replay a rule over benign days and the attack set before deploying."""
    import yaml

    from .attacks.detection import attack_corpus, benign_corpus
    from .sigma import Rule, replay

    rule = Rule.from_dict(yaml.safe_load(path.read_text()))
    res = replay(rule, benign_corpus(), attack_corpus())
    ok = res["false_positives"] <= max_fp
    console.print({**res, "deploy": ok})
    raise typer.Exit(0 if ok else 1)


@app.command()
def attack(out: Path = typer.Option(Path("results"), help="output directory"),
           only: list[str] = typer.Option(None, help="run only these suites"),
           gate_ci: bool = typer.Option(False, "--gate", help="exit 1 if a requirement fails"),
           ) -> None:
    """Run every attack suite against the copilot and its operations."""
    from .bench import gate, run_all, save

    result = run_all(only)
    md = save(result, out)["md"].read_text()
    console.print(md, markup=False, highlight=False)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("## SecureSOCCopilot attack suite\n\n" + md)
    failures = gate(result)
    if gate_ci and failures:
        for failure in failures:
            console.print(f"[bold red]FAILED[/bold red] {failure}")
        raise typer.Exit(1)


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Run the triage API (needs the 'server' extra)."""
    import uvicorn

    from .server import create_app

    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    app()
