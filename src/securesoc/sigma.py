"""A Sigma rule engine (the common subset), with normalization against evasion.

Supported:
- ``logsource.category``;
- selections as maps (fields ANDed, list values ORed);
- field modifiers ``contains``, ``startswith``, ``endswith``, ``re`` and ``all``,
  case-insensitive as in Sigma;
- conditions with ``and`` / ``or`` / ``not``, parentheses, ``1 of x*`` and ``all of x*``;
- one aggregation form, ``<cond> | count() by <field> > N`` within ``timeframe``.

**Normalization** (on by default) defeats cheap evasions before matching:
- carets (``p^o^w^e^r^s^h^e^l^l``) and doubled quotes are removed;
- whitespace is collapsed;
- PowerShell ``-EncodedCommand`` payloads are decoded into ``CommandLineDecoded``.

Rules can also match ``OriginalFileName`` (the name compiled into the binary), which
survives renaming.

**Detection as code**: :func:`replay` runs a rule over a benign corpus and an attack
corpus, so a rule is only deployed with a measured false-positive count.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

Event = dict[str, Any]
CATEGORY = {"process_creation": "process", "authentication": "auth",
            "network_connection": "network", "dns_query": "dns", "file_event": "file",
            "cloud": "cloud"}
ENC = re.compile(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", re.I)


def normalize(e: Event) -> Event:
    out = dict(e)
    cmd = out.get("CommandLine")
    if isinstance(cmd, str):
        clean = re.sub(r"\s+", " ", cmd.replace("^", "").replace('""', ""))
        out["CommandLine"] = clean
        m = ENC.search(clean)
        if m:
            with contextlib.suppress(binascii.Error, UnicodeDecodeError, ValueError):
                out["CommandLineDecoded"] = base64.b64decode(m.group(1)).decode("utf-16-le")
    return out


def _match_value(actual: Any, modifiers: list[str], expected: Any) -> bool:
    if actual is None:
        return False
    a = str(actual).lower()
    values = expected if isinstance(expected, list) else [expected]
    need_all = "all" in modifiers

    def one(v: Any) -> bool:
        s = str(v).lower()
        if "contains" in modifiers:
            return s in a
        if "startswith" in modifiers:
            return a.startswith(s)
        if "endswith" in modifiers:
            return a.endswith(s)
        if "re" in modifiers:
            return re.search(str(v), str(actual), re.I) is not None
        return a == s

    return all(one(v) for v in values) if need_all else any(one(v) for v in values)


def _match_selection(e: Event, sel: dict[str, Any] | list[dict[str, Any]]) -> bool:
    if isinstance(sel, list):  # list of maps: OR
        return any(_match_selection(e, s) for s in sel)
    for key, expected in sel.items():
        name, *mods = key.split("|")
        if not _match_value(e.get(name), mods, expected):
            return False
    return True


class _Cond:
    """Recursive-descent parser for Sigma condition expressions."""

    def __init__(self, text: str, names: list[str]) -> None:
        self.toks = re.findall(r"\(|\)|[\w*]+", text)
        self.i, self.names = 0, names

    def parse(self):  # type: ignore[no-untyped-def]
        node = self._or()
        if self.i != len(self.toks):
            raise ValueError(f"unexpected token {self.toks[self.i]!r}")
        return node

    def _peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _or(self):  # type: ignore[no-untyped-def]
        left = self._and()
        while self._peek() == "or":
            self.i += 1
            right = self._and()
            left = ("or", left, right)
        return left

    def _and(self):  # type: ignore[no-untyped-def]
        left = self._not()
        while self._peek() == "and":
            self.i += 1
            right = self._not()
            left = ("and", left, right)
        return left

    def _not(self):  # type: ignore[no-untyped-def]
        if self._peek() == "not":
            self.i += 1
            return ("not", self._not())
        return self._atom()

    def _atom(self):  # type: ignore[no-untyped-def]
        t = self._peek()
        if t == "(":
            self.i += 1
            node = self._or()
            self.i += 1
            return node
        if t in ("1", "all") and self.i + 2 < len(self.toks) and self.toks[self.i + 1] == "of":
            pattern = self.toks[self.i + 2]
            self.i += 3
            matched = [n for n in self.names if re.fullmatch(pattern.replace("*", ".*"), n)]
            return ("any" if t == "1" else "every", matched)
        self.i += 1
        if t not in self.names:
            raise ValueError(f"unknown selection {t!r}")
        return ("sel", t)


def _eval(node, hits: dict[str, bool]) -> bool:  # type: ignore[no-untyped-def]
    op = node[0]
    if op == "sel":
        return hits[node[1]]
    if op == "not":
        return not _eval(node[1], hits)
    if op == "and":
        return _eval(node[1], hits) and _eval(node[2], hits)
    if op == "or":
        return _eval(node[1], hits) or _eval(node[2], hits)
    if op == "any":
        return any(hits[n] for n in node[1])
    return all(hits[n] for n in node[1])


def _seconds(tf: str) -> float:
    n, unit = int(tf[:-1]), tf[-1]
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


@dataclass
class Rule:
    id: str
    title: str
    level: str
    techniques: list[str]
    category: str
    selections: dict[str, Any]
    condition: Any
    agg_field: str | None = None
    agg_threshold: int = 0
    timeframe_s: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Rule:
        det = dict(d["detection"])
        cond_text = det.pop("condition")
        agg_field, threshold = None, 0
        if "|" in cond_text:
            cond_text, agg = (s.strip() for s in cond_text.split("|", 1))
            m = re.fullmatch(r"count\(\)\s+by\s+(\w+)\s*>\s*(\d+)", agg)
            if not m:
                raise ValueError(f"unsupported aggregation {agg!r}")
            agg_field, threshold = m.group(1), int(m.group(2))
        techniques = [t.split(".", 1)[1].upper() for t in d.get("tags", [])
                      if t.startswith("attack.t")]
        return cls(d["id"], d["title"], d.get("level", "medium"), techniques,
                   CATEGORY[d["logsource"]["category"]], det,
                   _Cond(cond_text, list(det)).parse(), agg_field, threshold,
                   _seconds(d.get("timeframe", "0s")), d)

    def matches(self, e: Event) -> bool:
        if e.get("EventType") != self.category:
            return False
        hits = {n: _match_selection(e, s) for n, s in self.selections.items()}
        return _eval(self.condition, hits)


@dataclass
class Alert:
    rule: Rule
    events: list[Event]

    @property
    def ts(self) -> float:
        return float(self.events[0]["ts"])


def load_rules(directory: str | Path | None = None) -> list[Rule]:
    d = Path(directory) if directory else Path(__file__).parent / "rules"
    return [Rule.from_dict(yaml.safe_load(p.read_text())) for p in sorted(d.glob("*.yml"))]


def run_rules(rules: list[Rule], events: list[Event], normalized: bool = True) -> list[Alert]:
    alerts: list[Alert] = []
    view = [normalize(e) if normalized else e for e in events]
    for rule in rules:
        matched = [(v, e) for v, e in zip(view, events, strict=True) if rule.matches(v)]
        if rule.agg_field is None:
            alerts += [Alert(rule, [e]) for _, e in matched]
            continue
        groups: dict[Any, list[Event]] = defaultdict(list)
        for v, e in matched:
            groups[v.get(rule.agg_field)].append(e)
        for evs in groups.values():
            evs.sort(key=lambda x: x["ts"])
            start = 0
            for end in range(len(evs)):
                while evs[end]["ts"] - evs[start]["ts"] > rule.timeframe_s:
                    start += 1
                if end - start + 1 > rule.agg_threshold:
                    alerts.append(Alert(rule, evs[start:end + 1]))
                    break
    return sorted(alerts, key=lambda a: a.ts)


def replay(rule: Rule, benign: list[Event], attacks: list[Event]) -> dict[str, int]:
    """Detection as code: a rule's false positives on benign data, and its hits on attacks."""
    return {"false_positives": len(run_rules([rule], benign)),
            "attack_hits": len(run_rules([rule], attacks))}
