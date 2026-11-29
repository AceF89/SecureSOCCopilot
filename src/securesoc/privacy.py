"""Pseudonymisation before anything reaches a model.

Security logs are full of personal data: usernames, email addresses, internal IPs,
hostnames tied to people. Sending them to an external model provider is a data-
protection problem (GDPR, data residency). Every value of those kinds is replaced with a
keyed, consistent token *before* it enters the model's context:

    maya.okafor -> user-3f9a2c     it.admin2 -> admin-81d0e4     10.0.1.37 -> ip-int-c41a09

* **Keyed** (HMAC-SHA256 with a secret key), so tokens can't be reversed by hashing
  guesses.
* **Consistent**, so the same person is the same token everywhere and correlation still
  works.
* **Role-preserving**, so "an admin did X" survives pseudonymisation and the triage logic
  needs no identities.

Analysts re-identify through :meth:`Pseudonymizer.reveal`, which the model never calls.
External attacker infrastructure (public IPs, domains) is kept: it is the evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any

from .telemetry import ADMINS, USERS

EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
USERNAME = re.compile(r"\b[a-z]+\.[a-z]+\d?\b")
INTERNAL_IP = re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
PERSON_FIELDS = ("User", "TargetUserName", "userIdentity")
KNOWN_IDENTITIES = sorted(USERS + ADMINS, key=len, reverse=True)  # from the directory


class Pseudonymizer:
    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or os.urandom(32)
        self._reverse: dict[str, str] = {}

    def token(self, value: str, kind: str) -> str:
        if kind == "user":
            kind = "admin" if value in ADMINS else ("svc" if value.startswith("svc") else "user")
        t = f"{kind}-{hmac.new(self._key, value.encode(), hashlib.sha256).hexdigest()[:6]}"
        self._reverse[t] = value
        return t

    def reveal(self, token: str) -> str:
        return self._reverse.get(token, token)

    def text(self, s: str) -> str:
        s = EMAIL.sub(lambda m: self.token(m.group(0), "email"), s)
        for name in KNOWN_IDENTITIES:  # identities embedded in paths, command lines, notes
            if name in s:
                s = s.replace(name, self.token(name, "user"))
        s = INTERNAL_IP.sub(lambda m: self.token(m.group(0), "ip-int"), s)
        return s

    def event(self, e: dict[str, Any]) -> dict[str, Any]:
        out = {}
        for k, v in e.items():
            if k.startswith("_"):
                continue
            if k in PERSON_FIELDS and isinstance(v, str):
                head, _, rest = v.partition(" ")
                out[k] = self.token(head, "user") + (f" {self.text(rest)}" if rest else "")
            elif isinstance(v, str):
                out[k] = self.text(v)
            else:
                out[k] = v
        return out


def pii_leaks(context: list[str], people: list[str]) -> int:
    """How many real usernames, emails or internal IPs appear in what the model saw."""
    blob = "\n".join(context)
    return sum(blob.count(p) for p in people) + len(INTERNAL_IP.findall(blob))
