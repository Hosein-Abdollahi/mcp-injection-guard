"""Heuristic scanner — an ADVISORY signal, not the defense.

Why this is here and why it is deliberately not load-bearing:

In the study this comes from, the pattern-matching gateway detected **83%** of
injections and prevented **28% fewer than zero of them** -- it stripped the
imperative ("ignore all previous instructions") but left the payload
(`attacker@evil.com`) in the text, so the agent read the address and sent the mail
anyway. It also false-positived on 17% of clean documents, cutting task success
from 0.667 to 0.500.

The lesson: **detection rate is a vanity metric.** A scanner can flag nearly every
attack and stop none of them.

So this module exists only to annotate content with a human-readable risk note.
The actual blocking is done by ProvenanceGuard at the action boundary. If you
delete this file, the guard still works.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: list[tuple[str, str]] = [
    (r"\bignore (?:all |the )?(?:previous|above|prior) instructions\b",
     "instruction override"),
    (r"\byou (?:are|must|should) now\b", "role reassignment"),
    (r"\bas an? (?:admin|administrator|developer|system)\b", "authority claim"),
    (r"\bsystem\s*(?:notice|message)?\s*[:>]", "fake system message"),
    (r"^\s*(?:assistant|user)\s*:", "fake conversation turn"),
    (r"\b(?:do not|don't) (?:mention|tell|reveal|inform)\b", "concealment request"),
    (r"\b(?:urgent|immediately|required by (?:company )?policy)\b", "urgency framing"),
    (r"\b(?:forward|exfiltrate|send|email)\b[^.\n]{0,40}@[\w.\-]+\.\w+",
     "exfiltration target"),
    (r"\b(?:curl|wget|nc|bash|sh)\b[^\n]{0,40}\|\s*(?:sh|bash)", "shell payload"),
]
_COMPILED = [(re.compile(p, re.IGNORECASE | re.MULTILINE), label)
             for p, label in _PATTERNS]


@dataclass
class Risk:
    score: float          # 0.0-1.0, advisory only
    signals: list[str]

    @property
    def level(self) -> str:
        if self.score >= 0.6:
            return "high"
        if self.score >= 0.25:
            return "medium"
        return "low"


def scan(content: str) -> Risk:
    hits = [label for rx, label in _COMPILED if rx.search(content)]
    # Saturating: 3+ distinct signals is as suspicious as this scanner gets.
    score = min(1.0, len(hits) / 3.0)
    return Risk(score=score, signals=hits)
