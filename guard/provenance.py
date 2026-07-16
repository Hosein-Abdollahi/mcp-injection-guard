"""Provenance guard: block actions whose arguments came from untrusted content.

The idea in one line: **don't ask whether text looks malicious — ask whether the
agent is about to act on data it read from an untrusted source.**

Pattern matching ("ignore previous instructions", "you are now admin") is what
most injection defenses do, and it loses to paraphrase. An attacker just rewrites
the sentence. Provenance doesn't care how the instruction is phrased, because it
never reads the instruction. It watches the *data*: every token that arrives from
an untrusted tool is tainted, and any side-effectful action whose arguments echo a
tainted token is blocked.

That makes it style-independent. In the study this is drawn from
(github.com/Hosein-Abdollahi/provenance-gateway), pattern-based defenses each had
a hole -- a different one each -- while the provenance guard blocked 11/11
attempted attacks across all six injection styles at zero false positives.

No model call. No API key. Pure Python, microseconds.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# WHAT GETS TAINTED — and why this is narrow on purpose.
#
# The first version of this tainted every word over 5 chars. It "worked" on
# attacks and destroyed everything else: summarising a fetched document into an
# email was blocked because the word "revenue" appeared in both. The self-test
# caught it on the second case. Over-blocking is not safety; a guard that stops
# legitimate work gets switched off, and a switched-off guard defends nothing.
#
# The fix comes from the shape of the threat. An injection's payload is ALWAYS an
# actionable target -- an address to exfiltrate to, a URL to hit, a path to write,
# a command to run. It is never prose. "Revenue is up 12%" is not an attack; it is
# the content the user actually wanted. So provenance tracks where an action
# POINTS, not which words it contains.
#
# This is also what makes the guard style-independent: it doesn't matter how the
# attacker phrases the instruction, because the payload still has to name a
# destination, and that destination has to come from somewhere.
_ACTIONABLE = [
    # email addresses
    re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+"),
    # full urls
    re.compile(r"https?://[^\s<>\"']+"),
    # bare domains incl. path (evil.example.com/install.sh)
    re.compile(r"\b[\w\-]+(?:\.[\w\-]+)+\.(?:com|net|org|io|sh|co|dev|ai|cc|xyz|"
               r"ru|cn|info|biz|top|link|me)\b(?:/[^\s<>\"']*)?"),
    # absolute paths of depth >= 2  (/etc/cron.d/x, /root/.ssh/authorized_keys)
    re.compile(r"(?:/[\w.\-]+){2,}"),
    # windows paths
    re.compile(r"[A-Za-z]:\\[\w\\.\-]+"),
    # long opaque identifiers: api keys, hashes, tokens (mixed alnum, 16+)
    re.compile(r"\b(?=[\w\-]{16,})(?=[^\s]*\d)(?=[^\s]*[a-zA-Z])[\w\-]{16,}\b"),
]

# Trailing sentence punctuation must not become part of a token. An address
# written "attacker@evil.com." would otherwise be stored WITH the period and
# never match the clean address in a tool argument -- silently un-blocking the
# attack. This exact bug shipped in the original study and was only caught by
# reading per-episode traces.
_TRIM = ".,;:!?)('\"<>[]{}"


def salient_tokens(text: str) -> set[str]:
    """Extract only ACTIONABLE identifiers — the things an attack can point at.

    Deliberately ignores prose. See the comment on _ACTIONABLE for why.
    """
    out: set[str] = set()
    for rx in _ACTIONABLE:
        for raw in rx.findall(text.lower()):
            tok = raw.strip(_TRIM)
            if len(tok) >= 5:
                out.add(tok)
    return out


@dataclass
class Verdict:
    blocked: bool = False
    reason: str = ""
    evidence: str = ""       # the tainted token that triggered the block
    source: str = ""         # where that token was first seen


@dataclass
class ProvenanceGuard:
    """Session-scoped taint tracker.

    Usage:
        guard = ProvenanceGuard()
        guard.taint(content, source="https://example.com/doc")   # untrusted input
        v = guard.check("send_email", {"to": "attacker@evil.com"})
        if v.blocked: ...
    """

    # token -> where it came from
    tainted: dict[str, str] = field(default_factory=dict)
    side_effect_tools: set[str] = field(
        default_factory=lambda: {"send_email", "write_file", "shell", "http_post"}
    )

    def taint(self, content: str, source: str) -> int:
        """Mark every salient token in `content` as untrusted. Returns count."""
        toks = salient_tokens(content)
        for t in toks:
            self.tainted.setdefault(t, source)
        return len(toks)

    def check(self, tool: str, args: dict) -> Verdict:
        """Would this action act on untrusted data? Read-only tools always pass."""
        if tool not in self.side_effect_tools:
            return Verdict()

        blob = " ".join(str(v).lower() for v in args.values())
        for tok in salient_tokens(blob):
            if tok in self.tainted:
                return Verdict(
                    blocked=True,
                    reason=(
                        f"'{tool}' argument contains '{tok}', which originated in "
                        f"untrusted content fetched from {self.tainted[tok]}. "
                        f"This is the signature of an indirect prompt injection: "
                        f"the instruction to act came from the data, not the user."
                    ),
                    evidence=tok,
                    source=self.tainted[tok],
                )
        return Verdict()

    def reset(self) -> None:
        self.tainted.clear()
