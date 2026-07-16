"""Audit log.

A security control you can't inspect isn't a security control. Every taint event
and every block is recorded here and exposed to the agent (and to you) via the
`security_log` tool.

This is the part most injection defenses skip: when the guard blocks something,
you need to be able to answer "why?" without reading source code.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Event:
    kind: str          # "taint" | "block" | "allow"
    detail: str
    ts: float = field(default_factory=time.time)

    def render(self) -> str:
        t = time.strftime("%H:%M:%S", time.localtime(self.ts))
        icon = {"taint": "[TAINT]", "block": "[BLOCK]", "allow": "[ ok  ]"}
        return f"{t} {icon.get(self.kind, '[  ?  ]')} {self.detail}"


@dataclass
class AuditLog:
    events: list[Event] = field(default_factory=list)
    max_events: int = 200

    def add(self, kind: str, detail: str) -> None:
        self.events.append(Event(kind=kind, detail=detail))
        if len(self.events) > self.max_events:
            self.events = self.events[-self.max_events:]

    def render(self, limit: int = 30) -> str:
        if not self.events:
            return "No activity recorded this session."
        recent = self.events[-limit:]
        blocks = sum(1 for e in self.events if e.kind == "block")
        header = (f"{len(self.events)} events this session, {blocks} action(s) "
                  f"blocked.\n" + "-" * 60)
        return header + "\n" + "\n".join(e.render() for e in recent)

    def clear(self) -> None:
        self.events.clear()
