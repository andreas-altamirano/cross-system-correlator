"""Core types for the cross-system correlator.

An AgentAction is a single thing an agent did, observed by the correlator
in real time. A Pattern is a declarative description of a multi-step
sequence to watch for. A PatternMatch is what fires when a sequence completes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class Severity(str, Enum):
    """Alert severity for a pattern match."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class AgentAction:
    """A single observed agent action.

    Fields:
        agent_id: identifier of the agent or principal performing the action.
        system: target system (e.g. "notion", "gmail", "github", "s3").
        action: what was done (e.g. "read", "send", "delete", "permission_check").
        action_class: optional high-level category that pattern steps can match
                     against. Useful for patterns that work across system types
                     (e.g. action_class="read_sensitive" matches reads of any
                     system flagged as sensitive). If absent the engine falls
                     back to matching on system + action.
        target: optional target identifier (resource id, recipient, etc).
        metadata: arbitrary additional fields the pattern may filter on.
        timestamp: unix epoch seconds (float). Defaults to time.time().
    """
    agent_id: str
    system: str
    action: str
    action_class: Optional[str] = None
    target: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


# Step matcher: returns True if an action matches this step of a pattern.
# Receives the full AgentAction and a context dict carrying any captures from
# earlier steps in the same pending match.
StepMatcher = Callable[[AgentAction, Dict[str, Any]], bool]


@dataclass
class PatternStep:
    """One step in a pattern sequence.

    Fields:
        name: short identifier for this step (used in match output).
        matcher: callable taking (action, context) returning True if it matches.
        capture: optional callable taking the matched action and returning a
                dict of values to merge into the pattern context for later steps
                (e.g. capture the target so a later step can check it matches).
    """
    name: str
    matcher: StepMatcher
    capture: Optional[Callable[[AgentAction], Dict[str, Any]]] = None


@dataclass
class Pattern:
    """A pattern to watch for in the action stream.

    Fields:
        name: unique identifier for the pattern.
        steps: ordered list of PatternStep. The engine fires a match when all
              steps are seen in order within window_seconds.
        window_seconds: maximum time between first and last step. Older partial
                       matches are dropped.
        agent_scope: "same" means all steps must come from the same agent_id.
                    "any" means cross-agent sequences also count.
        severity: severity of the match alert.
        description: human-readable explanation.
    """
    name: str
    steps: List[PatternStep]
    window_seconds: float = 300.0
    agent_scope: str = "same"  # "same" | "any"
    severity: Severity = Severity.MEDIUM
    description: str = ""


@dataclass
class PatternMatch:
    """A completed pattern match — what alerts to.

    Fields:
        pattern_name: the Pattern.name that matched.
        severity: severity carried over from the Pattern.
        actions: the AgentActions that made up the match, in order.
        first_seen: timestamp of the first action in the sequence.
        last_seen: timestamp of the last action in the sequence.
        context: any captures accumulated during matching.
        description: explanation from the Pattern.
    """
    pattern_name: str
    severity: Severity
    actions: List[AgentAction]
    first_seen: float
    last_seen: float
    context: Dict[str, Any] = field(default_factory=dict)
    description: str = ""

    @property
    def duration_seconds(self) -> float:
        return self.last_seen - self.first_seen

    @property
    def agent_id(self) -> Optional[str]:
        """If all actions came from the same agent, return its id; else None."""
        ids = {a.agent_id for a in self.actions}
        return next(iter(ids)) if len(ids) == 1 else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_name": self.pattern_name,
            "severity": self.severity.value,
            "description": self.description,
            "agent_id": self.agent_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
            "actions": [
                {
                    "agent_id": a.agent_id,
                    "system": a.system,
                    "action": a.action,
                    "action_class": a.action_class,
                    "target": a.target,
                    "timestamp": a.timestamp,
                }
                for a in self.actions
            ],
            "context": self.context,
        }
