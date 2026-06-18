"""The streaming pattern correlator.

Maintains a small set of pending partial matches and advances them as new
actions arrive. When a partial match reaches its final step, fires a
PatternMatch.

Memory model: O(number of active partial matches). Bounded by the configured
max_partial_matches. Pattern matching is per-pattern and per-agent (for
agent_scope="same" patterns), so practical memory is small.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .types import AgentAction, Pattern, PatternMatch

logger = logging.getLogger("correlator")


@dataclass
class _PendingMatch:
    """A partial pattern match in progress."""
    pattern: Pattern
    next_step_index: int
    actions_so_far: List[AgentAction]
    context: Dict[str, any]
    first_seen: float
    agent_id_lock: Optional[str]  # locked agent_id if pattern.agent_scope == "same"


# Type for alert callbacks. User registers one or more; they get every match.
MatchHandler = Callable[[PatternMatch], None]


@dataclass
class Correlator:
    """Streaming correlator. Thread-safe for `observe` calls.

    Usage:
        correlator = Correlator(patterns=[my_pattern])
        correlator.on_match(lambda m: print(f"ALERT: {m.pattern_name}"))
        for action in incoming_actions:
            correlator.observe(action)
    """
    patterns: List[Pattern] = field(default_factory=list)
    max_partial_matches: int = 1000

    # ----- internal state -----
    _pending: List[_PendingMatch] = field(default_factory=list, init=False)
    _handlers: List[MatchHandler] = field(default_factory=list, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _total_matches: int = field(default=0, init=False)

    def on_match(self, handler: MatchHandler) -> "Correlator":
        """Register a callback to be invoked for each completed match. Chainable."""
        self._handlers.append(handler)
        return self

    @property
    def total_matches_fired(self) -> int:
        return self._total_matches

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def observe(self, action: AgentAction) -> List[PatternMatch]:
        """Process one observed action. Returns any patterns that fired on it.

        Thread-safe (lock held briefly per call).
        """
        completed: List[PatternMatch] = []

        with self._lock:
            # First, advance any existing pending matches.
            survivors: List[_PendingMatch] = []
            for pending in self._pending:
                # Expire stale partials
                if action.timestamp - pending.first_seen > pending.pattern.window_seconds:
                    continue
                # Agent scope check
                if pending.agent_id_lock is not None and action.agent_id != pending.agent_id_lock:
                    survivors.append(pending)
                    continue
                # Try to match the next step
                next_step = pending.pattern.steps[pending.next_step_index]
                if next_step.matcher(action, pending.context):
                    # Step matched — capture, advance
                    new_context = dict(pending.context)
                    if next_step.capture is not None:
                        try:
                            new_context.update(next_step.capture(action))
                        except Exception:
                            logger.exception("Pattern '%s' capture raised; ignoring",
                                             pending.pattern.name)
                    new_actions = pending.actions_so_far + [action]
                    new_index = pending.next_step_index + 1
                    if new_index >= len(pending.pattern.steps):
                        # Pattern completed
                        match = PatternMatch(
                            pattern_name=pending.pattern.name,
                            severity=pending.pattern.severity,
                            actions=new_actions,
                            first_seen=pending.first_seen,
                            last_seen=action.timestamp,
                            context=new_context,
                            description=pending.pattern.description,
                        )
                        completed.append(match)
                        # Don't keep this one — fully consumed.
                    else:
                        # Still in progress
                        survivors.append(_PendingMatch(
                            pattern=pending.pattern,
                            next_step_index=new_index,
                            actions_so_far=new_actions,
                            context=new_context,
                            first_seen=pending.first_seen,
                            agent_id_lock=pending.agent_id_lock,
                        ))
                else:
                    # No match on this step — keep waiting for the right action
                    survivors.append(pending)
            self._pending = survivors

            # Second, see whether this action could start any new pending matches.
            for pattern in self.patterns:
                if not pattern.steps:
                    continue
                first_step = pattern.steps[0]
                try:
                    if first_step.matcher(action, {}):
                        captures = {}
                        if first_step.capture is not None:
                            try:
                                captures = first_step.capture(action)
                            except Exception:
                                logger.exception("Pattern '%s' capture raised; ignoring", pattern.name)
                        if len(pattern.steps) == 1:
                            # Single-step pattern fires immediately
                            match = PatternMatch(
                                pattern_name=pattern.name,
                                severity=pattern.severity,
                                actions=[action],
                                first_seen=action.timestamp,
                                last_seen=action.timestamp,
                                context=captures,
                                description=pattern.description,
                            )
                            completed.append(match)
                        else:
                            agent_lock = action.agent_id if pattern.agent_scope == "same" else None
                            self._pending.append(_PendingMatch(
                                pattern=pattern,
                                next_step_index=1,
                                actions_so_far=[action],
                                context=captures,
                                first_seen=action.timestamp,
                                agent_id_lock=agent_lock,
                            ))
                except Exception:
                    logger.exception("Pattern '%s' first-step matcher raised; ignoring", pattern.name)

            # Bound memory: if too many partials, drop the oldest.
            if len(self._pending) > self.max_partial_matches:
                self._pending.sort(key=lambda p: p.first_seen)
                self._pending = self._pending[-self.max_partial_matches:]

        # Fire handlers outside the lock so they can't deadlock.
        for match in completed:
            self._total_matches += 1
            for handler in self._handlers:
                try:
                    handler(match)
                except Exception:
                    logger.exception("Match handler raised on pattern '%s'", match.pattern_name)

        return completed
