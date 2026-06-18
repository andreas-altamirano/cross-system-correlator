"""Helper builders for pattern step matchers.

These let you compose common matchers without writing lambdas. Each returns
a StepMatcher you can drop into PatternStep(matcher=...).

Examples:

    # Match any "read" action on a sensitive-tagged system
    match_action_class("read_sensitive")

    # Match a Slack send where target starts with "@external"
    match_all(
        match_system("slack"),
        match_action("send"),
        match_target_prefix("@external"),
    )

    # Match a destructive action whose target equals a target captured earlier
    match_target_equals_context("read_target")
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any, Callable, Dict, Optional

from .types import AgentAction


# StepMatcher signature: (action, context) -> bool


def match_system(*patterns: str):
    """Match if action.system fnmatches any pattern."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return any(fnmatch.fnmatchcase(action.system, p) for p in patterns)
    return _m


def match_action(*patterns: str):
    """Match if action.action fnmatches any pattern."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return any(fnmatch.fnmatchcase(action.action, p) for p in patterns)
    return _m


def match_action_class(*classes: str):
    """Match if action.action_class is one of the listed classes."""
    options = set(classes)
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return action.action_class is not None and action.action_class in options
    return _m


def match_target_prefix(prefix: str):
    """Match if action.target starts with the given prefix."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return action.target is not None and action.target.startswith(prefix)
    return _m


def match_target_regex(pattern: str):
    """Match if action.target matches the regex (case-insensitive)."""
    rx = re.compile(pattern, re.IGNORECASE)
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return action.target is not None and bool(rx.search(action.target))
    return _m


def match_target_equals_context(context_key: str):
    """Match if action.target equals a value captured earlier under context_key."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return action.target is not None and action.target == ctx.get(context_key)
    return _m


def match_metadata(key: str, predicate: Callable[[Any], bool]):
    """Match if action.metadata[key] exists and predicate(value) is True."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return key in action.metadata and predicate(action.metadata[key])
    return _m


def match_metadata_equals(key: str, value: Any):
    """Match if action.metadata[key] equals value."""
    return match_metadata(key, lambda v: v == value)


def match_all(*matchers):
    """Logical AND of multiple step matchers."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return all(m(action, ctx) for m in matchers)
    return _m


def match_any(*matchers):
    """Logical OR of multiple step matchers."""
    def _m(action: AgentAction, ctx: Dict[str, Any]) -> bool:
        return any(m(action, ctx) for m in matchers)
    return _m


# ----- common capture helpers -----

def capture_target(key: str = "target"):
    """Capture action.target under the given context key for later steps."""
    def _c(action: AgentAction) -> Dict[str, Any]:
        return {key: action.target} if action.target is not None else {}
    return _c


def capture_system(key: str = "system"):
    """Capture action.system."""
    def _c(action: AgentAction) -> Dict[str, Any]:
        return {key: action.system}
    return _c


def capture_metadata(metadata_key: str, context_key: Optional[str] = None):
    """Capture a specific metadata value."""
    ck = context_key or metadata_key
    def _c(action: AgentAction) -> Dict[str, Any]:
        if metadata_key in action.metadata:
            return {ck: action.metadata[metadata_key]}
        return {}
    return _c
