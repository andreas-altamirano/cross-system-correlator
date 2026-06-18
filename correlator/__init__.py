"""cross-system-correlator — streaming pattern detection for AI agent actions.

Watches a stream of agent actions across systems and surfaces multi-step
patterns that single-action authorizers cannot catch.

Each individual action might look fine in isolation. The correlator looks at
sequences over time: read sensitive data, then send external. Permission
check, then destructive action. Credential read, then outbound network call.

Quick start:

    from correlator import (
        Correlator, AgentAction, exfiltration_pattern,
    )

    correlator = Correlator(patterns=[exfiltration_pattern()])
    correlator.on_match(lambda m: print(f"ALERT [{m.severity.value}]: {m.pattern_name}"))

    correlator.observe(AgentAction(
        agent_id="research-agent",
        system="notion",
        action="read_page",
        action_class="read_sensitive",
        target="page_12345",
    ))
    correlator.observe(AgentAction(
        agent_id="research-agent",
        system="gmail",
        action="send",
        target="lawyer@external.com",
        metadata={"external": True},
    ))
    # → ALERT [high]: possible_exfiltration

Patterns are deterministic and run in O(active partial matches) per action.
See examples/ for a runnable simulation.
"""

from .engine import Correlator, MatchHandler
from .matchers import (
    capture_metadata,
    capture_system,
    capture_target,
    match_action,
    match_action_class,
    match_all,
    match_any,
    match_metadata,
    match_metadata_equals,
    match_system,
    match_target_equals_context,
    match_target_prefix,
    match_target_regex,
)
from .patterns import (
    credential_then_external_pattern,
    cross_agent_data_handoff_pattern,
    data_egress_pattern,
    exfiltration_pattern,
    privilege_escalation_pattern,
    rapid_destructive_burst_pattern,
)
from .types import AgentAction, Pattern, PatternMatch, PatternStep, Severity

__version__ = "0.1.0"

__all__ = [
    # Core
    "Correlator",
    "MatchHandler",
    "AgentAction",
    "Pattern",
    "PatternStep",
    "PatternMatch",
    "Severity",
    # Matchers
    "match_system",
    "match_action",
    "match_action_class",
    "match_target_prefix",
    "match_target_regex",
    "match_target_equals_context",
    "match_metadata",
    "match_metadata_equals",
    "match_all",
    "match_any",
    # Captures
    "capture_target",
    "capture_system",
    "capture_metadata",
    # Pre-built patterns
    "exfiltration_pattern",
    "privilege_escalation_pattern",
    "credential_then_external_pattern",
    "rapid_destructive_burst_pattern",
    "data_egress_pattern",
    "cross_agent_data_handoff_pattern",
]
