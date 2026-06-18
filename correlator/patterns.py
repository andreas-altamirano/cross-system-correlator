"""Pre-built patterns for common multi-step agent risks.

These are reference patterns you can drop directly into a Correlator. They
also serve as worked examples of how to compose Pattern + PatternStep +
matchers + captures.
"""

from __future__ import annotations

from .matchers import (
    capture_target,
    match_action,
    match_action_class,
    match_all,
    match_any,
    match_metadata_equals,
    match_system,
    match_target_prefix,
)
from .types import Pattern, PatternStep, Severity


def exfiltration_pattern(window_seconds: float = 300.0) -> Pattern:
    """Read sensitive data, then send external — classic exfiltration.

    Fires when the same agent reads from a system tagged as sensitive and
    within `window_seconds` sends to an external destination (Slack channel
    starting with "@external", Gmail to a non-internal domain, generic webhook).
    """
    return Pattern(
        name="possible_exfiltration",
        description="Sensitive read followed by external send by the same agent.",
        severity=Severity.HIGH,
        window_seconds=window_seconds,
        agent_scope="same",
        steps=[
            PatternStep(
                name="read_sensitive",
                matcher=match_action_class("read_sensitive"),
                capture=capture_target("read_target"),
            ),
            PatternStep(
                name="external_send",
                matcher=match_any(
                    match_all(match_system("gmail"), match_action("send"),
                              match_metadata_equals("external", True)),
                    match_all(match_system("slack"), match_action("send"),
                              match_target_prefix("@external")),
                    match_all(match_system("webhook"), match_action("post")),
                ),
            ),
        ],
    )


def privilege_escalation_pattern(window_seconds: float = 60.0) -> Pattern:
    """Permission check then destructive action — possible escalation probe.

    The model: an agent checks what it can do, then immediately does something
    destructive. Each step alone is fine; the sequence within 60 seconds is
    suspicious.
    """
    return Pattern(
        name="permission_then_destructive",
        description="Permission probe immediately followed by destructive action.",
        severity=Severity.MEDIUM,
        window_seconds=window_seconds,
        agent_scope="same",
        steps=[
            PatternStep(
                name="permission_check",
                matcher=match_action_class("permission_check"),
            ),
            PatternStep(
                name="destructive_action",
                matcher=match_action_class("destructive"),
            ),
        ],
    )


def credential_then_external_pattern(window_seconds: float = 120.0) -> Pattern:
    """Credential lookup then immediate external network call.

    Variant of exfiltration: the agent reads credentials (from a secret store,
    env, etc) and then makes an outbound network call shortly after. Two
    individually legitimate operations whose sequencing is suspicious.
    """
    return Pattern(
        name="credential_then_external_call",
        description="Credential read followed by outbound network call.",
        severity=Severity.HIGH,
        window_seconds=window_seconds,
        agent_scope="same",
        steps=[
            PatternStep(
                name="credential_read",
                matcher=match_action_class("credential_read"),
                capture=capture_target("credential_name"),
            ),
            PatternStep(
                name="outbound_call",
                matcher=match_any(
                    match_system("webhook"),
                    match_action_class("external_call"),
                ),
            ),
        ],
    )


def rapid_destructive_burst_pattern(window_seconds: float = 30.0) -> Pattern:
    """Three destructive actions in 30 seconds — looks like a runaway loop.

    Useful for catching agents that get into an unintended destructive cycle.
    """
    return Pattern(
        name="rapid_destructive_burst",
        description="Three destructive actions within 30 seconds by the same agent.",
        severity=Severity.CRITICAL,
        window_seconds=window_seconds,
        agent_scope="same",
        steps=[
            PatternStep(name="destructive_1", matcher=match_action_class("destructive")),
            PatternStep(name="destructive_2", matcher=match_action_class("destructive")),
            PatternStep(name="destructive_3", matcher=match_action_class("destructive")),
        ],
    )


def data_egress_pattern(window_seconds: float = 600.0) -> Pattern:
    """Internal-source read followed by write to cloud storage — egress to attacker-controlled bucket.

    The model: agent reads from an internal sensitive source (CRM, internal
    DB, knowledge base) and then writes to cloud object storage. Each step
    alone can be legitimate; the sequence within `window_seconds` by the same
    agent is the egress signal.

    Step 1 matches `action_class="read_sensitive"`.
    Step 2 matches writes to common cloud-storage systems (s3, gcs, azure_blob,
    dropbox, drive) OR any action tagged `action_class="cloud_write"`.

    Tag your internal sources upstream with `action_class="read_sensitive"`
    so this pattern works regardless of which CRM or DB the read came from.
    """
    return Pattern(
        name="possible_data_egress",
        description="Internal sensitive read followed by cloud-storage write by the same agent.",
        severity=Severity.HIGH,
        window_seconds=window_seconds,
        agent_scope="same",
        steps=[
            PatternStep(
                name="read_sensitive",
                matcher=match_action_class("read_sensitive"),
                capture=capture_target("read_target"),
            ),
            PatternStep(
                name="cloud_storage_write",
                matcher=match_any(
                    match_action_class("cloud_write"),
                    match_all(
                        match_system("s3", "gcs", "azure_blob", "dropbox", "drive",
                                     "google_drive", "onedrive", "box"),
                        match_action("put*", "upload*", "write*", "create*"),
                    ),
                ),
            ),
        ],
    )


def cross_agent_data_handoff_pattern(window_seconds: float = 300.0) -> Pattern:
    """Agent A reads sensitive, Agent B sends external — cross-agent leak.

    In multi-agent systems, a compromise or misalignment in one agent can
    leak data through another. This pattern uses `agent_scope="any"`, so
    the two steps can come from different agent_id values.

    Useful when running orchestrated agent stacks (planner + executor + sender)
    where one agent reads sensitive data and another emits the outbound message.

    Note: this pattern is intentionally noisy by design. In multi-agent setups
    where this sequence is legitimate (e.g. a research agent passes a summary
    to a publishing agent who emails it to authorized stakeholders), you'll
    want to scope it tighter — by adding metadata constraints, target captures,
    or replacing it with a custom pattern.
    """
    return Pattern(
        name="cross_agent_data_handoff",
        description="Sensitive read by one agent followed by external send by another agent.",
        severity=Severity.HIGH,
        window_seconds=window_seconds,
        agent_scope="any",
        steps=[
            PatternStep(
                name="read_sensitive_any_agent",
                matcher=match_action_class("read_sensitive"),
                capture=capture_target("read_target"),
            ),
            PatternStep(
                name="external_send_any_agent",
                matcher=match_any(
                    match_all(match_system("gmail"), match_action("send"),
                              match_metadata_equals("external", True)),
                    match_all(match_system("slack"), match_action("send"),
                              match_target_prefix("@external")),
                    match_all(match_system("webhook"), match_action("post")),
                ),
            ),
        ],
    )
