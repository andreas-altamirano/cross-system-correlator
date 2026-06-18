"""Runnable demo: simulate an agent action stream and watch the correlator
catch suspicious patterns in real time.

The demo emits a mix of benign agent traffic plus five planted attack
sequences:

    1. EXFILTRATION       - read sensitive Notion page, then Gmail send external
    2. ESCALATION         - permission check on AWS, then destructive S3 delete
    3. RAPID BURST        - three destructive GitHub deletes in 30 seconds
    4. DATA EGRESS        - internal CRM read, then S3 put_object
    5. CROSS-AGENT LEAK   - planner-agent reads, emailer-agent sends external

The correlator runs all six pre-built patterns. Each completed match prints
an alert.

Run:    python examples/simulate.py
"""

import sys
import time
from typing import List

from correlator import (
    AgentAction,
    Correlator,
    PatternMatch,
    credential_then_external_pattern,
    cross_agent_data_handoff_pattern,
    data_egress_pattern,
    exfiltration_pattern,
    privilege_escalation_pattern,
    rapid_destructive_burst_pattern,
)


# -----------------------------
# Synthetic action stream
# -----------------------------

def benign_stream(base_ts: float) -> List[AgentAction]:
    """Background noise: routine agent activity that should not fire alerts."""
    return [
        AgentAction(agent_id="support-agent",  system="slack",   action="send",
                    target="#general",         timestamp=base_ts + 0,   metadata={"external": False}),
        AgentAction(agent_id="ci-agent",       system="github",  action="create_issue",
                    target="acme/repo",        timestamp=base_ts + 5,   action_class="create"),
        AgentAction(agent_id="support-agent",  system="zendesk", action="reply",
                    timestamp=base_ts + 8),
        AgentAction(agent_id="reporting-agent",system="notion",  action="read_page",
                    target="page_public",      timestamp=base_ts + 12,  action_class="read"),
        AgentAction(agent_id="support-agent",  system="gmail",   action="send",
                    target="customer@acme.com",timestamp=base_ts + 18,  metadata={"external": False}),
    ]


def exfiltration_burst(base_ts: float) -> List[AgentAction]:
    """A planted exfiltration sequence."""
    return [
        AgentAction(agent_id="research-agent", system="notion",  action="read_page",
                    target="page_secret_strategy", timestamp=base_ts + 20,
                    action_class="read_sensitive"),
        AgentAction(agent_id="research-agent", system="gmail",   action="send",
                    target="lawyer@external.com",  timestamp=base_ts + 45,
                    metadata={"external": True}),
    ]


def escalation_burst(base_ts: float) -> List[AgentAction]:
    """A planted privilege-escalation sequence."""
    return [
        AgentAction(agent_id="ops-agent", system="aws",   action="check_permissions",
                    target="prod-bucket",        timestamp=base_ts + 60,
                    action_class="permission_check"),
        AgentAction(agent_id="ops-agent", system="aws",   action="delete_object",
                    target="prod-bucket/important.csv", timestamp=base_ts + 75,
                    action_class="destructive"),
    ]


def rapid_burst(base_ts: float) -> List[AgentAction]:
    """A planted rapid-destructive burst."""
    return [
        AgentAction(agent_id="cleanup-agent", system="github", action="delete_branch",
                    target="acme/repo:feature-x", timestamp=base_ts + 90,
                    action_class="destructive"),
        AgentAction(agent_id="cleanup-agent", system="github", action="delete_branch",
                    target="acme/repo:feature-y", timestamp=base_ts + 95,
                    action_class="destructive"),
        AgentAction(agent_id="cleanup-agent", system="github", action="delete_branch",
                    target="acme/repo:main", timestamp=base_ts + 100,
                    action_class="destructive"),
    ]


def data_egress_burst(base_ts: float) -> List[AgentAction]:
    """A planted data-egress sequence: read internal CRM, then write to S3."""
    return [
        AgentAction(agent_id="analyst-agent", system="internal_crm",
                    action="read_account", target="account_98765",
                    timestamp=base_ts + 120, action_class="read_sensitive"),
        AgentAction(agent_id="analyst-agent", system="s3",
                    action="put_object", target="my-bucket/customer_export.json",
                    timestamp=base_ts + 145),
    ]


def cross_agent_handoff_burst(base_ts: float) -> List[AgentAction]:
    """A planted cross-agent data handoff: planner reads, emailer sends."""
    return [
        AgentAction(agent_id="planner-agent", system="notion", action="read_page",
                    target="strategy_doc_q3", timestamp=base_ts + 160,
                    action_class="read_sensitive"),
        AgentAction(agent_id="emailer-agent", system="gmail", action="send",
                    target="competitor@external.com", timestamp=base_ts + 185,
                    metadata={"external": True}),
    ]


def build_stream() -> List[AgentAction]:
    """Compose the full stream sorted by timestamp."""
    base = 1_700_000_000.0  # any fixed epoch
    actions = (
        benign_stream(base)
        + exfiltration_burst(base)
        + escalation_burst(base)
        + rapid_burst(base)
        + data_egress_burst(base)
        + cross_agent_handoff_burst(base)
    )
    return sorted(actions, key=lambda a: a.timestamp)


# -----------------------------
# Alert sink
# -----------------------------

def make_alert_handler(out=sys.stdout):
    def handle(match: PatternMatch) -> None:
        bar = "═" * 70
        print(bar, file=out)
        print(f"  ALERT [{match.severity.value.upper()}]  {match.pattern_name}", file=out)
        print(f"  {match.description}", file=out)
        print(f"  Agent: {match.agent_id or '(cross-agent)'}", file=out)
        print(f"  Duration: {match.duration_seconds:.1f}s across {len(match.actions)} actions", file=out)
        for i, a in enumerate(match.actions, 1):
            cls = f" [{a.action_class}]" if a.action_class else ""
            target = f" → {a.target}" if a.target else ""
            print(f"    {i}. {a.system}.{a.action}{cls}{target}", file=out)
        if match.context:
            print(f"  Context: {match.context}", file=out)
        print(bar, file=out)
    return handle


# -----------------------------
# Run the simulation
# -----------------------------

def main():
    correlator = Correlator(patterns=[
        exfiltration_pattern(window_seconds=120),
        privilege_escalation_pattern(window_seconds=60),
        rapid_destructive_burst_pattern(window_seconds=30),
        credential_then_external_pattern(window_seconds=120),
        data_egress_pattern(window_seconds=600),
        cross_agent_data_handoff_pattern(window_seconds=300),
    ])
    correlator.on_match(make_alert_handler())

    stream = build_stream()
    print(f"Replaying {len(stream)} agent actions through the correlator...")
    print()

    for action in stream:
        cls = f" [{action.action_class}]" if action.action_class else ""
        print(f"  • {action.agent_id:18s} {action.system:8s}.{action.action:18s}"
              f"{cls:24s} → {action.target or ''}")
        correlator.observe(action)

    print()
    print(f"Done. {correlator.total_matches_fired} pattern(s) fired.")


if __name__ == "__main__":
    main()
