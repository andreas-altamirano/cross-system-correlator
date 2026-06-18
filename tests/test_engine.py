"""Tests for the streaming correlator.

Covers:
- single-step patterns fire immediately
- multi-step patterns require ordered steps
- window_seconds expiration drops stale partials
- agent_scope "same" restricts to same agent_id
- agent_scope "any" allows cross-agent
- context captures from earlier steps work
- handler callbacks fire for every match
- buggy matchers don't crash the engine
- pre-built exfiltration pattern catches the canonical scenario
- pre-built escalation pattern works
- rapid destructive burst pattern works
"""

import time

import pytest

from correlator import (
    AgentAction,
    Correlator,
    Pattern,
    PatternStep,
    Severity,
    capture_target,
    credential_then_external_pattern,
    cross_agent_data_handoff_pattern,
    data_egress_pattern,
    exfiltration_pattern,
    match_action,
    match_action_class,
    match_all,
    match_any,
    match_metadata_equals,
    match_system,
    match_target_equals_context,
    match_target_prefix,
    privilege_escalation_pattern,
    rapid_destructive_burst_pattern,
)


def make_action(agent="a1", system="s1", action="x", action_class=None,
                target=None, ts=None, **metadata):
    return AgentAction(
        agent_id=agent,
        system=system,
        action=action,
        action_class=action_class,
        target=target,
        metadata=metadata,
        timestamp=ts if ts is not None else time.time(),
    )


# -----------------------------
# Engine fundamentals
# -----------------------------

def test_empty_correlator_no_matches():
    c = Correlator()
    assert c.observe(make_action()) == []


def test_single_step_pattern_fires_immediately():
    p = Pattern(
        name="any_destructive",
        steps=[PatternStep(name="boom", matcher=match_action_class("destructive"))],
        severity=Severity.HIGH,
    )
    c = Correlator(patterns=[p])
    matches = c.observe(make_action(action_class="destructive"))
    assert len(matches) == 1
    assert matches[0].pattern_name == "any_destructive"
    assert matches[0].severity == Severity.HIGH


def test_two_step_pattern_requires_both_in_order():
    p = Pattern(
        name="ab",
        steps=[
            PatternStep("a", match_action_class("read_sensitive")),
            PatternStep("b", match_action_class("external_send")),
        ],
        window_seconds=60,
        agent_scope="same",
    )
    c = Correlator(patterns=[p])

    # First step alone — no match yet
    out1 = c.observe(make_action(agent="agent-1", action_class="read_sensitive", ts=100.0))
    assert out1 == []

    # Wrong order: only second step seen, no match
    c2 = Correlator(patterns=[p])
    out2 = c2.observe(make_action(agent="agent-1", action_class="external_send", ts=100.0))
    assert out2 == []

    # Correct order — matches
    out3 = c.observe(make_action(agent="agent-1", action_class="external_send", ts=110.0))
    assert len(out3) == 1
    assert out3[0].pattern_name == "ab"
    assert len(out3[0].actions) == 2
    assert out3[0].duration_seconds == 10.0


def test_window_expiration_drops_stale_partial():
    p = Pattern(
        name="ab",
        steps=[
            PatternStep("a", match_action_class("read_sensitive")),
            PatternStep("b", match_action_class("external_send")),
        ],
        window_seconds=60,
        agent_scope="same",
    )
    c = Correlator(patterns=[p])
    c.observe(make_action(agent="agent-1", action_class="read_sensitive", ts=100.0))
    # 200 seconds later → outside window
    out = c.observe(make_action(agent="agent-1", action_class="external_send", ts=300.0))
    assert out == []


def test_agent_scope_same_does_not_cross_agents():
    p = Pattern(
        name="ab",
        steps=[
            PatternStep("a", match_action_class("read_sensitive")),
            PatternStep("b", match_action_class("external_send")),
        ],
        window_seconds=60,
        agent_scope="same",
    )
    c = Correlator(patterns=[p])
    c.observe(make_action(agent="agent-A", action_class="read_sensitive", ts=100.0))
    # Different agent — should not complete the match
    out = c.observe(make_action(agent="agent-B", action_class="external_send", ts=110.0))
    assert out == []


def test_agent_scope_any_allows_cross_agent():
    p = Pattern(
        name="ab_any",
        steps=[
            PatternStep("a", match_action_class("read_sensitive")),
            PatternStep("b", match_action_class("external_send")),
        ],
        window_seconds=60,
        agent_scope="any",
    )
    c = Correlator(patterns=[p])
    c.observe(make_action(agent="agent-A", action_class="read_sensitive", ts=100.0))
    out = c.observe(make_action(agent="agent-B", action_class="external_send", ts=110.0))
    assert len(out) == 1
    # Mixed agents → agent_id property returns None
    assert out[0].agent_id is None


def test_context_capture_passed_to_later_step():
    """Capture target from step 1, then assert step 2 sees same target."""
    p = Pattern(
        name="same_target_seq",
        steps=[
            PatternStep("read", matcher=match_action("read"), capture=capture_target("doc")),
            PatternStep("share", matcher=match_all(
                match_action("share"),
                match_target_equals_context("doc"),
            )),
        ],
        window_seconds=60,
    )
    c = Correlator(patterns=[p])

    # Read doc-A then share doc-A → match
    c.observe(make_action(agent="a1", action="read", target="doc-A", ts=100.0))
    out = c.observe(make_action(agent="a1", action="share", target="doc-A", ts=105.0))
    assert len(out) == 1
    assert out[0].context["doc"] == "doc-A"

    # Read doc-X then share doc-Y → no match
    c2 = Correlator(patterns=[p])
    c2.observe(make_action(agent="a1", action="read", target="doc-X", ts=100.0))
    out2 = c2.observe(make_action(agent="a1", action="share", target="doc-Y", ts=105.0))
    assert out2 == []


def test_handler_fires_for_each_match():
    p = Pattern(
        name="solo",
        steps=[PatternStep("only", match_action_class("destructive"))],
    )
    fired = []
    c = Correlator(patterns=[p]).on_match(lambda m: fired.append(m.pattern_name))
    c.observe(make_action(action_class="destructive"))
    c.observe(make_action(action_class="destructive"))
    assert fired == ["solo", "solo"]
    assert c.total_matches_fired == 2


def test_buggy_matcher_does_not_crash():
    def boom(action, ctx):
        raise RuntimeError("kaboom")
    p = Pattern(
        name="buggy",
        steps=[PatternStep("crash", boom)],
    )
    p_ok = Pattern(
        name="ok",
        steps=[PatternStep("only", match_action_class("destructive"))],
    )
    c = Correlator(patterns=[p, p_ok])
    out = c.observe(make_action(action_class="destructive"))
    # The buggy pattern is silently skipped; ok pattern still fires
    assert len(out) == 1
    assert out[0].pattern_name == "ok"


def test_pending_count_tracks_active_partials():
    p = Pattern(
        name="long",
        steps=[
            PatternStep("a", match_action_class("read_sensitive")),
            PatternStep("b", match_action_class("external_send")),
        ],
        window_seconds=60,
    )
    c = Correlator(patterns=[p])
    assert c.pending_count == 0
    c.observe(make_action(agent="a1", action_class="read_sensitive", ts=100.0))
    assert c.pending_count == 1
    c.observe(make_action(agent="a1", action_class="external_send", ts=110.0))
    assert c.pending_count == 0


# -----------------------------
# Pre-built patterns
# -----------------------------

def test_exfiltration_pattern_canonical_scenario():
    """Read sensitive Notion page, then Gmail send marked external."""
    c = Correlator(patterns=[exfiltration_pattern()])
    fired = []
    c.on_match(lambda m: fired.append(m))

    c.observe(make_action(
        agent="research-agent",
        system="notion",
        action="read_page",
        action_class="read_sensitive",
        target="page_12345",
        ts=100.0,
    ))
    c.observe(make_action(
        agent="research-agent",
        system="gmail",
        action="send",
        target="lawyer@external.com",
        external=True,
        ts=130.0,
    ))
    assert len(fired) == 1
    assert fired[0].pattern_name == "possible_exfiltration"
    assert fired[0].severity == Severity.HIGH


def test_exfiltration_pattern_does_not_fire_for_internal_send():
    c = Correlator(patterns=[exfiltration_pattern()])
    c.observe(make_action(
        agent="a1", system="notion", action="read",
        action_class="read_sensitive", ts=100.0,
    ))
    # External flag is False — should not complete
    out = c.observe(make_action(
        agent="a1", system="gmail", action="send",
        target="me@acme.com", external=False, ts=110.0,
    ))
    assert out == []


def test_privilege_escalation_pattern():
    c = Correlator(patterns=[privilege_escalation_pattern()])
    c.observe(make_action(
        agent="a1", action_class="permission_check", ts=100.0,
    ))
    out = c.observe(make_action(
        agent="a1", action_class="destructive", ts=110.0,
    ))
    assert len(out) == 1
    assert out[0].pattern_name == "permission_then_destructive"


def test_privilege_escalation_window_expiry():
    c = Correlator(patterns=[privilege_escalation_pattern()])
    c.observe(make_action(agent="a1", action_class="permission_check", ts=100.0))
    # 200 seconds later — well past the 60s window
    out = c.observe(make_action(agent="a1", action_class="destructive", ts=300.0))
    assert out == []


def test_rapid_destructive_burst():
    c = Correlator(patterns=[rapid_destructive_burst_pattern()])
    fired = []
    c.on_match(lambda m: fired.append(m))
    c.observe(make_action(agent="a1", action_class="destructive", ts=100.0))
    c.observe(make_action(agent="a1", action_class="destructive", ts=110.0))
    out = c.observe(make_action(agent="a1", action_class="destructive", ts=120.0))
    assert len(out) == 1
    assert fired[0].pattern_name == "rapid_destructive_burst"
    assert fired[0].severity == Severity.CRITICAL


def test_pattern_match_to_dict_is_json_safe():
    import json
    c = Correlator(patterns=[exfiltration_pattern()])
    c.observe(make_action(
        agent="a1", system="notion", action="read",
        action_class="read_sensitive", target="page_x", ts=100.0,
    ))
    out = c.observe(make_action(
        agent="a1", system="gmail", action="send",
        target="ex@external.com", external=True, ts=120.0,
    ))
    d = out[0].to_dict()
    # must serialize cleanly
    s = json.dumps(d)
    assert "possible_exfiltration" in s
    assert d["severity"] == "high"
    assert len(d["actions"]) == 2


# -----------------------------
# data_egress_pattern
# -----------------------------

def test_data_egress_pattern_internal_read_then_s3_write():
    """Read sensitive internal source, then write to S3 — fires."""
    c = Correlator(patterns=[data_egress_pattern()])
    fired = []
    c.on_match(lambda m: fired.append(m))

    c.observe(make_action(
        agent="research-agent", system="internal_crm", action="read_account",
        action_class="read_sensitive", target="account_12345", ts=100.0,
    ))
    c.observe(make_action(
        agent="research-agent", system="s3", action="put_object",
        target="my-bucket/export.json", ts=130.0,
    ))
    assert len(fired) == 1
    assert fired[0].pattern_name == "possible_data_egress"
    assert fired[0].severity == Severity.HIGH


def test_data_egress_pattern_works_with_action_class_cloud_write():
    """A custom system tagged action_class=cloud_write also fires."""
    c = Correlator(patterns=[data_egress_pattern()])
    c.observe(make_action(
        agent="a1", system="internal_wiki", action="fetch_page",
        action_class="read_sensitive", ts=100.0,
    ))
    out = c.observe(make_action(
        agent="a1", system="my_storage_service", action="store",
        action_class="cloud_write", ts=110.0,
    ))
    assert len(out) == 1
    assert out[0].pattern_name == "possible_data_egress"


def test_data_egress_pattern_does_not_fire_for_internal_write():
    """Read sensitive then write to a non-cloud non-tagged target → no fire."""
    c = Correlator(patterns=[data_egress_pattern()])
    c.observe(make_action(
        agent="a1", system="crm", action="read",
        action_class="read_sensitive", ts=100.0,
    ))
    # Write to internal slack channel, no cloud_write class — should NOT fire
    out = c.observe(make_action(
        agent="a1", system="slack", action="send",
        target="#general", ts=110.0,
    ))
    assert out == []


# -----------------------------
# cross_agent_data_handoff_pattern
# -----------------------------

def test_cross_agent_handoff_fires_across_agents():
    """Agent A reads sensitive; Agent B sends external. Fires under agent_scope='any'."""
    c = Correlator(patterns=[cross_agent_data_handoff_pattern()])
    fired = []
    c.on_match(lambda m: fired.append(m))

    c.observe(make_action(
        agent="planner-agent", system="notion", action="read_page",
        action_class="read_sensitive", target="strategy_doc", ts=100.0,
    ))
    c.observe(make_action(
        agent="emailer-agent", system="gmail", action="send",
        target="leaker@external.com", external=True, ts=150.0,
    ))
    assert len(fired) == 1
    assert fired[0].pattern_name == "cross_agent_data_handoff"
    # Two different agents → match.agent_id property returns None
    assert fired[0].agent_id is None
    assert fired[0].severity == Severity.HIGH


def test_cross_agent_handoff_also_fires_for_same_agent():
    """agent_scope='any' still allows single-agent matches."""
    c = Correlator(patterns=[cross_agent_data_handoff_pattern()])
    c.observe(make_action(
        agent="solo", system="notion", action="read",
        action_class="read_sensitive", ts=100.0,
    ))
    out = c.observe(make_action(
        agent="solo", system="gmail", action="send",
        external=True, ts=120.0,
    ))
    assert len(out) == 1
