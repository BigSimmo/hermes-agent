"""Operator-required human consent uses the existing one-command transport.

All command strings are inert; tests never launch a shell or a guardian model.
"""
from types import SimpleNamespace

import pytest

from agent import terminal_approval_batch as batch
from hermes_cli.approvals_test import evaluate_command
from tools import approval
from tools import approval_context


MERGE = "gh pr merge 123 --repo example/demo --match-head-commit abc123 --squash"


@pytest.fixture
def policy(monkeypatch):
    config = {"mode": "smart", "human_only": [
        "gh pr merge", "gh pr merge [!-]*", "gh pr merge --[!h]*", "gh pr merge -[!h-]*",
        "gh -* pr merge", "gh -* pr merge [!-]*", "gh -* pr merge --[!h]*", "gh -* pr merge -[!h-]*",
    ], "deny": []}
    monkeypatch.setattr(approval_context, "_get_approval_config", lambda: config)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: config["mode"])
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval, "is_current_session_yolo_enabled", lambda: False)
    monkeypatch.setattr(approval, "_presence", lambda callback=None: (callback, True, False, False))
    monkeypatch.setattr(approval, "get_current_session_key", lambda: "human-only-task")
    monkeypatch.setattr(approval_context, "_fire_approval_hook", lambda *a, **k: None)
    monkeypatch.setattr(approval, "_present_with_selected_transport", lambda **k: {"selected": False})
    monkeypatch.setattr(approval, "load_permanent_allowlist", lambda: set())
    prompts = []
    config["answer"] = "deny"

    def human(command, description, **kwargs):
        prompts.append((command, kwargs))
        return config["answer"]

    def forbidden(*args, **kwargs):
        raise AssertionError("human-only operation consulted model or persisted consent")

    monkeypatch.setattr(approval, "prompt_dangerous_approval", human)
    monkeypatch.setattr(approval, "_smart_verdict", forbidden)
    monkeypatch.setattr(approval, "_persist_choice", forbidden)
    monkeypatch.setattr(approval, "save_permanent_allowlist", forbidden)
    yield config, prompts


@pytest.mark.parametrize("command", ["git status --short", "gh pr view 123 --repo example/demo",
                                     "git push origin feature/demo", 'echo "gh pr merge 123"'])
def test_unmatched_ordinary_work_stays_unprompted(policy, command):
    _, prompts = policy
    assert approval.check_all_command_guards(command, "local")["approved"] is True
    assert prompts == []


@pytest.mark.parametrize("answer", ["deny", "timeout", "cancelled", "model says approved"])
def test_matching_operation_requires_actual_human_consent(policy, answer):
    config, prompts = policy
    config["answer"] = answer
    result = approval.check_all_command_guards(MERGE, "local")
    assert result["approved"] is False
    assert len(prompts) == 1
    assert prompts[0][1]["allow_session"] is False
    assert prompts[0][1]["allow_permanent"] is False


@pytest.mark.parametrize("answer", ["once", "session", "always"])
def test_human_answer_approves_only_this_operation_without_persistence(policy, answer):
    config, prompts = policy
    config["answer"] = answer
    first = approval.check_all_command_guards(MERGE, "local")
    second = approval.check_all_command_guards(MERGE, "local")
    assert first["approved"] and first.get("user_approved")
    assert second["approved"] and second.get("user_approved")
    assert len(prompts) == 2


@pytest.mark.parametrize("bypass", ["off", "yolo", "container", "permanent", "session"])
def test_bypass_sources_cannot_replace_human_consent(policy, monkeypatch, bypass):
    config, prompts = policy
    actions = {
        "off": lambda: config.update(mode="off"),
        "yolo": lambda: monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", True),
        "container": lambda: None,
        "permanent": lambda: monkeypatch.setattr(approval, "_command_matches_permanent_allowlist", lambda _: True),
        "session": lambda: monkeypatch.setattr(approval, "_approval_scope", lambda *a: "session"),
    }
    actions[bypass]()
    env_type = "docker" if bypass == "container" else "local"
    assert approval.check_all_command_guards(MERGE, env_type)["approved"] is False
    assert len(prompts) == 1


def test_unattended_operation_refuses_without_model_or_prompt(policy, monkeypatch):
    _, prompts = policy
    monkeypatch.setattr(approval, "_presence", lambda callback=None: (None, False, False, False))
    assert approval.check_all_command_guards(MERGE, "local")["approved"] is False
    assert prompts == []


def test_explicit_user_deny_still_wins_over_human_approval(policy):
    config, prompts = policy
    config.update(deny=["gh pr merge *"], answer="once")
    assert approval.check_all_command_guards(MERGE, "local").get("user_deny") is True
    assert prompts == []


def test_native_dry_run_reports_human_requirement_even_when_off(policy):
    config, prompts = policy
    config["mode"] = "off"
    verdict = evaluate_command(MERGE)
    assert verdict["verdict"] == "ask-approval"
    assert prompts == []


@pytest.mark.parametrize("trusted", [True, False])
def test_prepared_consent_reuses_only_exact_native_human_decision(policy, monkeypatch, trusted):
    _, prompts = policy
    decision = {"approved": True, "user_approved": trusted, "smart_approved": not trusted}
    slot = SimpleNamespace(
        preparing=False, check_cancelled=lambda: None,
        batch=SimpleNamespace(failure_seen=False, task_id="task"),
        parsed=SimpleNamespace(ref=lambda task: SimpleNamespace(call_id="merge-call")),
        guard_key=(MERGE, "local", False), decision=decision,
        approval_context_identity=batch._approval_context_identity(),
    )
    token = batch._slot.set(slot)
    call_token = approval_context._approval_tool_call_id.set("merge-call")
    try:
        result = approval.check_all_command_guards(MERGE, "local")
        assert result["approved"] is trusted
        assert len(prompts) == (0 if trusted else 1)
        # A prepared human approval is consumed once, never a reusable task wildcard.
        assert approval.check_all_command_guards(MERGE, "local")["approved"] is False
    finally:
        approval_context._approval_tool_call_id.reset(call_token)
        batch._slot.reset(token)


@pytest.mark.parametrize("command", [
    MERGE,
    "gh pr merge",
    "gh pr merge --squash",
    "gh pr merge --merge",
    "gh pr merge --rebase",
    "gh pr merge https://github.com/example/demo/pull/123 --merge",
    "gh pr merge feature/example --rebase",
    "gh pr merge --repo example/demo --squash",
    "gh --repo example/demo pr merge",
    "gh --repo example/demo pr merge --squash",
    "gh -R example/demo pr merge --squash",
    "gh --repo example/demo pr merge 123 --squash",
    "gh --hostname github.com --repo example/demo pr merge 123 --squash",
    '"C:/Program Files/GitHub CLI/gh.exe" pr merge 123 --repo example/demo',
    'powershell -Command "gh pr merge 123 --repo example/demo"',
    'cmd /c "gh pr merge 123 --repo example/demo"',
])
def test_configured_executable_forms_require_human(policy, command):
    _, prompts = policy
    assert approval.check_all_command_guards(command, "local")["approved"] is False
    assert len(prompts) == 1


@pytest.mark.parametrize("command", ["gh pr merge --help", "gh pr merge -h", "gh -R example/demo pr merge --help"])
def test_merge_help_stays_outside_operation_patterns(policy, command):
    _, prompts = policy
    assert approval.check_all_command_guards(command, "local")["approved"] is True
    assert prompts == []
