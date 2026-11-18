"""Acquired-terminal cwd contracts; real caller/backend path, inert process boundary.

No shell payload, model, provider or network is executed. Process cwd is deliberately
different from session/backend cwd; policy must not treat it as terminal context.
"""

import copy
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent import terminal_approval_batch as batch
from tools import approval, approval_context, terminal_tool as terminal
from tools.environments.local import LocalEnvironment


DELETE = "Remove-Item -LiteralPath generated.txt"
MERGE = "gh pr merge 123 --repo example/demo --match-head-commit abc123 --squash"


@pytest.fixture
def acquired_terminal(tmp_path, monkeypatch):
    home = tmp_path / "profile"
    outside = tmp_path / "workspace"
    protected = tmp_path / "ai-rules"
    process_cwd = tmp_path / "python-process"
    for directory in (home, outside, protected, process_cwd):
        directory.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.chdir(process_cwd)
    policy = {
        "mode": "smart", "human_only": ["gh pr merge *"],
        "deny": [{"id": "protected-work-delete", "kind": "protected_delete", "names": ["ai-rules", "Backups"]}],
    }
    (home / "config.yaml").write_text(json.dumps({"approvals": policy, "command_allowlist": []}), encoding="utf-8")
    assert approval_context._get_approval_config()["deny"] == policy["deny"]
    config = {"env_type": "local", "cwd": str(protected), "timeout": 30, "lifetime_seconds": 3600,
              "docker_mount_cwd_to_workspace": False}
    monkeypatch.setattr(terminal, "_get_env_config", lambda: copy.deepcopy(config))
    monkeypatch.setattr(terminal, "_start_cleanup_thread", lambda: None)
    monkeypatch.setattr(terminal, "_resolve_container_task_id", lambda value: value or "cwd-contract")
    monkeypatch.setattr(terminal, "_task_env_overrides", {})
    monkeypatch.setattr(terminal, "_last_activity", {})
    monkeypatch.setattr(terminal, "_session_cwd", {})
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval, "is_current_session_yolo_enabled", lambda: False)
    monkeypatch.setattr(approval_context, "_fire_approval_hook", lambda *a, **k: None)
    # Constructor normally seeds a login shell; replace ONLY that execution boundary.
    monkeypatch.setattr(LocalEnvironment, "init_session", lambda self: None)
    env = LocalEnvironment(cwd=str(protected))
    monkeypatch.setattr(terminal, "_active_environments", {"cwd-contract": env})
    wraps, spawned = [], []

    def wrap(command, cwd):
        wraps.append((command, str(Path(cwd).resolve())))
        return "INERT_EXECUTION_BOUNDARY"

    def spawn(*args, **kwargs):
        spawned.append(True)
        return SimpleNamespace(pid=None, stdout=None, poll=lambda: 0)

    monkeypatch.setattr(env, "_wrap_command", wrap)
    monkeypatch.setattr(env, "_run_bash", spawn)
    monkeypatch.setattr(env, "_wait_for_process", lambda *a, **k: {"output": "fixture", "returncode": 0})
    terminal.record_session_cwd("cwd-contract", str(outside))
    session_token = approval_context.set_current_session_key("cwd-contract")

    def forbidden(*args, **kwargs):
        raise AssertionError("No model or persistent approval may decide this test")

    monkeypatch.setattr(approval, "_smart_verdict", forbidden)
    monkeypatch.setattr(approval, "_persist_choice", forbidden)
    requests, answer = [], ["deny"]
    monkeypatch.setattr(approval, "_presence", lambda callback=None: (None, False, True, False))
    monkeypatch.setattr(approval, "_present_with_selected_transport", lambda **kwargs: {"selected": False})

    def notify(request):
        requests.append(request)
        assert approval.resolve_gateway_approval("cwd-contract", answer[0], request_id=request["request_id"]) == 1

    approval.register_gateway_notify("cwd-contract", notify)

    def prepare(command):
        ref = SimpleNamespace(call_id="relative-call", args={"command": command})
        owner = SimpleNamespace(agent=SimpleNamespace(session_id="cwd-contract", _current_turn_id="turn",
                               _interrupt_requested=False), task_id="cwd-contract", cancelled=threading.Event(),
                               pending_approvals=[], failure_seen=False)
        slot = batch._TerminalSlot(owner, SimpleNamespace(ref=lambda task: ref), 0)
        slot.release.set()
        token = batch._slot.set(slot)
        try:
            slot.prepare(ref)
        finally:
            batch._slot.reset(token)
        return slot, ref

    def call(command=DELETE, slot=None, ref=None, **kwargs):
        slot_token = batch._slot.set(slot)
        call_token = approval_context._approval_tool_call_id.set(ref.call_id if ref else "")
        try:
            return json.loads(terminal.terminal_tool(command, task_id="cwd-contract", **kwargs))
        finally:
            approval_context._approval_tool_call_id.reset(call_token)
            batch._slot.reset(slot_token)

    yield SimpleNamespace(call=call, prepare=prepare, outside=outside, protected=protected,
                          process_cwd=process_cwd, env=env, config=config, wraps=wraps, spawned=spawned,
                          requests=requests, spawn=spawn)
    approval.unregister_gateway_notify("cwd-contract")
    approval_context.reset_current_session_key(session_token)


def technical_correction(result):
    assert result.get("target_context_required") is True, result
    assert not result.get("user_deny"), result
    assert "do not rephrase" not in json.dumps(result).lower(), result


def test_relative_outside_uses_acquired_session_cwd_not_python_or_env_default(acquired_terminal):
    h = acquired_terminal
    result = h.call()
    assert result["exit_code"] == 0, result
    assert h.wraps == [(DELETE, str(h.outside.resolve()))]
    assert len(h.spawned) == 1
    assert h.requests == []


def test_relative_inside_protected_backend_never_reaches_executor(acquired_terminal):
    h = acquired_terminal
    terminal.record_session_cwd("cwd-contract", str(h.protected))
    result = h.call()
    assert result["status"] == "blocked", result
    assert not result.get("target_context_required"), result
    assert h.wraps == [] and h.spawned == []


def test_explicit_workdir_wins_over_protected_session_record(acquired_terminal):
    h = acquired_terminal
    terminal.record_session_cwd("cwd-contract", str(h.protected))
    result = h.call(workdir=str(h.outside))
    assert result["exit_code"] == 0, result
    assert h.wraps == [(DELETE, str(h.outside.resolve()))]


@pytest.mark.parametrize("separator", [";", "&&"])
@pytest.mark.parametrize("destination", ["protected", "outside"])
def test_literal_cd_deletion_uses_destination_and_real_start(acquired_terminal, separator, destination):
    h = acquired_terminal
    command = f'cd "{getattr(h, destination).as_posix()}" {separator} {DELETE}'
    result = h.call(command)
    if destination == "protected":
        assert result["status"] == "blocked", result
        assert not result.get("target_context_required"), result
        assert h.spawned == []
    else:
        assert result["exit_code"] == 0, result
        assert h.wraps == [(command, str(h.outside.resolve()))]
    assert h.requests == []


@pytest.mark.parametrize("separator", [";", "&&"])
def test_literal_relative_cd_does_not_fall_back_after_failed_cd(acquired_terminal, separator):
    h = acquired_terminal
    terminal.record_session_cwd("cwd-contract", str(h.protected))
    command = f'cd "../workspace" {separator} {DELETE}'
    result = h.call(command)
    if separator == ";":
        assert result["status"] == "blocked", result
        assert not result.get("target_context_required"), result
        assert h.spawned == []
    else:
        assert result["exit_code"] == 0, result
        assert h.wraps == [(command, str(h.protected.resolve()))]
    assert h.requests == []


@pytest.mark.parametrize("prefix", ["git status;", "npm test &&", "Write-Output ok;", 'echo "cd ai-rules";'])
def test_ordinary_literal_compound_cleanup_uses_actual_unchanged_cwd(acquired_terminal, prefix):
    h = acquired_terminal
    command = f"{prefix} {DELETE}"
    result = h.call(command)
    assert result["exit_code"] == 0, result
    assert h.wraps == [(command, str(h.outside.resolve()))]
    assert h.requests == []
    terminal.record_session_cwd("cwd-contract", str(h.protected))
    result = h.call(command)
    assert result["status"] == "blocked", result
    assert not result.get("target_context_required"), result
    assert len(h.spawned) == 1


def test_cd_conditional_then_semicolon_cleanup_checks_failed_cd_start(acquired_terminal):
    h = acquired_terminal
    terminal.record_session_cwd("cwd-contract", str(h.protected))
    command = f'cd "{h.outside.as_posix()}" && git status; {DELETE}'
    result = h.call(command)
    assert result["status"] == "blocked", result
    assert not result.get("target_context_required"), result
    assert h.spawned == [] and h.requests == []


def test_transient_retry_keeps_pinned_cwd_after_session_record_drift(acquired_terminal, monkeypatch):
    h = acquired_terminal

    def transient(*args, **kwargs):
        if not h.spawned:
            h.spawned.append("transient")
            terminal.record_session_cwd("cwd-contract", str(h.protected))
            raise RuntimeError("synthetic transient transport")
        return h.spawn(*args, **kwargs)

    monkeypatch.setattr(h.env, "_run_bash", transient)
    monkeypatch.setattr(terminal.time, "sleep", lambda seconds: None)
    result = h.call()
    assert result["exit_code"] == 0, result
    assert len(h.wraps) == 2
    assert {cwd for _, cwd in h.wraps} == {str(h.outside.resolve())}


def test_final_backend_recheck_refuses_lost_cwd_instead_of_fallback(acquired_terminal, monkeypatch):
    h = acquired_terminal
    monkeypatch.setattr(h.env, "_before_execute", h.outside.rmdir)
    result = h.call()
    technical_correction(result)
    assert h.wraps == [] and h.spawned == []


@pytest.mark.parametrize("command,kwargs", [
    (DELETE, {"background": True}),
    (DELETE, {"timeout": 100000}),
    ('pwsh -Command "Remove-Item -LiteralPath generated.txt"', {}),
    ("cd workspace; cd ../elsewhere; Remove-Item -LiteralPath generated.txt", {}),
    ("Remove-Item -LiteralPath $target", {}),
])
def test_unsupported_relative_forms_are_technical_not_user_denials(acquired_terminal, command, kwargs):
    h = acquired_terminal
    result = h.call(command, **kwargs)
    technical_correction(result)
    assert h.spawned == [] and h.requests == []


def test_nonlocal_relative_target_needs_context_not_a_permanent_denial(acquired_terminal):
    h = acquired_terminal
    h.config["env_type"] = "docker"
    h.config["docker_image"] = "synthetic/no-pull-fixture"
    result = h.call()
    technical_correction(result)
    assert h.spawned == [] and h.requests == []


def test_ordinary_nondelete_keeps_existing_backend_fallback(acquired_terminal):
    h = acquired_terminal
    h.outside.rmdir()
    result = h.call("echo fixture")
    assert result["exit_code"] == 0, result
    assert len(h.spawned) == 1
    assert h.wraps == [("echo fixture", str(h.outside.parent.resolve()))]


def test_early_preparation_defers_unknown_then_real_caller_resolves(acquired_terminal):
    h = acquired_terminal
    slot, ref = h.prepare(DELETE)
    assert h.spawned == [] and h.requests == []
    result = h.call(slot=slot, ref=ref)
    assert result["exit_code"] == 0, result
    assert h.wraps == [(DELETE, str(h.outside.resolve()))]


def test_native_human_denial_stays_single_request_and_never_executes(acquired_terminal):
    h = acquired_terminal
    slot, ref = h.prepare(MERGE)
    result = h.call(MERGE, slot=slot, ref=ref)
    assert result["status"] == "blocked", result
    assert len(h.requests) == 1
    assert h.spawned == []


@pytest.mark.parametrize("expression", ["{generated,other}.txt", "~/generated.txt", "absolute-glob"])
def test_uncertain_target_expansion_requires_literal_correction(acquired_terminal, expression):
    h = acquired_terminal
    target = f"{h.outside.as_posix()}/*/generated.txt" if expression == "absolute-glob" else expression
    result = h.call(f"rm {target}")
    technical_correction(result)
    assert h.spawned == [] and h.requests == []


@pytest.mark.platforms("windows")
def test_other_drive_relative_target_requires_real_backend_resolution(acquired_terminal):
    h = acquired_terminal
    other_drive = "Z" if h.outside.drive.lower() != "z:" else "Y"
    result = h.call(f"Remove-Item -LiteralPath {other_drive}:generated.txt")
    technical_correction(result)
    assert h.spawned == [] and h.requests == []


@pytest.mark.platforms("windows")
def test_native_terminal_literal_cd_removes_only_synthetic_safe_file(acquired_terminal, monkeypatch):
    h = acquired_terminal
    safe_file = h.outside / "generated.txt"
    protected_file = h.protected / "generated.txt"
    safe_file.write_text("synthetic disposable fixture", encoding="utf-8")
    protected_file.write_text("synthetic protected sentinel", encoding="utf-8")
    env = LocalEnvironment(cwd=str(h.outside), persistent=False)
    monkeypatch.setattr(terminal, "_active_environments", {"cwd-contract": env})
    try:
        result = h.call(f'cd "{h.outside.as_posix()}"; rm generated.txt')
        assert result["exit_code"] == 0, result
        assert not safe_file.exists()
        result = h.call(f'cd "{h.protected.as_posix()}"; rm generated.txt')
        assert result["status"] == "blocked", result
        assert protected_file.read_text(encoding="utf-8") == "synthetic protected sentinel"
        assert h.requests == []
    finally:
        env.cleanup()


@pytest.mark.platforms("windows")
def test_native_local_strict_cwd_runs_benign_pwd_in_task_directory(tmp_path):
    from tools.environments.local import _msys_to_windows_path

    outside = tmp_path / "native-workspace"
    outside.mkdir()
    env = LocalEnvironment(cwd=str(outside), persistent=False)
    try:
        result = env.execute("pwd", cwd=str(outside), strict_cwd=True, timeout=20)
        assert result["returncode"] == 0, result
        observed = result["output"].strip().splitlines()[-1]
        assert Path(_msys_to_windows_path(observed)).resolve() == outside.resolve(), result
        assert not result.get("cwd_fallback"), result
    finally:
        env.cleanup()
