"""Real batch preparation and native consent; the execution boundary is inert.

No shell, model, network or worker is launched. This proves the terminal caller's
approval boundary, not OS containment or arbitrary filesystem target resolution.
"""

import copy
import threading
from types import SimpleNamespace

import pytest

from agent import terminal_approval_batch as batch
from tools import approval, approval_context, terminal_tool as terminal


COMMAND = "gh pr merge 123 --repo example/demo --match-head-commit abc123 --squash"


@pytest.fixture
def native_batch(tmp_path, monkeypatch):
    """Prepare actual slots and resolve actual request IDs, never invent a grant."""
    home = tmp_path / "profile-a"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.chdir(tmp_path)
    policy = {"mode": "smart", "human_only": ["gh pr merge *"], "deny": []}
    config = {"env_type": "local", "cwd": str(tmp_path), "docker_mount_cwd_to_workspace": False}
    monkeypatch.setattr(approval_context, "_get_approval_config", lambda: policy)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: policy["mode"])
    monkeypatch.setattr(terminal, "_get_env_config", lambda: copy.deepcopy(config))
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval, "is_current_session_yolo_enabled", lambda: False)
    monkeypatch.setattr(approval, "load_permanent_allowlist", lambda: set())
    monkeypatch.setattr(approval, "_presence", lambda callback=None: (None, False, True, False))
    monkeypatch.setattr(approval_context, "_fire_approval_hook", lambda *a, **k: None)
    # Exercise the existing native gateway queue rather than another selected UI.
    monkeypatch.setattr(approval, "_present_with_selected_transport", lambda **k: {"selected": False})
    requests, executed, answers = [], [], ["once"]
    key = "operator-native-batch"
    session_token = approval_context.set_current_session_key(key)

    def forbidden(*args, **kwargs):
        raise AssertionError("human-only call consulted SMART or persisted consent")

    monkeypatch.setattr(approval, "_smart_verdict", forbidden)
    monkeypatch.setattr(approval, "_persist_choice", forbidden)
    monkeypatch.setattr(approval, "save_permanent_allowlist", forbidden)

    def notify(request):
        requests.append(request)
        # Wrong session cannot answer even when the exact request ID is known.
        assert approval.resolve_gateway_approval("other-session", "once", request_id=request["request_id"]) == 0
        answer = answers.pop(0) if answers else "deny"
        assert approval.resolve_gateway_approval(key, answer, request_id=request["request_id"]) == 1

    approval.register_gateway_notify(key, notify)
    slots = []

    def prepare(command=COMMAND, call_id="operator-call", args=None):
        ref = SimpleNamespace(call_id=call_id, args=args or {"command": command})
        owner = SimpleNamespace(
            agent=SimpleNamespace(session_id=key, _current_turn_id="turn", _interrupt_requested=False),
            task_id=key, cancelled=threading.Event(), pending_approvals=[], failure_seen=False,
        )
        parsed = SimpleNamespace(ref=lambda task: ref)
        slot = batch._TerminalSlot(owner, parsed, 0)
        slot.release.set()
        token = batch._slot.set(slot)
        try:
            slot.prepare(ref)
        finally:
            batch._slot.reset(token)
        slots.append(slot)
        return slot, ref

    def dispatch(slot, ref, *, command=None, env_type=None, force=False, args=None):
        """Actual terminal argument/approval entrypoints, then an inert executor."""
        slot_token = batch._slot.set(slot)
        call_token = approval_context._approval_tool_call_id.set(ref.call_id)
        try:
            batch.validate_prepared_terminal(ref.args if args is None else args)
            verdict = terminal._run_approval_guards(
                command or ref.args["command"], env_type or config["env_type"], config, force=force,
            )
            # This is the sole fake: stand in for env.execute AFTER real guards.
            executed.append((command or ref.args["command"], verdict.approved_run))
            return verdict
        finally:
            approval_context._approval_tool_call_id.reset(call_token)
            batch._slot.reset(slot_token)

    yield SimpleNamespace(
        prepare=prepare, dispatch=dispatch, requests=requests, executed=executed,
        answers=answers, policy=policy, config=config, key=key, home=home,
    )
    for slot in slots:
        slot.batch.cancelled.set()
    approval.unregister_gateway_notify(key)
    approval_context.reset_current_session_key(session_token)


@pytest.mark.parametrize("force", [False, True])
def test_prepared_native_once_reaches_inert_executor_only_once(native_batch, force):
    h = native_batch
    slot, ref = h.prepare()
    assert h.executed == []
    assert len(h.requests) == 1
    h.dispatch(slot, ref, force=force)
    assert h.executed == [(COMMAND, True)]
    old = h.requests[0]["request_id"]
    assert approval.resolve_gateway_approval(h.key, "once", request_id=old) == 0
    with pytest.raises(terminal._Rejected):
        h.dispatch(slot, ref, force=force)
    assert len(h.requests) == 2
    assert len(h.executed) == 1


@pytest.mark.parametrize("force", [False, True])
def test_native_human_denial_cannot_be_replaced_by_smart_or_force(native_batch, force):
    h = native_batch
    h.answers[:] = ["deny"]
    slot, ref = h.prepare()
    with pytest.raises(terminal._Rejected):
        h.dispatch(slot, ref, force=force)
    assert h.executed == []
    assert len(h.requests) == 1  # a real native refusal must not ask the same call again


@pytest.mark.parametrize("mutation", ["call", "command", "backend", "profile", "cwd", "config"])
def test_prepared_native_consent_is_invalid_after_identity_changes(native_batch, tmp_path, monkeypatch, mutation):
    h = native_batch
    slot, ref = h.prepare()

    def change_profile():
        other = tmp_path / "profile-b"
        other.mkdir()
        monkeypatch.setenv("HERMES_HOME", str(other))
        return ref, {}

    def change_cwd():
        other = tmp_path / "other-cwd"
        other.mkdir()
        monkeypatch.chdir(other)
        return ref, {}

    def change_config():
        h.config["cwd"] = str(tmp_path / "changed-terminal-cwd")
        return ref, {}

    mutations = {
        "call": lambda: (SimpleNamespace(call_id="different-call", args=ref.args), {}),
        "command": lambda: (ref, {"command": COMMAND.replace("abc123", "def456")}),
        "backend": lambda: (ref, {"env_type": "docker"}),
        "profile": change_profile,
        "cwd": change_cwd,
        "config": change_config,
    }
    ref, kwargs = mutations[mutation]()
    with pytest.raises(terminal._Rejected):
        h.dispatch(slot, ref, **kwargs)
    assert h.executed == []
    assert len(h.requests) == 2  # old grant rejected; a fresh native ask was denied


def test_changed_arguments_fail_before_executor_even_with_same_display_command(native_batch):
    h = native_batch
    slot, ref = h.prepare()
    with pytest.raises(RuntimeError, match="arguments changed"):
        h.dispatch(slot, ref, args={**ref.args, "background": True})
    assert h.executed == []


@pytest.mark.parametrize("deny", [
    ["gh pr merge *"],
    [{"id": "operator-boot", "kind": "windows_boot_mutation"}],
])
def test_primary_terminal_force_keeps_legacy_and_typed_deny_floors(native_batch, deny):
    h = native_batch
    h.policy["deny"] = deny
    command = COMMAND if isinstance(deny[0], str) else "bcdedit /timeout 0"
    slot, ref = h.prepare(command)
    with pytest.raises(terminal._Rejected):
        h.dispatch(slot, ref, force=True)
    assert h.executed == []
    assert h.requests == []


def test_relative_protected_target_with_distinct_terminal_cwd_is_conservatively_refused(native_batch, tmp_path):
    h = native_batch
    protected = tmp_path / "ai-rules"
    protected.mkdir()
    h.config["cwd"] = str(protected)
    h.policy["deny"] = [{"id": "protected", "kind": "protected_delete", "names": ["ai-rules"]}]
    # Process cwd stays outside this directory. Unresolved relative leaves need
    # an explicit verified absolute target; this is not OS containment proof.
    slot, ref = h.prepare("Remove-Item -LiteralPath disposable-output.txt")
    with pytest.raises(terminal._Rejected):
        h.dispatch(slot, ref, force=True)
    assert h.executed == []
    assert h.requests == []
