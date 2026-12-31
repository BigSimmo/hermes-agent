"""Global emergency stop (`hermes pause` / `hermes resume`) — agent/estop.py.

The ESTOP sentinel is a resumable pause for NEW work only: cron dispatch,
kanban dispatch, and new gateway turns are halted while it is engaged; work
already in flight is never touched. Removing the sentinel (`hermes resume`)
restores normal operation with no restart.

Ported from: gastownhall/gastown estop.go (MIT); related prior art: #26778
(/panic — kill/exit semantics, deliberately different) and #44617
(interrupt in-flight cron — deliberately NOT done here).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from agent import estop


@pytest.fixture
def hermes_home(tmp_path, monkeypatch):
    """Point HERMES_HOME at a temp dir and reset estop module log state."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    estop._logged_components.clear()
    return tmp_path


# ── sentinel create / remove ────────────────────────────────────────────────


def test_engage_creates_sentinel_and_is_engaged(hermes_home):
    assert estop.is_engaged() is False
    estop.engage()
    assert (hermes_home / "ESTOP").exists()
    assert estop.is_engaged() is True


def test_disengage_removes_sentinel(hermes_home):
    estop.engage()
    assert estop.disengage() is True
    assert not (hermes_home / "ESTOP").exists()
    assert estop.is_engaged() is False
    # Disengaging when not engaged is a no-op that reports False.
    assert estop.disengage() is False


def test_reason_and_timestamp_stored(hermes_home):
    estop.engage(reason="runaway cron fan-out")
    state = estop.get_state()
    assert state is not None
    assert state["reason"] == "runaway cron fan-out"
    assert state["engaged_at"]  # ISO timestamp string

    raw = json.loads((hermes_home / "ESTOP").read_text(encoding="utf-8"))
    assert raw["reason"] == "runaway cron fan-out"




def test_corrupt_sentinel_still_engages(hermes_home):
    """A hand-touched/corrupt ESTOP file must still pause (fail safe)."""
    (hermes_home / "ESTOP").write_text("not json", encoding="utf-8")
    assert estop.is_engaged() is True
    state = estop.get_state()
    assert state is not None
    assert state.get("reason") is None


# ── paused notice for new gateway turns ─────────────────────────────────────




def test_paused_reply_surfaces_reason_and_resume_hint(hermes_home):
    estop.engage(reason="deploy window")
    notice = estop.paused_reply()
    assert notice is not None
    assert "paused" in notice.lower()
    assert "deploy window" in notice




# ── check_paused: cheap gate + log-once ─────────────────────────────────────




# ── cron scheduler integration ──────────────────────────────────────────────


def test_cron_tick_skips_dispatch_when_engaged(hermes_home, monkeypatch):
    from cron import scheduler

    calls = []

    def _fake_get_due_jobs():
        calls.append(1)
        return []

    monkeypatch.setattr(scheduler, "get_due_jobs", _fake_get_due_jobs)

    estop.engage(reason="test")
    assert scheduler.tick(verbose=False) == 0
    assert calls == [], "engaged ESTOP must skip the due-job scan entirely"


def test_cron_tick_resumes_after_disengage(hermes_home, monkeypatch):
    from cron import scheduler

    calls = []

    def _fake_get_due_jobs():
        calls.append(1)
        return []

    monkeypatch.setattr(scheduler, "get_due_jobs", _fake_get_due_jobs)

    estop.engage()
    scheduler.tick(verbose=False)
    assert calls == []

    estop.disengage()
    scheduler.tick(verbose=False)
    assert calls == [1], "resume must restore normal cron dispatch"


# ── kanban dispatcher integration ───────────────────────────────────────────


def test_kanban_dispatch_blocked_when_engaged(hermes_home):
    from gateway.kanban_watchers_common import _kanban_dispatch_allowed

    assert _kanban_dispatch_allowed() is True
    estop.engage(reason="test")
    assert _kanban_dispatch_allowed() is False
    estop.disengage()
    assert _kanban_dispatch_allowed() is True


# ── gateway turn-start integration ──────────────────────────────────────────


class _FakeSource:
    platform = None
    chat_id = "c1"
    user_id = "u1"
    user_name = "user"
    chat_type = "dm"
    profile = None


class _FakeEvent:
    internal = False
    text = "hello"

    def __init__(self):
        self.source = _FakeSource()

    def get_command(self) -> str | None:
        return None


@pytest.mark.asyncio
async def test_gateway_new_turn_gets_paused_reply(hermes_home):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    runner._is_user_authorized = lambda source: True  # bare-instance stub
    estop.engage(reason="maintenance")
    reply = await runner._handle_message(_FakeEvent())
    assert reply is not None
    assert "paused" in reply.lower()
    assert "maintenance" in reply


@pytest.mark.asyncio
async def test_gateway_internal_events_bypass_estop(hermes_home):
    """Internal events (in-flight work completions) must NOT be paused."""
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    estop.engage()
    event = _FakeEvent()
    event.internal = True
    # An internal event proceeds past the estop gate; the bare runner then
    # blows up further down the pipeline on missing attributes — that error
    # (anything but a paused reply) proves the gate let it through.
    try:
        reply = await runner._handle_message(event)
    except Exception:
        return
    assert reply is None or "paused" not in (reply or "").lower()


# ── CLI: hermes pause / hermes resume ───────────────────────────────────────


def test_cli_pause_engages_with_reason(hermes_home, capsys):
    from hermes_cli.subcommands.pause import cmd_pause

    rc = cmd_pause(argparse.Namespace(reason="ops incident"))
    assert rc == 0
    assert estop.is_engaged() is True
    assert estop.get_state()["reason"] == "ops incident"
    assert "paused" in capsys.readouterr().out.lower()


def test_cli_pause_idempotent(hermes_home, capsys):
    from hermes_cli.subcommands.pause import cmd_pause

    assert cmd_pause(argparse.Namespace(reason=None)) == 0
    assert cmd_pause(argparse.Namespace(reason=None)) == 0
    assert estop.is_engaged() is True


def test_cli_resume_disengages(hermes_home, capsys):
    from hermes_cli.subcommands.pause import cmd_pause, cmd_resume

    cmd_pause(argparse.Namespace(reason=None))
    rc = cmd_resume(argparse.Namespace())
    assert rc == 0
    assert estop.is_engaged() is False
    assert "resumed" in capsys.readouterr().out.lower()






# ── hermes status surfacing ─────────────────────────────────────────────────


def test_status_line_when_paused(hermes_home):
    from hermes_cli.status import _estop_status_line

    assert _estop_status_line() is None
    estop.engage(reason="ops")
    line = _estop_status_line()
    assert line is not None
    assert "paused" in line.lower()
    assert "ops" in line
    estop.disengage()
    assert _estop_status_line() is None


# ── post-merge audit fixes (#81148 follow-up) ───────────────────────────────


def test_is_engaged_fails_safe_on_stat_error(hermes_home, monkeypatch):
    """A stat failure must report ENGAGED (fail safe) — the pause has to
    hold even when HERMES_HOME is misbehaving, matching the module's
    corrupt-sentinel doctrine."""
    class _BoomPath:
        def lstat(self):
            raise OSError("permission denied")

    monkeypatch.setattr(estop, "sentinel_path", lambda: _BoomPath())
    assert estop.is_engaged() is True


@pytest.mark.parametrize("how", ["folder_loop", "dangling_link", "refused"])
def test_sentinel_that_cannot_be_opened_still_pauses(tmp_path, monkeypatch, capsys, how):
    """Real paths, not a double: ``Path.exists()`` hides these errors from Python 3.14 on."""
    home = tmp_path / "home"
    if how == "folder_loop":
        home.symlink_to(home)
    else:
        home.mkdir()
    if how == "dangling_link":
        (home / "ESTOP").symlink_to(tmp_path / "gone")
    if how == "refused":
        import os
        real = os.lstat

        def refuse(path, *args, **kwargs):
            if str(path).endswith("ESTOP"):
                raise PermissionError(13, "refused")
            return real(path, *args, **kwargs)

        real_stat = os.stat
        monkeypatch.setattr(os, "lstat", refuse)
        monkeypatch.setattr(os, "stat", lambda p, *a, **k: refuse(p, *a, **k) if str(p).endswith("ESTOP") else real_stat(p, *a, **k))
        monkeypatch.setattr(type(home), "unlink", lambda self, *a, **k: refuse(self))
    monkeypatch.setenv("HERMES_HOME", str(home))
    estop._logged_components.clear()

    assert estop.is_engaged() is True
    assert estop.get_state() == {"reason": None, "engaged_at": None}
    assert estop.paused_reply() is not None
    from hermes_cli.subcommands.pause import cmd_resume
    if how == "dangling_link":
        assert cmd_resume(argparse.Namespace()) == 0
        assert estop.is_engaged() is False
    else:
        assert cmd_resume(argparse.Namespace()) == 1
        assert "Still paused" in capsys.readouterr().out


@pytest.mark.parametrize("stuck", ["profile", "root"])
def test_resume_with_one_of_two_stop_files_stuck_says_still_paused(tmp_path, monkeypatch, capsys, stuck):
    """A profile's own file and the fleet root's: removing just one is not a resume."""
    files = {"profile": tmp_path / "home" / "ESTOP", "root": tmp_path / "root" / "ESTOP"}
    for file in files.values():
        file.parent.mkdir()
        file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(estop, "_candidate_sentinel_paths", lambda: list(files.values()))
    real = Path.unlink

    def unlink(self, *args, **kwargs):
        if self == files[stuck]:
            raise PermissionError(13, "refused")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlink)
    from hermes_cli.subcommands.pause import cmd_resume
    assert cmd_resume(argparse.Namespace()) == 1
    out = capsys.readouterr().out
    assert "Still paused" in out and str(files[stuck]) in out and "resumed" not in out
    assert estop.is_engaged() is True
    from gateway.run_busy import GatewayBusySessionMixin
    for file in files.values():
        file.write_text("{}", encoding="utf-8")
    event = _FakeEvent()
    event.get_command_args = lambda: "off"
    import asyncio
    reply = asyncio.run(GatewayBusySessionMixin._handle_pause_command(None, event))
    assert "is paused" in reply

    monkeypatch.setattr(Path, "unlink", real)
    assert cmd_resume(argparse.Namespace()) == 0
    assert estop.is_engaged() is False


def test_missing_home_is_not_a_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "never-made"))
    assert estop.is_engaged() is False
    (tmp_path / "a-file").write_text("x", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "a-file"))
    assert estop.is_engaged() is False


class _FakeCmdEvent(_FakeEvent):
    text = "/status"

    def get_command(self):
        return "status"

    def get_command_args(self):
        return ""


@pytest.mark.asyncio
async def test_gateway_slash_commands_bypass_estop(hermes_home):
    """Recognized slash commands must pass the estop gate — /pause off is
    the in-band resume path for messaging-only users, and /status, /help
    and friends must keep working while paused."""
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    runner._is_user_authorized = lambda source: True
    estop.engage(reason="maintenance")
    # The command proceeds past the estop gate; the bare runner then blows
    # up further down on missing attributes — anything but the paused
    # notice proves the gate let it through.
    try:
        reply = await runner._handle_message(_FakeCmdEvent())
    except Exception:
        return
    assert reply is None or "hermes is paused" not in (reply or "").lower()


class _FakePauseEvent(_FakeEvent):
    def __init__(self, args=""):
        super().__init__()
        self._args = args
        self.text = f"/pause {args}".strip()

    def get_command(self):
        return "pause"

    def get_command_args(self):
        return self._args


@pytest.mark.asyncio
async def test_gateway_pause_command_engages_and_resumes(hermes_home):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)

    reply = await runner._handle_pause_command(_FakePauseEvent("deploy window"))
    assert "paused" in reply.lower()
    assert estop.is_engaged() is True
    assert estop.get_state()["reason"] == "deploy window"

    # Re-issuing without args reports already-paused instead of clobbering.
    reply = await runner._handle_pause_command(_FakePauseEvent(""))
    assert "already paused" in reply.lower()

    reply = await runner._handle_pause_command(_FakePauseEvent("off"))
    assert "resumed" in reply.lower()
    assert estop.is_engaged() is False

    reply = await runner._handle_pause_command(_FakePauseEvent("off"))
    assert "wasn't paused" in reply.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("word", ["stop", "STOP", " Stop "])
async def test_gateway_pause_stop_never_lifts_a_stop(hermes_home, word):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    reply = await runner._handle_pause_command(_FakePauseEvent(word))
    assert "paused" in reply.lower() and "resumed" not in reply.lower()
    assert estop.is_engaged() is True

    estop.engage(reason="deploy window")
    reply = await runner._handle_pause_command(_FakePauseEvent(word))
    assert "already paused" in reply.lower()
    assert estop.is_engaged() is True
    assert estop.get_state()["reason"] == "deploy window"


@pytest.mark.asyncio
@pytest.mark.parametrize("word", ["off", "resume", "disengage", "OFF"])
async def test_gateway_pause_lift_words_still_lift(hermes_home, word):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    estop.engage(reason="deploy window")
    reply = await runner._handle_pause_command(_FakePauseEvent(word))
    assert "resumed" in reply.lower()
    assert estop.is_engaged() is False


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["stop it", "stop now", "off peak work", "stop."])
async def test_gateway_pause_reason_holding_a_lift_word_engages(hermes_home, reason):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    await runner._handle_pause_command(_FakePauseEvent(reason))
    assert estop.is_engaged() is True
    assert estop.get_state()["reason"] == reason.strip()


def test_pause_command_registered_for_gateway():
    from hermes_cli.commands import GATEWAY_KNOWN_COMMANDS, resolve_command

    cmd = resolve_command("pause")
    assert cmd is not None and cmd.name == "pause"
    assert "pause" in GATEWAY_KNOWN_COMMANDS
    # Must be dispatchable while an agent is running (in-band emergency stop).
    assert cmd.busy_policy == "dispatch"


def test_profile_gateway_honors_canonical_root_estop(tmp_path, monkeypatch):
    """fleet-analyst-class: HERMES_HOME is a profile dir; pause lives at root.

    A process launched with HERMES_HOME=~/.hermes/profiles/fleet-analyst must
    still treat ~/.hermes/ESTOP as engaged. Otherwise `hermes pause` is not
    a global emergency stop (t_7b65ff88).
    """
    root = tmp_path / "hermes-root"
    profile = root / "profiles" / "fleet-analyst"
    profile.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(profile))
    estop._logged_components.clear()

    assert estop.is_engaged() is False
    (root / "ESTOP").write_text("{\"reason\": \"thundering herd\"}\n", encoding="utf-8")
    assert estop.is_engaged() is True
    assert estop.paused_reply() is not None
    assert "paused" in estop.paused_reply().lower()
    # Profile-local engage still works and is independent.
    estop.engage(reason="local")
    assert (profile / "ESTOP").exists()
    assert estop.is_engaged() is True
    (root / "ESTOP").unlink()
    assert estop.is_engaged() is True  # still held by profile sentinel
    estop.disengage()
    assert estop.is_engaged() is False
