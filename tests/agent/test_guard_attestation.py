"""Launcher side of the shared-guard binding. All ids are obvious fakes."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent import guard_attestation as ga

TG = "FAKE-TG-CHAT-0001"
SMS = "+15550100001"


def _config(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(body, encoding="utf-8")
    return path


GOOD = f"approvals:\n  mode: manual\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    sms_numbers: ['{SMS}']\n"


@pytest.mark.parametrize("body, expected", [
    (GOOD, True),
    ("approvals:\n  remote_ask:\n", True),
    ("approvals:\n  remote_ask: {}\n", True),
    ("approvals: [\n  remote_ask", True),                   # malformed, but the key is still noticed
    ("", False),
    ("approvals:\n  mode: manual\n", False),
    ("- just\n- a list\n", False),
])
def test_leftover_remote_ask_key_is_detected(tmp_path, body, expected):
    assert ga.remote_ask_configured(_config(tmp_path, body)) is expected


def test_missing_file_has_no_remote_ask(tmp_path):
    assert ga.remote_ask_configured(tmp_path / "nope.yaml") is False


def test_remote_ask_support_is_gone():
    for name in ("RemoteAskConfig", "load_remote_ask_config", "write_ask_allowlist"):
        assert not hasattr(ga, name), name
    with pytest.raises(ImportError):
        __import__("agent.approval_routing")


@pytest.fixture
def no_atexit(monkeypatch):
    monkeypatch.setattr(ga.atexit, "register", lambda *a, **k: None)
    monkeypatch.delenv(ga.NONCE_ENV, raising=False)
    yield
    os.environ.pop(ga.NONCE_ENV, None)


def test_interactive_terminal_is_attested(tmp_path, no_atexit):
    assert ga.attest_interactive_cli(env={}, directory=tmp_path, stdin_tty=True, stdout_tty=True) is True
    nonce = os.environ[ga.NONCE_ENV]
    assert len(nonce) >= 16
    doc = json.loads((tmp_path / "interactive-session.json").read_text())
    assert doc["version"] == 1 and doc["sessions"][0]["pid"] == os.getpid() and doc["sessions"][0]["nonce"] == nonce
    assert doc["sessions"][0]["expires_at"].endswith("Z")


@pytest.mark.parametrize("what, kwargs", [
    ("stdin is not a terminal", dict(stdin_tty=False, stdout_tty=True)),
    ("stdout is not a terminal", dict(stdin_tty=True, stdout_tty=False)),
    ("gateway session", dict(env={"HERMES_GATEWAY_SESSION": "1"})),
    ("cron", dict(env={"HERMES_CRON_SESSION": "1"})),
    ("single query", dict(env={"HERMES_SINGLE_QUERY_SESSION": "1"})),
    ("exec-ask", dict(env={"HERMES_EXEC_ASK": "1"})),
    ("yolo", dict(env={"HERMES_YOLO_MODE": "1"})),
    ("headless flag", dict(env={"HERMES_HEADLESS_NO_ASK": "1"})),
    ("a messaging platform is bound", dict(env={"HERMES_SESSION_PLATFORM": "telegram"})),
])
def test_unattended_contexts_are_never_attested(tmp_path, no_atexit, what, kwargs):
    args = dict(env={}, directory=tmp_path, stdin_tty=True, stdout_tty=True)
    args.update(kwargs)
    assert ga.attest_interactive_cli(**args) is False, what
    assert not (tmp_path / "interactive-session.json").exists()
    assert ga.NONCE_ENV not in os.environ


def test_gateway_is_never_attested_and_a_leftover_remote_ask_is_inert(tmp_path, no_atexit, caplog):
    run = tmp_path / "run"
    run.mkdir()
    (run / "ask-allowlist.json").write_text("{}", encoding="utf-8")  # stale file from an older version
    with caplog.at_level("WARNING", logger=ga.logger.name):
        assert ga.attest_gateway_process(config_path=_config(tmp_path, GOOD), directory=run) is False
    assert sum("approvals.remote_ask is no longer supported" in r.getMessage() for r in caplog.records) == 1
    assert not (run / "ask-allowlist.json").exists()      # the guard keeps denying
    assert not (run / "interactive-session.json").exists()
    assert ga.NONCE_ENV not in os.environ


def test_gateway_without_remote_ask_is_quiet_and_unattested(tmp_path, no_atexit, caplog):
    with caplog.at_level("WARNING", logger=ga.logger.name):
        assert ga.attest_gateway_process(config_path=_config(tmp_path, "approvals:\n  mode: manual\n"), directory=tmp_path / "run") is False
    assert not caplog.records
    assert not (tmp_path / "run" / "interactive-session.json").exists()


def test_cli_and_gateway_records_coexist_and_expired_ones_are_dropped(tmp_path):
    ga.write_attestation("n" * 20, pid=111, directory=tmp_path, now=1_000.0)
    ga.write_attestation("m" * 20, pid=222, directory=tmp_path, now=1_000.0 + 10)
    pids = sorted(r["pid"] for r in json.loads((tmp_path / "interactive-session.json").read_text())["sessions"])
    assert pids == [111, 222]
    ga.write_attestation("o" * 20, pid=333, directory=tmp_path, now=1_000.0 + ga.ATTESTATION_TTL_S + 100)
    pids = sorted(r["pid"] for r in json.loads((tmp_path / "interactive-session.json").read_text())["sessions"])
    assert pids == [333]
    ga.remove_attestation(pid=333, directory=tmp_path)
    assert not (tmp_path / "interactive-session.json").exists()


def test_concurrent_launchers_keep_each_others_attestation(tmp_path):
    """The read-modify-write is locked, so launchers starting together never drop one another's record."""
    import threading
    barrier = threading.Barrier(8)

    def start(pid):
        barrier.wait()
        ga.write_attestation(f"nonce-{pid:02d}" * 3, pid=pid, directory=tmp_path, now=1_000.0)

    workers = [threading.Thread(target=start, args=(pid,)) for pid in range(100, 108)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    pids = sorted(r["pid"] for r in json.loads((tmp_path / "interactive-session.json").read_text())["sessions"])
    assert pids == list(range(100, 108))


def test_a_planted_lock_link_is_refused_and_its_target_is_left_alone(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    (tmp_path / "interactive-session.json.lock").symlink_to(victim)
    with pytest.raises(OSError):
        ga.write_attestation("n" * 20, pid=111, directory=tmp_path, now=1_000.0)
    ga.remove_attestation(pid=111, directory=tmp_path)
    assert victim.read_text(encoding="utf-8") == "keep me"
    assert not (tmp_path / "interactive-session.json").exists()
