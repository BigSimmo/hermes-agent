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


def test_loads_a_valid_block(tmp_path):
    cfg = ga.load_remote_ask_config(_config(tmp_path, GOOD))
    assert cfg == ga.RemoteAskConfig((TG,), (SMS,))


def test_telegram_only_is_valid(tmp_path):
    cfg = ga.load_remote_ask_config(_config(tmp_path, f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n"))
    assert cfg == ga.RemoteAskConfig((TG,), ())


@pytest.mark.parametrize("body", [
    "",                                                                                       # empty
    "approvals:\n  mode: manual\n",                                                           # no block
    "approvals:\n  remote_ask:\n",                                                            # null block
    "approvals:\n  remote_ask: {}\n",                                                         # empty block
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: []\n",                                # empty list
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: '{TG}'\n",                            # not a list
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: [12345]\n",                           # non-string id
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: [' {TG}']\n",                         # padded id
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}', '{TG}']\n",                  # repeated id
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    everyone: true\n",      # unknown key
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n  remote_ask:\n    sms_numbers: ['{SMS}']\n",  # duplicate key
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    telegram_chat_ids: ['x']\n",             # duplicate inner key
    f"x: &a\n  telegram_chat_ids: ['{TG}']\napprovals:\n  remote_ask: *a\n",                  # alias
    f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n---\napprovals: {{}}\n",    # two documents
    "approvals: [\n",                                                                          # malformed
    "- just\n- a list\n",                                                                      # wrong shape
])
def test_anything_not_exactly_right_is_no_config(tmp_path, body):
    assert ga.load_remote_ask_config(_config(tmp_path, body)) is None


def test_missing_file_is_no_config(tmp_path):
    assert ga.load_remote_ask_config(tmp_path / "nope.yaml") is None


def test_allowlist_file_format_matches_what_the_guard_reads(tmp_path):
    path = ga.write_ask_allowlist(ga.RemoteAskConfig((TG,), (SMS,)), tmp_path)
    assert path.name == "ask-allowlist.json"
    assert json.loads(path.read_text()) == {"version": 1, "telegram": {"chat_ids": [TG]}, "sms": {"numbers": [SMS]}}
    path = ga.write_ask_allowlist(ga.RemoteAskConfig((TG,), ()), tmp_path)
    assert json.loads(path.read_text()) == {"version": 1, "telegram": {"chat_ids": [TG]}}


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


def test_gateway_attested_only_with_a_valid_remote_ask_block(tmp_path, no_atexit):
    cfg_path = _config(tmp_path, GOOD)
    run = tmp_path / "run"
    assert ga.attest_gateway_process(config_path=cfg_path, directory=run) is True
    assert json.loads((run / "ask-allowlist.json").read_text())["telegram"]["chat_ids"] == [TG]
    assert (run / "interactive-session.json").exists()
    os.environ.pop(ga.NONCE_ENV, None)
    # Config becomes invalid: the stale allowlist is removed so the guard keeps denying.
    bad = _config(tmp_path, "approvals:\n  remote_ask:\n    telegram_chat_ids: ['a']\n    telegram_chat_ids: ['b']\n")
    assert ga.attest_gateway_process(config_path=bad, directory=run) is False
    assert not (run / "ask-allowlist.json").exists()
    assert ga.NONCE_ENV not in os.environ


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


def test_repo_contains_no_real_looking_ids():
    """The routing and attestation modules must not embed ids or numbers of their own."""
    import re
    root = Path(ga.__file__).parent
    for name in ("guard_attestation.py", "approval_routing.py"):
        text = (root / name).read_text(encoding="utf-8")
        assert not re.search(r"\+\d{8,}", text) and not re.search(r"\b\d{9,}\b", text), name


def test_own_emails_are_read_lowercased_and_are_optional(tmp_path):
    body = f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    own_emails: ['Own.Address@Example.invalid', 'second@example.invalid']\n"
    cfg = ga.load_remote_ask_config(_config(tmp_path, body))
    assert cfg.own_emails == ("own.address@example.invalid", "second@example.invalid")
    assert ga.load_remote_ask_config(_config(tmp_path, GOOD)).own_emails == ()


@pytest.mark.parametrize("value", ["'one@example.invalid'", "[]", "[12]", "['not an address']", "['a@example.invalid', 'a@example.invalid']"])
def test_unusable_own_emails_mean_none_but_do_not_disable_remote_asks(tmp_path, value):
    body = f"approvals:\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    own_emails: {value}\n"
    cfg = ga.load_remote_ask_config(_config(tmp_path, body))
    assert cfg is not None and cfg.own_emails == ()


def test_own_emails_never_reach_the_guard_allowlist(tmp_path):
    cfg = ga.RemoteAskConfig((TG,), (SMS,), ("own.address@example.invalid",))
    path = ga.write_ask_allowlist(cfg, tmp_path)
    assert "own" not in path.read_text() and "example" not in path.read_text()
