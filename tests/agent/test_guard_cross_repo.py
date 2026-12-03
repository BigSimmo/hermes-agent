"""Cross-repo fixture: the run files this launcher writes are exactly what ai-rules' shared guard reads.

Runs the real ``shared-guard-adapter.mjs`` as a child of the test process (so its parent pid is this process, like a
Hermes hook). Set ``AI_RULES_GUARD_DIR`` to a checkout of BigSimmo/ai-rules that contains the remote-ask guard
(ai-rules #168). Skipped otherwise. All ids are fakes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent import guard_attestation as ga

GUARD_DIR = os.environ.get("AI_RULES_GUARD_DIR", "")
ADAPTER = Path(GUARD_DIR) / "shared-guard-adapter.mjs" if GUARD_DIR else None
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(not (ADAPTER and ADAPTER.exists() and NODE), reason="set AI_RULES_GUARD_DIR (ai-rules #168) and install node")

TG = "FAKE-TG-CHAT-0001"
SMS = "+15550100001"
GATED = {"tool_name": "terminal", "args": {"command": "CLAUDE_ALLOW_GATEWAY_RESTART=1 hermes gateway restart"}}
CONFIG = (f"approvals:\n  mode: manual\n  remote_ask:\n    telegram_chat_ids: ['{TG}']\n    sms_numbers: ['{SMS}']\n")


def _hook(home: Path, payload: dict, env: dict) -> tuple[int, dict]:
    full = {k: v for k, v in os.environ.items() if not k.startswith(("HERMES_", "SHARED_GUARD_"))}
    full.update({"HERMES_HOME": str(home), "SHARED_GUARD_LOG": str(home / "guard.log"), "SHARED_GUARD_YAML_PYTHON": sys.executable,
                 "HOME": str(home), "USERPROFILE": str(home), **env})
    proc = subprocess.run([NODE, str(ADAPTER)], input=json.dumps(payload), capture_output=True, text=True, env=full, timeout=60)
    return proc.returncode, json.loads(proc.stdout or "{}")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setattr(ga.atexit, "register", lambda *a, **k: None)
    monkeypatch.delenv(ga.NONCE_ENV, raising=False)
    (tmp_path / "config.yaml").write_text(CONFIG, encoding="utf-8")
    yield tmp_path
    os.environ.pop(ga.NONCE_ENV, None)


def _origin(platform: str, ident: str, chat_type: str = "dm") -> dict:
    return {"platform": platform, "chat_type": chat_type, "chat_id": ident, "user_id": ident}


def test_gateway_files_let_the_guard_ask_for_the_own_chat_and_number(home):
    assert ga.attest_gateway_process() is True
    nonce = os.environ[ga.NONCE_ENV]
    assert (home / "run" / "ask-allowlist.json").exists() and (home / "run" / "interactive-session.json").exists()
    env = {ga.NONCE_ENV: nonce, "HERMES_GATEWAY_SESSION": "1", "HERMES_EXEC_ASK": "1"}
    for platform, ident in (("telegram", TG), ("sms", SMS)):
        code, out = _hook(home, {**GATED, "extra": {"kanban_task_id": None, "session_origin": _origin(platform, ident)}}, env)
        assert (code, out.get("action")) == (0, "approve"), (platform, out)


@pytest.mark.parametrize("origin", [_origin("telegram", "FAKE-TG-CHAT-9999"), _origin("telegram", TG, "group"),
                                    _origin("sms", "+15550100999"), _origin("discord", TG), _origin("", "")])
def test_other_origins_deny(home, origin):
    ga.attest_gateway_process()
    env = {ga.NONCE_ENV: os.environ[ga.NONCE_ENV], "HERMES_GATEWAY_SESSION": "1", "HERMES_EXEC_ASK": "1"}
    code, out = _hook(home, {**GATED, "extra": {"session_origin": origin}}, env)
    assert (code, out.get("action")) == (2, "block")


def test_interactive_cli_files_let_the_guard_ask(home):
    assert ga.attest_interactive_cli(env={}, stdin_tty=True, stdout_tty=True) is True
    env = {ga.NONCE_ENV: os.environ[ga.NONCE_ENV], "HERMES_INTERACTIVE": "1"}
    code, out = _hook(home, GATED, env)
    assert (code, out.get("action")) == (0, "approve")


def test_without_the_launcher_files_the_guard_denies(home):
    code, out = _hook(home, {**GATED, "extra": {"session_origin": _origin("telegram", TG)}},
                      {ga.NONCE_ENV: "x" * 24, "HERMES_GATEWAY_SESSION": "1"})
    assert (code, out.get("action")) == (2, "block")


def test_removed_allowlist_denies_again(home):
    ga.attest_gateway_process()
    ga.remove_ask_allowlist()
    env = {ga.NONCE_ENV: os.environ[ga.NONCE_ENV], "HERMES_GATEWAY_SESSION": "1"}
    code, out = _hook(home, {**GATED, "extra": {"session_origin": _origin("telegram", TG)}}, env)
    assert (code, out.get("action")) == (2, "block")
