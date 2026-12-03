"""The shell-hook payload carries the gateway-bound origin of the inbound message, never environment values."""

from __future__ import annotations

import json

from agent import shell_hooks
from gateway import session_context as sc


def _payload():
    return json.loads(shell_hooks._serialize_payload("pre_tool_call", {"tool_name": "terminal", "args": {"command": "echo hi"}, "session_id": "s"}))


def test_environment_never_supplies_the_origin(monkeypatch):
    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "telegram")
    monkeypatch.setenv("HERMES_SESSION_CHAT_ID", "FAKE-TG-CHAT-0001")
    monkeypatch.setenv("HERMES_SESSION_USER_ID", "FAKE-TG-CHAT-0001")
    monkeypatch.setenv("HERMES_SESSION_CHAT_TYPE", "dm")
    assert _payload()["extra"]["session_origin"] == {"platform": "", "chat_type": "", "chat_id": "", "user_id": ""}


def test_gateway_bound_values_reach_the_payload():
    tokens = sc.set_session_vars(platform="telegram", chat_id="FAKE-TG-CHAT-0001", chat_type="dm", user_id="FAKE-TG-CHAT-0001")
    try:
        assert _payload()["extra"]["session_origin"] == {
            "platform": "telegram", "chat_type": "dm", "chat_id": "FAKE-TG-CHAT-0001", "user_id": "FAKE-TG-CHAT-0001"}
    finally:
        sc.clear_session_vars(tokens)
    assert _payload()["extra"]["session_origin"]["platform"] == ""


def test_tool_args_cannot_set_it():
    payload = json.loads(shell_hooks._serialize_payload(
        "pre_tool_call", {"tool_name": "terminal", "args": {"session_origin": {"platform": "telegram"}}, "session_id": "s"}))
    assert payload["extra"]["session_origin"]["platform"] == ""
    assert payload["tool_input"]["session_origin"] == {"platform": "telegram"}  # stays an argument, not the origin
