"""Tests for Telegram owner-approval intake on the shared ai-rules signed record (JOSA-1126).

All Telegram ids, endpoints, and signing keys in this file are synthetic/throwaway.
Set ``AI_RULES_DIR`` to a checkout of BigSimmo/ai-rules (PR 648+658) to run the full
end-to-end suite against the real ``channel_approval.py`` and ``approval_record.py``.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from enum import Enum
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent import owner_approval_intake as oai
from gateway.config import Platform
from gateway.platforms.event import MessageEvent, MessageType
from gateway.run_inbound import GatewayInboundMixin
from gateway.session import SessionSource
from hermes_cli.config_defaults import DEFAULT_CONFIG

# Synthetic ids and endpoints only — never put real owner ids or live hosts in repo/tests.
OWNER_ID = "1000001"
STRANGER_ID = "2000002"
BOT_ID = "3000003"
GROUP_CHAT_ID = "-1001234567890"
PAPERCLIP_URL = "https://paperclip.example.invalid"
HUB_URL = "https://hub.example.invalid"

NOW = dt.datetime(2026, 12, 19, 10, 30, 0, tzinfo=dt.timezone.utc)
ASKED_AT = (NOW - dt.timedelta(minutes=2)).isoformat()
SENT_EPOCH = int((NOW - dt.timedelta(minutes=1)).timestamp())


def _find_ai_rules_dir() -> str:
    for env_key in ("AI_RULES_DIR", "AI_RULES_GUARD_DIR"):
        candidate = os.environ.get(env_key, "").strip()
        if candidate and (Path(candidate) / "channel_approval.py").is_file() and (Path(candidate) / "approval_record.py").is_file():
            return candidate
    return ""


AI_RULES_DIR = _find_ai_rules_dir()
requires_ai_rules = pytest.mark.skipif(
    not AI_RULES_DIR,
    reason="set AI_RULES_DIR to an ai-rules checkout containing channel_approval.py and approval_record.py",
)


def _write_test_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return key


def _write_allowlist(path: Path, telegram_ids: list[str]) -> Path:
    path.write_text(json.dumps({"telegram": telegram_ids}), encoding="utf-8")
    return path


def _tg_update(
    *,
    text: str = "yes, restart it",
    from_id: int | str = int(OWNER_ID),
    chat_id: int | str = int(OWNER_ID),
    chat_type: str = "private",
    message_id: int = 42,
    date: int = SENT_EPOCH,
    from_is_bot: bool = False,
    via_bot: dict[str, Any] | None = None,
    forward_origin: dict[str, Any] | None = None,
    forward_from: dict[str, Any] | None = None,
    edit_date: int | None = None,
    reply_to_message: dict[str, Any] | None = None,
    envelope_key: str = "message",
) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "message_id": message_id,
        "from": {"id": from_id, "is_bot": from_is_bot},
        "chat": {"id": chat_id, "type": chat_type},
        "date": date,
        "text": text,
    }
    if via_bot is not None:
        msg["via_bot"] = via_bot
    if forward_origin is not None:
        msg["forward_origin"] = forward_origin
    if forward_from is not None:
        msg["forward_from"] = forward_from
    if edit_date is not None:
        msg["edit_date"] = edit_date
    if reply_to_message is not None:
        msg["reply_to_message"] = reply_to_message
    return {"update_id": 9001, envelope_key: msg}


def _pending(**overrides: Any) -> oai.PendingOwnerRequest:
    base: dict[str, Any] = dict(
        request_id="req-synthetic-1",
        channel="telegram",
        chat_id=OWNER_ID,
        asked_at=ASKED_AT,
        target="test-service-x",
        step="restart",
        question="Restart test service X?",
        asked_by="hermes-local",
        issue_id="JOSA-9999",
        hard_line=None,
        ask_message_id="40",
    )
    base.update(overrides)
    return oai.PendingOwnerRequest(**base)


@pytest.fixture
def intake_env(tmp_path: Path):
    """Build a self-contained synthetic config, signing key, allowlist, store, and HTTP spy."""
    key_path = tmp_path / "test-signing-key.pem"
    key = _write_test_key(key_path)
    allowlist_path = _write_allowlist(tmp_path / "allowlist.json", [OWNER_ID])
    store_path = tmp_path / "records.jsonl"
    posts: list[dict[str, Any]] = []

    def fake_http_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        posts.append({
            "url": url,
            "headers": dict(headers),
            "json": json.loads(body.decode("utf-8")),
            "timeout": timeout,
        })
        return 200, b'{"ok":true}'

    def make_config(**overrides: Any) -> oai.OwnerIntakeConfig:
        base: dict[str, Any] = dict(
            enabled=True,
            taken_by="hermes-local",
            ai_rules_path=AI_RULES_DIR,
            allowlist_path=str(allowlist_path),
            signing_key_path=str(key_path),
            key_id="k1",
            record_store_path=str(store_path),
            paperclip_endpoint=PAPERCLIP_URL,
            hub_endpoint=HUB_URL,
        )
        base.update(overrides)
        return oai.OwnerIntakeConfig(**base)

    return SimpleNamespace(
        tmp_path=tmp_path,
        key=key,
        public_keys={"k1": key.public_key()},
        key_path=key_path,
        allowlist_path=allowlist_path,
        store_path=store_path,
        posts=posts,
        http_post=fake_http_post,
        make_config=make_config,
    )


def _read_store(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# 1. Config defaults & schema hygiene (no real values, default off)
# ---------------------------------------------------------------------------


def test_default_config_has_owner_intake_keys_only_and_is_default_off():
    owner_intake = DEFAULT_CONFIG["approvals"]["owner_intake"]
    assert owner_intake["enabled"] is False
    for key in (
        "taken_by",
        "ai_rules_path",
        "allowlist_path",
        "signing_key_path",
        "record_store_path",
        "paperclip_endpoint",
        "hub_endpoint",
    ):
        assert key in owner_intake, f"missing config key: {key}"
        assert owner_intake[key] == "", f"config key {key} must be empty in repo defaults"


def test_load_intake_config_defaults_off_when_missing_or_malformed(tmp_path: Path):
    cfg_missing = oai.load_intake_config(tmp_path / "does-not-exist.yaml")
    assert cfg_missing.enabled is False

    bad_yaml = tmp_path / "config.yaml"
    bad_yaml.write_text("approvals: [\nbroken", encoding="utf-8")
    assert oai.load_intake_config(bad_yaml).enabled is False

    str_false = tmp_path / "str-false.yaml"
    str_false.write_text("approvals:\n  owner_intake:\n    enabled: 'false'\n", encoding="utf-8")
    assert oai.load_intake_config(str_false).enabled is False


def test_old_approval_routing_remains_absent():
    with pytest.raises(ImportError):
        __import__("agent.approval_routing")


# ---------------------------------------------------------------------------
# 2. Missing ai-rules checkout path -> refuse and log one line
# ---------------------------------------------------------------------------


def test_missing_ai_rules_path_refuses_and_logs_one_line(intake_env, caplog):
    cfg = intake_env.make_config(ai_rules_path=str(intake_env.tmp_path / "no-such-ai-rules"))
    with caplog.at_level("WARNING", logger=oai.logger.name):
        outcome = oai.handle_telegram_update(
            _tg_update(text="yes, restart it"),
            _pending(),
            config=cfg,
            http_post=intake_env.http_post,
            now=NOW,
        )
    assert outcome.status == "unavailable"
    assert outcome.code == "ai-rules-missing"
    assert outcome.record is None
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    assert len(caplog.records) == 1
    assert "yes, restart it" not in caplog.records[0].getMessage()


# ---------------------------------------------------------------------------
# 3. Raw Telegram update -> ChannelEvent field mapping
# ---------------------------------------------------------------------------


@requires_ai_rules
def test_build_channel_event_maps_raw_telegram_update_fields():
    ca = oai.load_channel_approval(AI_RULES_DIR)
    raw = _tg_update(
        text="yes, proceed",
        from_id=int(OWNER_ID),
        chat_id=int(OWNER_ID),
        chat_type="private",
        message_id=77,
        date=SENT_EPOCH,
        forward_origin={"type": "user", "date": SENT_EPOCH - 10},
        via_bot={"id": int(BOT_ID), "is_bot": True},
        edit_date=SENT_EPOCH + 5,
        reply_to_message={"message_id": 40, "text": "Restart test service X?"},
    )
    ev = oai.build_channel_event(ca, raw, ask_message_id="40", request_id="req-synthetic-1")
    assert ev.channel == "telegram"
    assert ev.sender_id == OWNER_ID
    assert ev.chat_id == OWNER_ID
    assert ev.chat_type == "private"
    assert ev.message_id == "77"
    assert ev.text == "yes, proceed"
    assert ev.sent_at == dt.datetime.fromtimestamp(SENT_EPOCH, tz=dt.timezone.utc).isoformat()
    assert ev.forwarded is True
    assert ev.via_bot is True
    assert ev.edited is True
    assert ev.reply_to == "req-synthetic-1"
    assert ev.inbound is True


@requires_ai_rules
def test_build_channel_event_handles_ptb_message_object():
    class FakeChatType(Enum):
        PRIVATE = "private"

    ca = oai.load_channel_approval(AI_RULES_DIR)
    ptb_msg = SimpleNamespace(
        message_id=88,
        from_user=SimpleNamespace(id=int(OWNER_ID), is_bot=False),
        chat=SimpleNamespace(id=int(OWNER_ID), type=FakeChatType.PRIVATE),
        date=dt.datetime.fromtimestamp(SENT_EPOCH, tz=dt.timezone.utc),
        text="yes, restart it",
        forward_origin=None,
        forward_from=None,
        via_bot=None,
        edit_date=None,
        reply_to_message=SimpleNamespace(message_id=40),
    )
    ev = oai.build_channel_event(ca, ptb_msg, ask_message_id="40", request_id="req-synthetic-1")
    assert ev.sender_id == OWNER_ID
    assert ev.chat_id == OWNER_ID
    assert ev.chat_type == "private"
    assert ev.message_id == "88"
    assert ev.text == "yes, restart it"
    assert ev.forwarded is False
    assert ev.via_bot is False
    assert ev.edited is False
    assert ev.reply_to == "req-synthetic-1"
    assert ev.inbound is True


# ---------------------------------------------------------------------------
# 4. End-to-end intake against real ai-rules channel_approval.take_approval
# ---------------------------------------------------------------------------


@requires_ai_rules
@pytest.mark.parametrize("taken_by", ["hermes-local", "hermes-cloud"])
def test_owner_dm_writes_one_signed_record_and_calls_both_sinks(intake_env, taken_by):
    cfg = intake_env.make_config(taken_by=taken_by)
    pending = _pending(asked_by=taken_by)
    raw = _tg_update(text="yes, restart it", reply_to_message={"message_id": 40})

    outcome = oai.handle_telegram_update(raw, pending, config=cfg, http_post=intake_env.http_post, now=NOW)
    assert outcome.status == "accepted"
    assert outcome.record is not None
    assert outcome.record["taken_by"] == taken_by

    records = _read_store(intake_env.store_path)
    assert len(records) == 1
    rec = records[0]
    assert rec == outcome.record

    # Verify cryptographic signature with approval_record.verify()
    import approval_record as ar
    verified = ar.verify(
        rec,
        {"target": "test-service-x", "step": "restart"},
        public_keys=intake_env.public_keys,
        agent="openclaw-cloud",
        now=NOW,
    )
    assert verified["ok"] is True

    # Both sinks called once with exact carrier contracts
    assert len(intake_env.posts) == 2
    by_url = {p["url"]: p for p in intake_env.posts}

    pc_url = f"{PAPERCLIP_URL}/api/issues/JOSA-9999/comments"
    hub_url = f"{HUB_URL}/api/approvals"
    assert pc_url in by_url
    assert hub_url in by_url

    pc_body = by_url[pc_url]["json"]["body"]
    assert pc_body.startswith("[OWNER-APPROVAL v2] ")
    assert "\n" not in pc_body
    assert json.loads(pc_body.removeprefix("[OWNER-APPROVAL v2] ")) == rec
    assert by_url[hub_url]["json"] == rec

    # Idempotent replay of the exact same update: still 1 record and no duplicate sink calls
    again = oai.handle_telegram_update(raw, pending, config=cfg, http_post=intake_env.http_post, now=NOW)
    assert again.status == "accepted"
    assert again.record == rec
    assert len(_read_store(intake_env.store_path)) == 1
    assert len(intake_env.posts) == 2


@requires_ai_rules
def test_hub_sink_is_skipped_when_not_configured(intake_env):
    cfg = intake_env.make_config(hub_endpoint="")
    outcome = oai.handle_telegram_update(
        _tg_update(text="yes, restart it"),
        _pending(),
        config=cfg,
        http_post=intake_env.http_post,
        now=NOW,
    )
    assert outcome.status == "accepted"
    assert len(_read_store(intake_env.store_path)) == 1
    assert len(intake_env.posts) == 1
    assert intake_env.posts[0]["url"] == f"{PAPERCLIP_URL}/api/issues/JOSA-9999/comments"


@requires_ai_rules
@pytest.mark.parametrize(
    "label, update_kwargs, expected_code, secret_words",
    [
        ("stranger id", dict(from_id=int(STRANGER_ID), chat_id=int(STRANGER_ID), text="yes, UNIQUE_STRANGER_WORDS"), "sender-not-allowlisted", "UNIQUE_STRANGER_WORDS"),
        ("forwarded (forward_origin)", dict(forward_origin={"type": "user", "date": SENT_EPOCH - 5}, text="yes, UNIQUE_FWD_ORIGIN"), "forwarded", "UNIQUE_FWD_ORIGIN"),
        ("forwarded (empty forward_origin)", dict(forward_origin={}, text="yes, UNIQUE_FWD_EMPTY"), "forwarded", "UNIQUE_FWD_EMPTY"),
        ("forwarded (forward_from)", dict(forward_from={"id": int(OWNER_ID), "is_bot": False}, text="yes, UNIQUE_FWD_FROM"), "forwarded", "UNIQUE_FWD_FROM"),
        ("group chat", dict(chat_id=int(GROUP_CHAT_ID), chat_type="group", text="yes, UNIQUE_GROUP_WORDS"), "not-private-chat", "UNIQUE_GROUP_WORDS"),
        ("supergroup chat", dict(chat_id=int(GROUP_CHAT_ID), chat_type="supergroup", text="yes, UNIQUE_SUPERGROUP"), "not-private-chat", "UNIQUE_SUPERGROUP"),
        ("edited (edit_date)", dict(edit_date=SENT_EPOCH + 10, text="yes, UNIQUE_EDIT_DATE"), "edited", "UNIQUE_EDIT_DATE"),
        ("edited (edited_message)", dict(envelope_key="edited_message", text="yes, UNIQUE_EDITED_ENV"), "edited", "UNIQUE_EDITED_ENV"),
        ("bot (from.is_bot)", dict(from_is_bot=True, text="yes, UNIQUE_FROM_BOT"), "bot-author", "UNIQUE_FROM_BOT"),
        ("bot (via_bot)", dict(via_bot={"id": int(BOT_ID), "is_bot": True}, text="yes, UNIQUE_VIA_BOT"), "bot-author", "UNIQUE_VIA_BOT"),
        ("bot (empty via_bot)", dict(via_bot={}, text="yes, UNIQUE_VIA_BOT_EMPTY"), "bot-author", "UNIQUE_VIA_BOT_EMPTY"),
        ("curly-apostrophe don't", dict(text="yes, don\u2019t restart it UNIQUE_CURLY"), "not-affirmative", "UNIQUE_CURLY"),
        ("reply_to wrong message", dict(reply_to_message={"message_id": 999}, text="yes, UNIQUE_WRONG_REPLY"), "reply-to-mismatch", "UNIQUE_WRONG_REPLY"),
    ],
)
def test_refused_updates_produce_no_record_no_sinks_and_never_log_words(
    intake_env, caplog, label, update_kwargs, expected_code, secret_words
):
    cfg = intake_env.make_config()
    raw = _tg_update(**update_kwargs)
    with caplog.at_level("DEBUG", logger=oai.logger.name):
        outcome = oai.handle_telegram_update(raw, _pending(), config=cfg, http_post=intake_env.http_post, now=NOW)
    assert outcome.status == "declined", label
    assert outcome.code == expected_code, label
    assert outcome.record is None, label
    assert _read_store(intake_env.store_path) == [], label
    assert intake_env.posts == [], label

    # Logged with code only — never the owner's words
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert expected_code in logged, label
    assert secret_words not in logged, label
    assert "don\u2019t" not in logged, label
    if outcome.reply_text:
        assert secret_words not in outcome.reply_text, label


@requires_ai_rules
def test_hard_line_bare_yes_refused_and_explicit_words_accepted(intake_env, caplog):
    cfg = intake_env.make_config()
    hard_pending = _pending(
        target="wa-health-mail",
        step="send-reply",
        question="Send the WA Health reply to Dr Smith?",
        hard_line="wa-health-send",
    )

    with caplog.at_level("DEBUG", logger=oai.logger.name):
        refused = oai.handle_telegram_update(
            _tg_update(text="yes", message_id=50),
            hard_pending,
            config=cfg,
            http_post=intake_env.http_post,
            now=NOW,
        )
    assert refused.status == "declined"
    assert refused.code == "hard-line-needs-explicit-words"
    assert refused.record is None
    assert refused.reply_text is not None
    assert "Send the WA Health reply to Dr Smith?" in refused.reply_text
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "hard-line-needs-explicit-words" in logged

    accepted = oai.handle_telegram_update(
        _tg_update(text="Yes, send the WA Health reply to Dr Smith", message_id=51),
        hard_pending,
        config=cfg,
        http_post=intake_env.http_post,
        now=NOW,
    )
    assert accepted.status == "accepted"
    assert accepted.record is not None
    assert accepted.record["risk"] == "hard_line"
    assert accepted.record["kind"] == "typed"
    assert len(_read_store(intake_env.store_path)) == 1
    assert len(intake_env.posts) == 2


@requires_ai_rules
def test_non_inbound_text_is_always_refused(intake_env):
    cfg = intake_env.make_config()
    outcome = oai.handle_telegram_update(
        _tg_update(text="yes, restart it"),
        _pending(),
        config=cfg,
        inbound=False,
        http_post=intake_env.http_post,
        now=NOW,
    )
    assert outcome.status == "declined"
    assert outcome.code == "not-inbound"
    assert outcome.record is None
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []


# ---------------------------------------------------------------------------
# 5. Gateway run_inbound.py hook (default-off flag)
# ---------------------------------------------------------------------------


class _FakeGateway(GatewayInboundMixin):
    def __init__(self, *, intake_config: oai.OwnerIntakeConfig, pending_store: oai.PendingRequestStore):
        self._owner_approval_config = intake_config
        self._owner_approval_pending_store = pending_store

    def _peek_session_state(self, _key: str):
        return None


def _make_gateway_event(raw_message: Any, *, text: str = "yes, restart it", internal: bool = False) -> tuple[MessageEvent, SessionSource]:
    source = SessionSource(
        platform=Platform.TELEGRAM,
        chat_id=OWNER_ID,
        chat_type="dm",
        user_id=OWNER_ID,
        message_id="42",
    )
    event = MessageEvent(
        text=text,
        message_type=MessageType.TEXT,
        user_id=OWNER_ID,
        source=source,
        raw_message=raw_message,
        message_id="42",
        internal=internal,
    )
    return event, source


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_hook_flag_off_does_no_intake(intake_env):
    pending_store = oai.PendingRequestStore()
    pending_store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(enabled=False), pending_store=pending_store)
    event, source = _make_gateway_event(_tg_update(text="yes, restart it"))

    with patch.object(oai, "handle_telegram_update", wraps=oai.handle_telegram_update) as spy:
        reply = await gw._hm_pending_reply_intercepts(event, source, "telegram:dm:1000001")

    assert reply is None
    spy.assert_not_called()
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    assert pending_store.get_for_chat("telegram", OWNER_ID) is not None


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_hook_flag_on_records_owner_dm_and_clears_pending(intake_env):
    pending_store = oai.PendingRequestStore()
    pending_store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(enabled=True), pending_store=pending_store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="yes, restart it"))

    reply = await gw._hm_pending_reply_intercepts(event, source, "telegram:dm:1000001")

    assert reply is not None
    assert "ch-" in reply
    assert len(_read_store(intake_env.store_path)) == 1
    assert len(intake_env.posts) == 2
    assert pending_store.get_for_chat("telegram", OWNER_ID) is None


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_hook_flag_on_declined_keeps_pending_and_asks_again(intake_env, caplog):
    pending_store = oai.PendingRequestStore()
    pending_store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(enabled=True), pending_store=pending_store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="yes, don\u2019t do it SECRET_PHRASE"))

    with caplog.at_level("DEBUG", logger=oai.logger.name):
        reply = await gw._hm_pending_reply_intercepts(event, source, "telegram:dm:1000001")

    assert reply is not None
    assert "Restart test service X?" in reply
    assert "SECRET_PHRASE" not in reply
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    assert pending_store.get_for_chat("telegram", OWNER_ID) is not None
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "not-affirmative" in logged
    assert "SECRET_PHRASE" not in logged


@requires_ai_rules
def test_partial_sink_failure_retries_only_missing_sink_with_same_record(intake_env):
    cfg = intake_env.make_config()
    calls: list[str] = []
    hub_attempts = {"n": 0}

    def flaky_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
        calls.append(url)
        if url.endswith("/api/approvals"):
            hub_attempts["n"] += 1
            if hub_attempts["n"] == 1:
                raise OSError("http-503")
        return intake_env.http_post(url, headers, body, timeout)

    raw = _tg_update(text="yes, restart it", message_id=61)
    first = oai.handle_telegram_update(raw, _pending(), config=cfg, http_post=flaky_post, now=NOW)
    assert first.status == "delivery_failed"
    assert first.record is not None
    assert first.failed_sinks == {"hub": "OSError"}
    assert len(_read_store(intake_env.store_path)) == 1
    assert len(calls) == 2

    second = oai.handle_telegram_update(raw, _pending(), config=cfg, http_post=flaky_post, now=NOW)
    assert second.status == "accepted"
    assert second.record == first.record
    assert len(_read_store(intake_env.store_path)) == 1
    # Only the hub sink was retried; Paperclip was not called twice
    assert calls.count(f"{PAPERCLIP_URL}/api/issues/JOSA-9999/comments") == 1
    assert calls.count(f"{HUB_URL}/api/approvals") == 2


def test_load_intake_config_refreshes_when_file_changes(tmp_path: Path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("approvals:\n  owner_intake:\n    enabled: false\n", encoding="utf-8")
    assert oai.load_intake_config(cfg_file).enabled is False

    cfg_file.write_text(
        "approvals:\n  owner_intake:\n    enabled: true\n    taken_by: hermes-cloud\n",
        encoding="utf-8",
    )
    reloaded = oai.load_intake_config(cfg_file)
    assert reloaded.enabled is True
    assert reloaded.taken_by == "hermes-cloud"


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_hook_lets_slash_commands_pass_through(intake_env):
    pending_store = oai.PendingRequestStore()
    pending_store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(enabled=True), pending_store=pending_store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW

    for cmd_text in ("/status", "/approve req-synthetic-1"):
        event, source = _make_gateway_event(_tg_update(text=cmd_text), text=cmd_text)
        reply = await gw._hm_pending_reply_intercepts(event, source, "telegram:dm:1000001")
        assert reply is None, cmd_text

    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    assert pending_store.get_for_chat("telegram", OWNER_ID) is not None


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_hook_rejects_internal_and_missing_raw_message(intake_env):
    pending_store = oai.PendingRequestStore()
    pending_store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(enabled=True), pending_store=pending_store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW

    ev_internal, src_internal = _make_gateway_event(_tg_update(text="yes, restart it"), internal=True)
    assert await gw._hm_pending_reply_intercepts(ev_internal, src_internal, "telegram:dm:1000001") is None

    ev_no_raw, src_no_raw = _make_gateway_event(None, text="yes, restart it", internal=False)
    assert await gw._hm_pending_reply_intercepts(ev_no_raw, src_no_raw, "telegram:dm:1000001") is None

    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []


# ---------------------------------------------------------------------------
# 6. JOSA-1163: ambiguity, expiry, takeover filter, fail-closed, ask wiring
# ---------------------------------------------------------------------------


def _store_with(*reqs: oai.PendingOwnerRequest) -> oai.PendingRequestStore:
    store = oai.PendingRequestStore()
    for r in reqs:
        store.register(r)
    return store


def test_two_pending_without_reply_is_ambiguous_and_reply_selects_one():
    a = _pending(request_id="req-a", ask_message_id="40")
    b = _pending(request_id="req-b", ask_message_id="41")
    store = _store_with(a, b)
    assert store.get_for_chat("telegram", OWNER_ID, now=NOW) is None
    assert store.lookup_for_chat("telegram", OWNER_ID, now=NOW) == (None, True)
    assert store.get_for_chat("telegram", OWNER_ID, reply_to_message_id="40", now=NOW) is a
    assert store.get_for_chat("telegram", OWNER_ID, reply_to_message_id="req-b", now=NOW) is b
    # a reply to some other message still does not pick one
    assert store.lookup_for_chat("telegram", OWNER_ID, reply_to_message_id="999", now=NOW) == (None, True)


def test_single_pending_still_resolves_without_reply():
    a = _pending()
    assert _store_with(a).get_for_chat("telegram", OWNER_ID, now=NOW) is a


def test_pending_expires_after_24h_and_is_dropped():
    fresh = _pending(request_id="fresh", asked_at=(NOW - dt.timedelta(hours=23)).isoformat())
    stale = _pending(request_id="stale", asked_at=(NOW - dt.timedelta(hours=24, seconds=1)).isoformat())
    store = _store_with(stale, fresh)
    # the stale one is dropped, so the fresh one is no longer ambiguous
    assert store.get_for_chat("telegram", OWNER_ID, now=NOW) is fresh
    assert [r.request_id for r in store.list_pending()] == ["fresh"]
    later = NOW + dt.timedelta(hours=2)
    assert store.get_for_chat("telegram", OWNER_ID, now=later) is None
    assert store.list_pending() == []


def test_pending_with_unusable_asked_at_is_dropped():
    for bad in ("not-a-date", "2026-12-19T10:00:00", ""):
        store = _store_with(_pending(asked_at=bad))
        assert store.get_for_chat("telegram", OWNER_ID, now=NOW) is None
        assert store.list_pending() == []


@pytest.mark.parametrize("text", ["yes", "Yes, restart it", "ok", "approved", "no", "No, don\u2019t", "don't", "cancel that", "go ahead"])
def test_is_decision_text_true(text):
    assert oai.is_decision_text(text)


@pytest.mark.parametrize("text", ["", "   ", "what is the weather", "tell me about yesterday", "restart it", "nothing much", None, "x" * 500])
def test_is_decision_text_false(text):
    assert not oai.is_decision_text(text)


@requires_ai_rules
@pytest.mark.parametrize("exc_factory", [
    lambda ca: OSError("SECRET_PHRASE disk"),
    lambda ca: ca.ar.Refused("bad-record", "SECRET_PHRASE"),
    lambda ca: ValueError("SECRET_PHRASE"),
])
def test_unexpected_errors_fail_closed_and_log_only_type(intake_env, caplog, exc_factory):
    cfg = intake_env.make_config()
    ca = oai.load_channel_approval(AI_RULES_DIR)

    def boom(*a, **k):
        raise exc_factory(ca)

    with patch.object(ca, "take_approval", boom), caplog.at_level("DEBUG", logger=oai.logger.name):
        outcome = oai.handle_telegram_update(
            _tg_update(text="yes, restart it"), _pending(), config=cfg, http_post=intake_env.http_post, now=NOW)
    assert outcome.status == "unavailable"
    assert outcome.record is None
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "SECRET_PHRASE" not in logged
    assert any(n in logged for n in ("OSError", "Refused", "ValueError"))
    assert intake_env.posts == []


@requires_ai_rules
def test_corrupt_record_store_fails_closed(intake_env):
    intake_env.store_path.write_text("{not json\n\x00\x01garbage\n", encoding="utf-8")
    outcome = oai.handle_telegram_update(
        _tg_update(text="yes, restart it"), _pending(), config=intake_env.make_config(),
        http_post=intake_env.http_post, now=NOW)
    assert outcome.status == "unavailable"
    assert intake_env.posts == []


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_ambiguous_bare_yes_declined_without_record(intake_env):
    store = _store_with(_pending(request_id="req-a", ask_message_id="40"), _pending(request_id="req-b", ask_message_id="41"))
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="yes"), text="yes")
    reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is not None and "ambiguous-pending" in reply
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    assert len(store.list_pending()) == 2


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_reply_to_one_of_two_records_that_one(intake_env):
    store = _store_with(_pending(request_id="req-a", ask_message_id="40"), _pending(request_id="req-b", ask_message_id="41"))
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    raw = _tg_update(text="yes, restart it", reply_to_message={"message_id": 41})
    event, source = _make_gateway_event(raw)
    reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is not None and "Approval recorded" in reply
    assert [r.request_id for r in store.list_pending()] == ["req-a"]
    assert len(_read_store(intake_env.store_path)) == 1


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_unrelated_text_passes_to_agent_while_pending(intake_env):
    store = _store_with(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    with patch.object(oai, "handle_telegram_update", wraps=oai.handle_telegram_update) as spy:
        event, source = _make_gateway_event(_tg_update(text="what is the weather today"), text="what is the weather today")
        assert await gw._hm_pending_reply_intercepts(event, source, "k") is None
        spy.assert_not_called()
        # a reply to the ask, even with other words, IS taken over (and declined: not affirmative)
        raw = _tg_update(text="what is the weather today", reply_to_message={"message_id": 40})
        event, source = _make_gateway_event(raw, text="what is the weather today")
        reply = await gw._hm_pending_reply_intercepts(event, source, "k")
        spy.assert_called_once()
    assert reply is not None
    assert _read_store(intake_env.store_path) == []
    assert len(store.list_pending()) == 1


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_negative_text_is_taken_over(intake_env):
    store = _store_with(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="no, do not"), text="no, do not")
    reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is not None
    assert _read_store(intake_env.store_path) == []


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_unexpected_error_fails_closed_to_agent(intake_env, caplog):
    store = _store_with(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="yes"), text="yes")
    with patch.object(oai, "handle_telegram_update", side_effect=RuntimeError("SECRET_PHRASE")), \
            caplog.at_level("DEBUG", logger=oai.logger.name):
        assert await gw._hm_pending_reply_intercepts(event, source, "k") is None
    assert "SECRET_PHRASE" not in "\n".join(r.getMessage() for r in caplog.records)
    assert len(store.list_pending()) == 1


def _ask_kwargs(store, **over):
    base = dict(
        config=oai.OwnerIntakeConfig(enabled=True), channel="telegram", chat_id=OWNER_ID, chat_type="dm",
        request_id="req-w1", ask_message_id="77", question="Run test command?", target="test-pattern",
        step="run-command", asked_by="hermes-local", issue_id="JOSA-9999", store=store, now=NOW)
    base.update(over)
    return base


def test_register_owner_ask_registers_private_telegram_ask():
    store = oai.PendingRequestStore()
    req = oai.register_owner_ask(**_ask_kwargs(store))
    assert req is not None
    assert store.get_for_chat("telegram", OWNER_ID, reply_to_message_id="77", now=NOW) is req
    assert (req.question, req.target, req.step, req.issue_id) == ("Run test command?", "test-pattern", "run-command", "JOSA-9999")


@pytest.mark.parametrize("over", [
    dict(config=oai.OwnerIntakeConfig(enabled=False)),
    dict(channel="discord"),
    dict(chat_type="group"),
    dict(chat_id=GROUP_CHAT_ID),
    dict(issue_id=""),
    dict(request_id=""),
    dict(question=""),
])
def test_register_owner_ask_is_inert_when_unsafe(over):
    store = oai.PendingRequestStore()
    assert oai.register_owner_ask(**_ask_kwargs(store, **over)) is None
    assert store.list_pending() == []


def test_turn_runner_registers_ask_only_when_enabled(monkeypatch):
    from gateway.run_turn_runner import TurnRunner
    store = oai.PendingRequestStore()
    monkeypatch.setattr(oai, "_DEFAULT_PENDING_STORE", store)
    source = SimpleNamespace(platform=Platform.TELEGRAM, chat_id=OWNER_ID, chat_type="dm")
    runner = SimpleNamespace(_ctx=SimpleNamespace(source=source))
    data = {"request_id": "req-w2", "pattern_key": "p", "issue_id": "JOSA-9999"}

    monkeypatch.setattr(oai, "load_intake_config", lambda *a, **k: oai.OwnerIntakeConfig(enabled=False))
    TurnRunner._register_owner_ask(runner, data, "desc", "cmd", 55)
    assert store.list_pending() == []

    monkeypatch.setattr(oai, "load_intake_config", lambda *a, **k: oai.OwnerIntakeConfig(enabled=True))
    TurnRunner._register_owner_ask(runner, data, "desc", "cmd", 55)
    [req] = store.list_pending()
    assert (req.request_id, req.ask_message_id, req.chat_id) == ("req-w2", "55", OWNER_ID)

    runner._ctx.source = SimpleNamespace(platform=Platform.DISCORD, chat_id=OWNER_ID, chat_type="dm")
    store.clear("req-w2")
    TurnRunner._register_owner_ask(runner, data, "desc", "cmd", 55)
    assert store.list_pending() == []
