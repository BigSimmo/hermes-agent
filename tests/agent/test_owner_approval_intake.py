"""Tests for Telegram owner-approval intake on the shared ai-rules signed record (JOSA-1126).

All Telegram ids, endpoints, and signing keys in this file are synthetic/throwaway.
Set ``AI_RULES_DIR`` to a checkout of BigSimmo/ai-rules (PR 648+658) to run the full
end-to-end suite against the real ``channel_approval.py`` and ``approval_record.py``.
"""

from __future__ import annotations

import dataclasses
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
from gateway.run_busy import GatewayBusySessionMixin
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

NOW = dt.datetime(2026, 12, 19, 10, 30, 0, tzinfo=dt.UTC)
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
    assert ev.sent_at == dt.datetime.fromtimestamp(SENT_EPOCH, tz=dt.UTC).isoformat()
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
        date=dt.datetime.fromtimestamp(SENT_EPOCH, tz=dt.UTC),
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

    # Question words alone never identify a request, even for a hard line.
    unlinked = oai.handle_telegram_update(
        _tg_update(text="Yes, send the WA Health reply to Dr Smith", message_id=52),
        hard_pending,
        config=cfg,
        http_post=intake_env.http_post,
        now=NOW,
    )
    assert unlinked.code == "hard-line-needs-explicit-words" and unlinked.record is None

    # Hard-line direct reply without exact target is refused.
    no_target = oai.handle_telegram_update(
        _tg_update(text="Yes, send the WA Health reply to Dr Smith", message_id=53, reply_to_message={"message_id": 40}),
        hard_pending,
        config=cfg,
        http_post=intake_env.http_post,
        now=NOW,
    )
    assert no_target.code == "hard-line-needs-explicit-words" and no_target.record is None

    accepted = oai.handle_telegram_update(
        _tg_update(text="Yes, send reply wa-health-mail", message_id=51, reply_to_message={"message_id": 40}),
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


def _bind_owner_checks(runner):
    """Give a stand-in runner the gateway's own approval checks."""
    from gateway.run_busy import GatewayBusySessionMixin as Busy
    runner._OWNER_CHECK_WAIT_S = Busy._OWNER_CHECK_WAIT_S
    for name in ("_offer_owner_message", "_withdraw_owner_approval", "_tell_owner"):
        setattr(runner, name, getattr(Busy, name).__get__(runner))


class _FakeGateway(GatewayInboundMixin):
    def __init__(self, *, intake_config: oai.OwnerIntakeConfig, pending_store: oai.PendingRequestStore):
        self._owner_approval_config = intake_config
        self._owner_approval_pending_store = pending_store

    def _peek_session_state(self, _key: str):
        return None

    def _is_session_running(self, _key: str) -> bool:
        return False

    _offer_owner_message = GatewayBusySessionMixin._offer_owner_message
    _withdraw_owner_approval = GatewayBusySessionMixin._withdraw_owner_approval
    _tell_owner = GatewayBusySessionMixin._tell_owner
    _OWNER_CHECK_WAIT_S = GatewayBusySessionMixin._OWNER_CHECK_WAIT_S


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
# 6. Review hardening (B4 / J2b): ambiguity, expiry, narrow takeover, fail-closed, wiring
# ---------------------------------------------------------------------------


class _Clock:
    def __init__(self, start: dt.datetime = NOW):
        self.now = start

    def __call__(self) -> dt.datetime:
        return self.now


def test_pending_requests_expire_after_24h_with_injectable_clock():
    clock = _Clock()
    store = oai.PendingRequestStore(clock=clock)
    store.register(_pending())
    clock.now = NOW + dt.timedelta(hours=23, minutes=59)
    assert store.get_for_chat("telegram", OWNER_ID) is not None
    clock.now = NOW + dt.timedelta(hours=24, seconds=1)
    assert store.get_for_chat("telegram", OWNER_ID) is None
    assert store.list_pending() == []


def test_select_single_pending_bare_yes_is_unchanged():
    store = oai.PendingRequestStore()
    store.register(_pending())
    sel = store.select_for_chat("telegram", OWNER_ID)
    assert sel.pending is not None and not sel.ambiguous


def test_select_multiple_pending_without_matching_reply_is_ambiguous():
    store = oai.PendingRequestStore()
    store.register(_pending(request_id="r1", ask_message_id="40"))
    store.register(_pending(request_id="r2", ask_message_id="41"))
    assert store.select_for_chat("telegram", OWNER_ID).ambiguous
    assert store.select_for_chat("telegram", OWNER_ID, reply_to_message_id="99").ambiguous
    sel = store.select_for_chat("telegram", OWNER_ID, reply_to_message_id="41")
    assert sel.pending is not None and sel.pending.request_id == "r2" and not sel.ambiguous


@pytest.mark.parametrize("text,expected", [
    ("yes", True), ("Yes, restart it", True), ("no", True), ("nope", True),
    ("approve", True), ("deny", True),
    ("what is the weather", False), ("yesterday I went home", False), ("", False),
    ("please look at the logs", False),
])
def test_looks_like_yes_no(text, expected):
    assert oai.looks_like_yes_no(text) is expected


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_ambiguous_pending_bare_yes_declined_no_record(intake_env):
    store = oai.PendingRequestStore()
    store.register(_pending(request_id="r1", ask_message_id="40"))
    store.register(_pending(request_id="r2", ask_message_id="41"))
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="yes"), text="yes")
    reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is not None
    assert _read_store(intake_env.store_path) == []
    assert intake_env.posts == []
    out = oai.handle_chat_update(
        _tg_update(text="yes"), store, config=intake_env.make_config(),
        http_post=intake_env.http_post, now=NOW,
    )
    assert out.status == "declined" and out.code == "ambiguous-pending"


@requires_ai_rules
def test_multiple_pending_reply_to_matching_request_is_accepted(intake_env):
    store = oai.PendingRequestStore()
    store.register(_pending(request_id="r1", ask_message_id="40"))
    store.register(_pending(request_id="r2", ask_message_id="41"))
    raw = _tg_update(text="yes, restart it", reply_to_message={"message_id": 41})
    out = oai.handle_chat_update(raw, store, config=intake_env.make_config(),
                                 http_post=intake_env.http_post, now=NOW)
    assert out is not None and out.status == "accepted"


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_unrelated_owner_message_goes_to_agent(intake_env):
    store = oai.PendingRequestStore()
    store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="what is the weather"), text="what is the weather")
    with patch.object(oai, "handle_telegram_update") as spy:
        reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is None
    spy.assert_not_called()
    assert store.get_for_chat("telegram", OWNER_ID) is not None


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_reply_to_pending_request_is_taken_even_if_not_yes_no(intake_env):
    store = oai.PendingRequestStore()
    store.register(_pending())
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    raw = _tg_update(text="maybe later", reply_to_message={"message_id": 40})
    event, source = _make_gateway_event(raw, text="maybe later")
    reply = await gw._hm_pending_reply_intercepts(event, source, "k")
    assert reply is not None  # taken over (declined, asks again)
    assert _read_store(intake_env.store_path) == []


@requires_ai_rules
@pytest.mark.parametrize("exc", [
    OSError("SECRET_ERR_TEXT"),
    ValueError("SECRET_ERR_TEXT"),
])
def test_unexpected_errors_become_unavailable_and_log_type_only(intake_env, caplog, exc):
    cfg = intake_env.make_config()
    ca = oai.load_channel_approval(AI_RULES_DIR)
    with patch.object(ca, "take_approval", side_effect=exc), caplog.at_level("DEBUG", logger=oai.logger.name):
        out = oai.handle_telegram_update(_tg_update(), _pending(), config=cfg,
                                         http_post=intake_env.http_post, now=NOW)
    assert out.status == "unavailable"
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "SECRET_ERR_TEXT" not in logged
    assert type(exc).__name__ in logged
    assert _read_store(intake_env.store_path) == []


@requires_ai_rules
def test_ar_refused_from_issue_and_corrupt_store_are_unavailable(intake_env, caplog):
    cfg = intake_env.make_config()
    ca = oai.load_channel_approval(AI_RULES_DIR)
    refused = ca.ar.Refused("bad-time", "SECRET_ERR_TEXT")
    with patch.object(ca.ar, "issue", side_effect=refused), caplog.at_level("DEBUG", logger=oai.logger.name):
        out = oai.handle_telegram_update(_tg_update(), _pending(), config=cfg,
                                         http_post=intake_env.http_post, now=NOW)
    assert out.status == "unavailable"
    assert intake_env.posts == []
    assert "SECRET_ERR_TEXT" not in "\n".join(r.getMessage() for r in caplog.records)
    with patch.object(ca, "RecordStore", side_effect=ValueError("SECRET_ERR_TEXT")):
        out = oai.handle_telegram_update(_tg_update(), _pending(), config=cfg,
                                         http_post=intake_env.http_post, now=NOW)
    assert out.status == "unavailable"
    assert intake_env.posts == []


def test_register_from_approval_prompt_flag_off_registers_nothing():
    store = oai.PendingRequestStore()
    rid = oai.register_from_approval_prompt(
        config=oai.OwnerIntakeConfig(enabled=False), store=store, platform="telegram",
        chat_type="dm", chat_id=OWNER_ID, question="Run X?", target="host-a", step="exec",
        risk="low", issue_id="JOSA-1",
    )
    assert rid is None and store.list_pending() == []


def test_register_from_approval_prompt_flag_on_registers_private_telegram_only():
    store = oai.PendingRequestStore()
    cfg = oai.OwnerIntakeConfig(enabled=True)
    kw = dict(config=cfg, store=store, question="Run X?", target="host-a", step="exec",
              risk="low", issue_id="JOSA-1")
    assert oai.register_from_approval_prompt(platform="slack", chat_type="dm", chat_id=OWNER_ID, **kw) is None
    assert oai.register_from_approval_prompt(platform="telegram", chat_type="group", chat_id=OWNER_ID, **kw) is None
    rid = oai.register_from_approval_prompt(platform="telegram", chat_type="dm", chat_id=OWNER_ID, **kw)
    assert rid
    (req,) = store.list_pending()
    assert (req.question, req.target, req.step, req.chat_id) == ("Run X?", "host-a", "exec", OWNER_ID)
    oai.set_pending_ask_message_id(rid, "77", store=store)
    assert store.list_pending()[0].ask_message_id == "77"


def test_register_from_approval_prompt_hard_risk_sets_hard_line():
    store = oai.PendingRequestStore()
    oai.register_from_approval_prompt(
        config=oai.OwnerIntakeConfig(enabled=True), store=store, platform="telegram",
        chat_type="dm", chat_id=OWNER_ID, question="Delete?", target="t", step="s",
        risk="hard_line", issue_id="JOSA-1")
    assert store.list_pending()[0].hard_line


# ---------------------------------------------------------------------------
# 7. PR 7 review fixes: register after confirmed send, short yes/no only, issue_id required
# ---------------------------------------------------------------------------

import concurrent.futures as _cf


class _SendResult:
    def __init__(self, success=True, message_id="555"):
        self.success = success
        self.message_id = message_id


class _ButtonAdapter:
    def __init__(self, result=None, exc=None):
        self._result, self._exc = result, exc
        self.typed_command_prefix = "/"

    def pause_typing_for_chat(self, chat_id): ...

    async def send_exec_approval(self, **kw):
        if self._exc:
            raise self._exc
        return self._result

    async def send(self, chat_id, msg, metadata=None):
        return _SendResult(True, "901")


class _TextAdapter(_ButtonAdapter):
    send_exec_approval = None  # no buttons: plain-text path


def _runner(adapter, monkeypatch, store, *, enabled=True):
    from gateway.run_turn_runner import TurnRunner
    r = TurnRunner.__new__(TurnRunner)
    source = SimpleNamespace(platform=Platform.TELEGRAM, chat_type="dm", chat_id=OWNER_ID)
    r._ctx = SimpleNamespace(source=source, session_key="sk", _status_adapter=adapter,
                             _status_chat_id=OWNER_ID, _status_thread_metadata=None)
    r._close_native_stream_boundary = lambda *a, **k: False

    def _schedule(coro, _msg):
        fut = _cf.Future()
        import asyncio
        try:
            fut.set_result(asyncio.run(coro))
        except Exception as exc:
            fut.set_exception(exc)
        return fut

    r._schedule = _schedule
    monkeypatch.setattr(oai, "_DEFAULT_PENDING_STORE", store)
    monkeypatch.setattr(oai, "load_intake_config", lambda: oai.OwnerIntakeConfig(enabled=enabled))
    observers = []
    import tools.approval as ta
    monkeypatch.setattr(ta, "observe_gateway_settle", lambda sk, rid, obs: observers.append(obs) or True)
    monkeypatch.setattr(ta, "register_gateway_settle", lambda *a: True)
    return r, observers


_DATA = {"request_id": "a1", "command": "ls", "description": "d", "issue_id": "JOSA-9", "timeout_s": 120}


def test_hook_registers_only_after_confirmed_send_with_button_message_id(monkeypatch):
    store = oai.PendingRequestStore()
    r, _ = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    r._render_approval_sync(dict(_DATA))
    (req,) = store.list_pending()
    assert req.ask_message_id == "555" and req.issue_id == "JOSA-9"


def test_hook_registers_with_text_path_message_id(monkeypatch):
    store = oai.PendingRequestStore()
    r, _ = _runner(_TextAdapter(), monkeypatch, store)
    r._render_approval_sync(dict(_DATA))
    (req,) = store.list_pending()
    assert req.ask_message_id == "901"


def test_hook_does_not_register_when_send_fails_or_declined(monkeypatch):
    store = oai.PendingRequestStore()
    r, _ = _runner(_ButtonAdapter(_SendResult(False, None)), monkeypatch, store)
    # button send fails -> text fallback also fails
    r._ctx._status_adapter.send = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    r._render_approval_sync(dict(_DATA))
    assert store.list_pending() == []


def test_hook_clears_pending_when_approval_settles(monkeypatch):
    store = oai.PendingRequestStore()
    r, observers = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    r._render_approval_sync(dict(_DATA))
    assert len(store.list_pending()) == 1 and observers
    for reason in ("resolved", "timeout", "notify_failed"):
        observers[0](reason)
    assert store.list_pending() == []


def test_hook_expiry_capped_at_prompt_timeout(monkeypatch):
    clock = _Clock()
    store = oai.PendingRequestStore(clock=clock)
    r, _ = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    r._render_approval_sync(dict(_DATA))  # timeout_s=120
    clock.now = NOW + dt.timedelta(seconds=119)
    assert len(store.list_pending()) == 1
    clock.now = NOW + dt.timedelta(seconds=121)
    assert store.list_pending() == []


def test_hook_expiry_never_exceeds_24h(monkeypatch):
    clock = _Clock()
    store = oai.PendingRequestStore(clock=clock)
    r, _ = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    r._render_approval_sync({**_DATA, "timeout_s": 10 * 24 * 3600})
    clock.now = NOW + dt.timedelta(hours=24, seconds=1)
    assert store.list_pending() == []


def test_hook_requires_issue_id_and_never_uses_session_key_target(monkeypatch):
    store = oai.PendingRequestStore()
    r, _ = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    r._render_approval_sync({k: v for k, v in _DATA.items() if k != "issue_id"})
    assert store.list_pending() == []
    r._render_approval_sync(dict(_DATA))
    (req,) = store.list_pending()
    assert req.target == "JOSA-9" and "sk" not in req.target


@pytest.mark.parametrize("text,expected", [
    ("yes", True), ("Y", True), ("no.", True), ("n", True), ("approve", True),
    ("deny", True), ("yes please", True),
    ("yes, restart it and also check the logs", False),
    ("no I do not think that is right", False),
    ("approve the deploy then email me", False), ("what is the weather", False),
])
def test_bare_yes_no_for_ambiguous(text, expected):
    assert oai.is_bare_yes_no(text) is expected


def test_ambiguous_long_message_passes_through_to_agent():
    store = oai.PendingRequestStore()
    store.register(_pending(request_id="r1", ask_message_id="40"))
    store.register(_pending(request_id="r2", ask_message_id="41"))
    cfg = oai.OwnerIntakeConfig(enabled=True)
    long_ = "yes, but first tell me which of the two requests this is about"
    assert oai.handle_chat_update(_tg_update(text=long_), store, config=cfg) is None
    out = oai.handle_chat_update(_tg_update(text="yes"), store, config=cfg)
    assert out.status == "declined" and out.code == "ambiguous-pending"


@pytest.mark.parametrize("change", [None, {"command": "rm -rf /tmp/x"}, "gone"], ids=["same", "changed", "gone"])
def test_hook_registered_request_checks_the_live_gateway_approval(monkeypatch, change):
    import tools.approval as ta
    store = oai.PendingRequestStore()
    r, _ = _runner(_ButtonAdapter(_SendResult(True, "555")), monkeypatch, store)
    live = [dict(_DATA)]
    monkeypatch.setattr(ta, "list_gateway_approvals", lambda sk: [dict(d) for d in live] if sk == "sk" else [])
    r._render_approval_sync(dict(_DATA))
    (_req,) = store.list_pending()
    if change == "gone":
        live.clear()
    elif change:
        live[0].update(change)
    seen = []

    def fake_update(raw, pending, **kw):
        action = kw["current_action"]
        digest = action and oai.compute_action_digest(channel="telegram", chat_id=pending.chat_id, **action)
        seen.append(digest == pending.action_digest)
        return oai.IntakeOutcome(status="declined")

    monkeypatch.setattr(oai, "handle_telegram_update", fake_update)
    msg = {"message": {"message_id": 1, "chat": {"id": OWNER_ID}, "text": "yes",
                       "reply_to_message": {"message_id": "555"}}}
    assert oai.handle_chat_update(msg, store, config=oai.OwnerIntakeConfig(enabled=True)) is not None
    assert seen == [change is None]


@pytest.mark.parametrize("text", ["yes", "ok", "approve", "always"])
def test_unlinked_affirmative_never_reaches_legacy_approval_while_owner_request_waits(monkeypatch, text):
    import asyncio
    import tools.approval as ta
    from gateway.run_busy import GatewayBusySessionMixin as Busy

    store = oai.PendingRequestStore()
    store.register(oai.PendingOwnerRequest(
        request_id="r1", channel="telegram", chat_id=OWNER_ID, asked_at=oai._utcnow().isoformat(),
        target="hermes-exec", step="exec-approval", question="d: ls", asked_by="hermes-local", issue_id="JOSA-9",
    ))
    approved: list[str] = []

    async def approve(event):
        approved.append(event.text)

    async def no_intake(event, source):
        return None

    runner = SimpleNamespace(
        _owner_approval_config=oai.OwnerIntakeConfig(enabled=True), _owner_approval_pending_store=store,
        _plaintext_approval_words=lambda: {text: ("approve", "")}, _handle_approve_command=approve,
        _handle_deny_command=approve, _hm_owner_approval_reply=no_intake, _delivery_adapter_for=lambda s: None,
    )
    runner._owner_intake_pending = lambda source: Busy._owner_intake_pending(runner, source)
    _bind_owner_checks(runner)
    monkeypatch.setattr(ta, "has_blocking_approval", lambda key: True)
    event = SimpleNamespace(allow_gateway_control=True, text=text,
                            source=SimpleNamespace(platform=Platform.TELEGRAM, chat_id=OWNER_ID))
    assert asyncio.run(Busy._route_plaintext_approval_while_busy(runner, event, "sk")) is False
    assert approved == []
    store.clear("r1")
    assert asyncio.run(Busy._route_plaintext_approval_while_busy(runner, event, "sk")) is True
    assert len(approved) == 1


@pytest.mark.parametrize("text,target,step,hard,expected", [
    ("yes go ahead with the merge", "BigSimmo/x#12", "merge", None, False),
    ("yes restart test service", "hermes-exec", "exec-approval", None, False),
    ("approve hermes exec approval", "hermes-exec", "exec-approval", None, False),
    ("yes, restart it", "test-service-x", "restart", "hard-line", False),
    ("yes, restart it", "test-service-x", "restart", None, True),
    ("yes, restart test-service-x", "test-service-x", "restart", "hard-line", True),
    ("yes, test-service-x", "test-service-x", "restart", "hard-line", False),
    ("yes, delete test-service-x", "test-service-x", "restart", "hard-line", False),
    ("yes, delete-guard", "delete-guard", "delete", "hard-line", False),
    ("yes, delete delete-guard", "delete-guard", "delete", "hard-line", True),
    ("yes, exec approval prod-db", "prod-db", "exec approval", "hard-line", False),
    ("yes, run action prod-db", "prod-db", "run-action", "hard-line", False),
    ("please merge PR 12", "BigSimmo/x#12", "merge", None, True),
])
def test_only_real_identification_names_a_request(text, target, step, hard, expected):
    req = oai.PendingOwnerRequest(
        request_id="r", channel="telegram", chat_id=OWNER_ID, asked_at="", target=target, step=step,
        question="Restart test service X?", asked_by="hermes-local", issue_id="JOSA-9", hard_line=hard,
    )
    assert oai._names_request(text, req) is expected


# ---------------------------------------------------------------------------
# 8. EF-owned-072: the ask names its task and exact command, and a direct reply is signed for that and nothing else
# ---------------------------------------------------------------------------


class _RecordingAdapter(_ButtonAdapter):
    def __init__(self):
        super().__init__(_SendResult(True, "555"))
        self.asked = []

    async def send_exec_approval(self, **kw):
        self.asked.append(kw["description"])
        return self._result


def _ask(monkeypatch, env, **data):
    """Send one ask through the gateway's own send path; returns (what was shown, the pending store)."""
    store = oai.PendingRequestStore()
    adapter = _RecordingAdapter()
    r, _ = _runner(adapter, monkeypatch, store)
    import tools.approval as ta
    monkeypatch.setattr(ta, "list_gateway_approvals", lambda sk: [{**_DATA, **data}])
    r._render_approval_sync({**_DATA, **data})
    return adapter.asked[0], store


def _answer(env, store, text, *, message_id, reply_to="555"):
    now = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=30)
    update = _tg_update(text=text, message_id=message_id, date=int(now.timestamp()) - 5,
                        reply_to_message={"message_id": int(reply_to)} if reply_to else None)
    return oai.handle_chat_update(update, store, config=env.make_config(), http_post=env.http_post, now=now), now


@requires_ai_rules
def test_direct_reply_signs_the_task_and_exact_command(intake_env, monkeypatch):
    import hashlib
    command = "systemctl restart made-up-service"
    shown, store = _ask(monkeypatch, intake_env, command=command, description="service restart")
    step = "cmd:" + hashlib.sha256(command.encode()).hexdigest()
    assert "JOSA-9" in shown and step[:16] in shown
    out, now = _answer(intake_env, store, "yes", message_id=61)
    assert out.status == "accepted" and out.record["scope"] == {"targets": ["JOSA-9"], "steps": [step]}
    ar = oai.load_channel_approval(AI_RULES_DIR).ar
    check = lambda req: ar.verify(out.record, req, public_keys=intake_env.public_keys, agent="hermes-cloud", now=now)
    assert check({"target": "JOSA-9", "step": step})["ok"]
    for other in ({"target": "JOSA-10", "step": step}, {"target": "JOSA-9", "step": oai.command_step(command + " --now")}):
        with pytest.raises(ar.Refused):
            check(other)


@requires_ai_rules
@pytest.mark.parametrize("data", [{"risk": "hard_line"}, {"risk": "hard_line", "hard_line": "unrecoverable-delete"}, {}])
def test_hard_line_takes_words_naming_the_command_and_nothing_vaguer(intake_env, monkeypatch, data):
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool delete bucket photos-old", description="permanent removal", **data)
    for n, vague in enumerate(("yes", "yes JOSA-9", "yes, approve the hermes exec approval", "yes delete", "yes, go ahead please")):
        out, _ = _answer(intake_env, store, vague, message_id=70 + n)
        assert (out.status, out.code) == ("declined", "hard-line-needs-explicit-words"), vague
    out, _ = _answer(intake_env, store, "yes, delete the bucket photos-old", message_id=80)
    assert out.status == "accepted" and out.record["risk"] == "hard_line"


@requires_ai_rules
@pytest.mark.parametrize("reply", [
    "yes, delete the bucket photos-old", "yes, delete bucket photos-old and photos-new", "yes, delete the bucket photos",
    "yes, delete everything apart from the bucket photos-new", "yes, delete the bucket photos-new tomorrow",
    "yes, don't delete the bucket photos-new", "yes, permanent removal", "yes, bucket photos-new delete",
    "yes, made-up-tool delete bucket photos-old", "yes, made-up-tool delete bucket photos-new-2",
    "yes, made-up-tool delete bucket photos-new and photos-old", "made-up-tool delete bucket photos-new", "no, made-up-tool delete bucket photos-new",
])
def test_hard_line_yes_naming_something_else_is_refused(intake_env, monkeypatch, reply):
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool delete bucket photos-new", description="permanent removal", risk="hard_line")
    out, _ = _answer(intake_env, store, reply, message_id=81)
    assert out.status == "declined" and _read_store(intake_env.store_path) == []
    assert "\nyes, made-up-tool delete bucket photos-new\n" in out.reply_text or "Not approved" in out.reply_text and ("no" in reply or "don't" in reply)
    out, _ = _answer(intake_env, store, "yes, delete the bucket photos-new", message_id=82)
    assert out.status == "accepted" and out.record["words"] == "yes, delete the bucket photos-new"


@requires_ai_rules
@pytest.mark.parametrize("reply", ["yes", "yes please", "Ok", "go ahead", "Go ahead.", "run it", "Run it please", "yes, run it"])
def test_plain_direct_yes_is_enough_for_an_ordinary_command_only(intake_env, monkeypatch, reply):
    _, store = _ask(monkeypatch, intake_env, command="systemctl restart made-up-service", description="service restart")
    out, _ = _answer(intake_env, store, reply, message_id=90)
    assert out.status == "accepted" and out.record["words"] == reply


@requires_ai_rules
@pytest.mark.parametrize("reply", ["yes", "yes please", "ok", "go ahead", "run it", "yes, run it"])
def test_plain_yes_is_never_enough_for_a_hard_line(intake_env, monkeypatch, reply):
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool delete bucket photos-old", description="permanent removal", risk="hard_line")
    out, _ = _answer(intake_env, store, reply, message_id=91)
    assert out.status == "declined" and _read_store(intake_env.store_path) == []


@requires_ai_rules
@pytest.mark.parametrize("reply", ["yes, restart it", "run it later", "run it?", "don't run it", "run it tomorrow", "run it on other-service"])
def test_refused_ordinary_reply_shows_words_that_then_work(intake_env, monkeypatch, reply):
    _, store = _ask(monkeypatch, intake_env, command="systemctl restart made-up-service", description="service restart")
    out, _ = _answer(intake_env, store, reply, message_id=92)
    assert out.status == "declined" and _read_store(intake_env.store_path) == []
    if reply == "yes, restart it":
        shown = [line for line in out.reply_text.splitlines() if line.lower().startswith("yes")]
        assert shown, out.reply_text
        out, _ = _answer(intake_env, store, shown[0], message_id=93)
        assert out.status == "accepted"


@requires_ai_rules
def test_ordinary_yes_naming_another_thing_is_refused(intake_env, monkeypatch):
    _, store = _ask(monkeypatch, intake_env, command="systemctl restart made-up-service", description="service restart")
    out, _ = _answer(intake_env, store, "yes, restart other-service", message_id=83)
    assert (out.status, out.code) == ("declined", "target-mismatch")
    out, _ = _answer(intake_env, store, "yes, restart made-up-service", message_id=84)
    assert out.status == "accepted" and out.record["risk"] == "low"


@requires_ai_rules
@pytest.mark.parametrize("command,reply", [
    ("rm -rf /srv/old", "yes, rm -rf /srv/old"),
    ("rm -rf /srv/old", "Yes approve: `rm -rf /srv/old`."),
    ('made-up-tool --force "old thing"', "yes, made-up-tool \u2014force \u201cold thing\u201d"),  # as a phone types it
    ("made-up-tool stop --no-wait", "yes, made-up-tool stop --no-wait"),
    ("made-up-tool rotate widgets", "yes, made-up-tool rotate widgets"),
])
def test_hard_line_takes_the_exact_command(intake_env, monkeypatch, command, reply):
    _, store = _ask(monkeypatch, intake_env, command=command, description="note: delete in root path", risk="hard_line")
    out, _ = _answer(intake_env, store, reply, message_id=85)
    assert (out.status, out.code) == ("accepted", "ok")
    assert (out.record["risk"], out.record["words"]) == ("hard_line", reply)
    assert out.record["scope"] == {"targets": ["JOSA-9"], "steps": [oai.command_step(command)]}


@requires_ai_rules
@pytest.mark.parametrize("reply", ["yes", "yes, delete it", "yes, delete in root path", "yes, rm -rf /srv/older", "yes, rm -rf /srv", "yes, rm -rf /srv/old/keep", "yes, rm -rf /srv/OLD"])
def test_forced_delete_is_a_hard_line_even_when_nobody_marked_it(intake_env, monkeypatch, reply):
    _, store = _ask(monkeypatch, intake_env, command="rm -rf /srv/old", description="delete in root path")
    out, _ = _answer(intake_env, store, reply, message_id=86)
    assert out.status == "declined"


@requires_ai_rules
def test_typing_the_command_passes_none_of_the_other_checks(intake_env, monkeypatch):
    _, store = _ask(monkeypatch, intake_env, command="rm -rf /srv/old", description="delete in root path", risk="hard_line")
    out, _ = _answer(intake_env, store, "yes, rm -rf /srv/old", message_id=87, reply_to="554")
    assert out is None or out.status == "declined"
    other = _tg_update(text="yes, rm -rf /srv/old", message_id=88, from_id="1000009", date=int(dt.datetime.now(dt.UTC).timestamp()) + 5,
                       reply_to_message={"message_id": 555})
    out = oai.handle_chat_update(other, store, config=intake_env.make_config(), http_post=intake_env.http_post,
                                 now=dt.datetime.now(dt.UTC) + dt.timedelta(seconds=10))
    assert out is None or out.status == "declined"
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool resume agent", description="x", risk="hard_line")
    out, _ = _answer(intake_env, store, "yes, made-up-tool resume agent", message_id=89)
    assert (out.status, out.code) == ("declined", "estop-josh-only")


@requires_ai_rules
def test_hard_line_of_no_known_kind_needs_the_command(intake_env, monkeypatch):
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool rotate widgets", description="widgets", risk="hard_line")
    out, _ = _answer(intake_env, store, "yes, rotate the widgets with made up tool", message_id=90)
    assert (out.status, out.code) == ("declined", "hard-line-needs-explicit-words")
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool rotate widgets", description="widgets", risk="hard_line", step="rotate-widgets")
    out, _ = _answer(intake_env, store, "yes, rotate the widgets", message_id=91)
    assert (out.status, out.code) == ("declined", "unknown-hard-line")


@requires_ai_rules
def test_ask_again_says_which_message_to_reply_to(intake_env, monkeypatch):
    _, store = _ask(monkeypatch, intake_env, command="made-up-tool delete bucket photos-old", description="permanent removal")
    out, _ = _answer(intake_env, store, "yes", message_id=95)
    assert "JOSA-9 itself, not to this message" in out.reply_text and "photos-old" in out.reply_text


@requires_ai_rules
@pytest.mark.parametrize("command,partial,whole", [
    ("made-up-tool delete bucket photos-old photos-new", ["yes, delete photos-new", "yes, delete bucket photos-old", "yes, delete bucket photos-new photos-old"],
     "yes, delete the bucket photos-old and photos-new"),
    ("made-up-tool delete bucket photos photos", ["yes, delete bucket photos"], None),
    ("made-up-tool delete bucket photos --all-versions", ["yes, delete bucket photos"], None),
    ("made-up-tool delete bucket .", ["yes, delete bucket"], None),
    ("made-up-tool delete bucket photos*", ["yes, delete bucket photos"], None),
    ("made-up-tool delete bucket photos-old\nmade-up-tool delete bucket photos-new", ["yes, delete bucket photos-old", "yes, made-up-tool delete bucket photos-new"], None),
    ("rm -rf /srv/a && rm -rf /srv/b", ["yes, rm -rf /srv/a", "yes, rm -rf /srv/b", "yes, rm -rf /srv/a and /srv/b"], None),
    ("rm -rf /srv/a; made-up-tool stop", ["yes, rm -rf /srv/a", "yes, made-up-tool stop"], None),
    ("rm -rf /srv/a /srv/b", ["yes, rm -rf /srv/a", "yes, rm -rf /srv/b", "yes, delete /srv/a /srv/b"], "yes, rm -rf /srv/a and /srv/b"),
])
def test_hard_line_yes_must_name_every_part(intake_env, monkeypatch, command, partial, whole):
    _, store = _ask(monkeypatch, intake_env, command=command, description="delete in root path", risk="hard_line")
    for n, reply in enumerate(partial):
        out, _ = _answer(intake_env, store, reply, message_id=100 + n)
        assert out.status == "declined", reply
    assert _read_store(intake_env.store_path) == []
    out, _ = _answer(intake_env, store, whole or f"yes, {command}", message_id=110)
    assert (out.status, out.record["scope"]["steps"]) == ("accepted", [oai.command_step(command)])


@requires_ai_rules
@pytest.mark.parametrize("command,reply,taken", [
    ("rm -f main", "yes, rm -f main.go", False),
    ("rm -f main", "yes, rm -f main:y", False),
    ("rm -f main", "yes, rm -f main,a", False),
    ("rm -rf /srv/old", "yes, rm -rf /srv/old.go", False),
    ("rm -rf /srv/old", "yes, rm -rf /srv/old.a", False),
    ("rm -rf /srv/old", "yes, sudo.rm -rf /srv/old", False),
    ("rm -f main", "yes, rm -f main.", True),
    ("rm -f main", "yes, rm -f main, thanks!", True),
    ("rm -f main", 'yes: "rm -f main".', True),
])
def test_typed_command_ends_where_the_command_ends(intake_env, monkeypatch, command, reply, taken):
    _, store = _ask(monkeypatch, intake_env, command=command, description="delete")
    out, _ = _answer(intake_env, store, reply, message_id=120)
    assert (out.status == "accepted") is taken


@requires_ai_rules
@pytest.mark.parametrize("command,hard", [
    ("docker run --rm -it made-up-image", False), ("made-up-tool --rm --name x", False), ("made-up-tool confirm -v", False),
    ("rm /srv/old -rf", True), ("sudo rm /srv/old -r -f", True), ("/bin/rm -rf /srv/old", True), ("ls; rm /srv/old --recursive", True),
])
def test_which_commands_count_as_a_delete(intake_env, monkeypatch, command, hard):
    _, store = _ask(monkeypatch, intake_env, command=command, description="made-up step")
    out, _ = _answer(intake_env, store, "yes", message_id=130)
    assert out.status == ("declined" if hard else "accepted")
    if not hard:
        assert out.record["risk"] == "low"


def test_ask_is_unchanged_when_the_intake_is_off_or_has_no_task(monkeypatch):
    for enabled, data in ((False, _DATA), (True, {k: v for k, v in _DATA.items() if k != "issue_id"})):
        adapter = _RecordingAdapter()
        r, _ = _runner(adapter, monkeypatch, oai.PendingRequestStore(), enabled=enabled)
        r._render_approval_sync(dict(data))
        assert adapter.asked == ["d"]


# ---------------------------------------------------------------------------
# 9. A refusal shows words that really work
# ---------------------------------------------------------------------------

_COMMANDS = [
    "rm -rf /srv/old", 'rm -rf "/srv/old thing"', "rm -rf '/srv/it'\\''s old'", "rm -rf /srv/a && rm -rf /srv/b; echo done",
    "rm -rf /srv/{a,b}/*.bak ~/x[1]", "rm -f a_b_c *d* __e__ ~~f~~ ||g||", "rm -rf /srv/caf\u00e9/\u65e5\u672c\u8a9e/\U0001f4c1",
    "rm -rf C:\\old\\new\\`tick`", "echo ```x``` && rm -rf /srv/y", "rm -rf /srv/a\nrm -rf /srv/b\n", "rm  -rf   /srv/two  spaces",
    "rm -rf /srv/what?", "rm -rf /srv/no-not-stop --no-wait", "rm -rf # Title [x](https://example.invalid/a_b)", "rm -f a | tee b | cat",
    "rm -rf /srv/\u201ccurly\u201d\u2014dash", "rm -rf $HOME/.cache <a >b", "yes | rm -r -i yes", "rm -f https://github.com/made/up/pull/12",
    "made-up-tool delete bucket photos-old --all-versions", "rm -f " + " ".join(f"/srv/data/file-{n:04}" for n in range(130)),
    "rm -rf /srv/" + "\U0001f4c1" * 1500, "made-up-tool drop table josh said ok", "rm -f main.",
]


def _shown_words(reply_text):
    """What Telegram displays in the reply's code block, after the adapter's own formatting."""
    import re
    from plugins.platforms.telegram.adapter import TelegramAdapter
    sent = TelegramAdapter.format_message(TelegramAdapter.__new__(TelegramAdapter), reply_text)
    assert len(sent.encode("utf-16-le")) // 2 <= TelegramAdapter.MAX_MESSAGE_LENGTH
    block = re.search(r"```\n(.*)\n```", sent, re.DOTALL)
    return re.sub(r"\\([\\`])", r"\1", block.group(1)) if block else None


@requires_ai_rules
@pytest.mark.parametrize("n", range(len(_COMMANDS)))
def test_words_shown_after_a_refusal_are_accepted(intake_env, monkeypatch, n):
    command = _COMMANDS[n]
    _, store = _ask(monkeypatch, intake_env, command=command, description="delete: for good", risk="hard_line")
    (req,) = store.list_pending()
    refused, _ = _answer(intake_env, store, "yes", message_id=200)
    assert (refused.status, refused.code) == ("declined", "hard-line-needs-explicit-words")
    words = _shown_words(refused.reply_text)
    assert words == "yes, " + " ".join(req.question.partition(": ")[2].split())
    out, _ = _answer(intake_env, store, words, message_id=201)
    assert out.status == "accepted" and out.record["scope"]["steps"] == [oai.command_step(command)]


@requires_ai_rules
@pytest.mark.parametrize("command", ["rm -rf /srv/" + "a" * 4000, "made-up-tool resume agent --force", "rm -f " + "\\" * 1800])
def test_refusal_says_plainly_when_no_words_would_work(intake_env, monkeypatch, command):
    _, store = _ask(monkeypatch, intake_env, command=command, description="delete", risk="hard_line")
    out, _ = _answer(intake_env, store, "yes", message_id=202)
    assert out.status == "declined" and _shown_words(out.reply_text) is None
    assert "No typed reply can approve" in out.reply_text or "cannot be approved" in out.reply_text


@requires_ai_rules
@pytest.mark.parametrize("target,step,question,hard", [
    ("photos-old", "delete", "Delete the bucket photos-old?", "unrecoverable-delete"),
    ("wa-health-mail", "send-reply", "Send the WA Health reply?", "wa-health-send"),
    ("BigSimmo/x#12", "merge", "Merge it?", "secrets"), ("test-service-x", "restart", "Restart it?", "new-spend"),
    ("prod-db", "exec-approval", "Drop prod-db?", "unrecoverable-delete"), ("photos-old", "delete", "?", "made-up-kind"),
])
def test_words_shown_for_other_hard_lines(intake_env, target, step, question, hard):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(_pending(target=target, step=step, question=question, hard_line=hard))
    say = lambda text, mid: oai.handle_chat_update(
        _tg_update(text=text, message_id=mid, reply_to_message={"message_id": 40}), store,
        config=intake_env.make_config(), http_post=intake_env.http_post, now=NOW)
    refused = say("yes", 203)
    assert refused.status == "declined"
    words = _shown_words(refused.reply_text)
    if step == "exec-approval" or hard == "made-up-kind":
        assert words is None and "No typed reply can approve" in refused.reply_text
    else:
        assert say(words, 204).status == "accepted", words


# ---------------------------------------------------------------------------
# 10. Taking back a yes
# ---------------------------------------------------------------------------


def _approved(env, *targets, restart=False, http_post=None, **pending):
    """One recorded yes per target, asked in messages 40, 41... and answered in 50, 51...; returns (say, store)."""
    store = oai.PendingRequestStore(clock=lambda: NOW)

    def say(text, message_id, reply_to=None, now=NOW, **kw):
        if reply_to is not None:
            kw["reply_to_message"] = {"message_id": reply_to} if isinstance(reply_to, int) else {"message_id": 999, "text": reply_to}
        return oai.handle_chat_update(_tg_update(text=text, message_id=message_id, **kw), box[0],
                                      config=env.make_config(), http_post=http_post or env.http_post, now=now)

    box = [store]
    for n, target in enumerate(targets or ("test-service-x",)):
        store.register(_pending(request_id=f"req-{n}", target=target, question=f"Restart {target}?", ask_message_id=str(40 + n), **pending))
        assert say("yes", 50 + n, 40 + n).status in ("accepted", "delivery_failed")
    if restart:
        box[0] = oai.PendingRequestStore(clock=lambda: NOW)
    env.posts.clear()
    return say, box[0]


def _live(env):
    """What a reader of Hermes's record file can still use: the records the shared check accepts."""
    ar = oai.load_channel_approval(AI_RULES_DIR).ar
    usable = []
    for rec in _read_store(env.store_path):
        try:
            ar.verify(rec, {"target": rec["scope"]["targets"][0], "step": rec["scope"]["steps"][0]},
                      public_keys=env.public_keys, agent="hermes-cloud", now=NOW)
            usable.append(rec["scope"]["targets"][0])
        except ar.Refused:
            pass
    return usable


@requires_ai_rules
@pytest.mark.parametrize("text", [
    "no", "No.", "stop", "STOP!", "cancel", "cancel that", "please cancel it", "wait", "hold on", "actually no", "don\u2019t", "don't do it",
    "never mind", "changed my mind", "I take it back", "undo", "ok stop", "yes, cancel that approval", "\U0001f44e", "no thanks",
    "cancel test-service-x", "don't restart test-service-x", "cancel all", "can you cancel that approval please",
    "do not run that", "let's not do that", "no. I said no!", "deny",
])
def test_a_clear_no_cancels_the_recorded_yes(intake_env, text):
    say, _ = _approved(intake_env)
    assert _live(intake_env) == ["test-service-x"]
    out = say(text, 60)
    assert out.status == "withdrawn" and _live(intake_env) == []
    # Both copies had gone out, so it never says simply "cancelled".
    assert "Hermes's own copy" in out.reply_text and "went to hub and paperclip, and I can't recall that" in out.reply_text
    assert "until 19:30 AWST" in out.reply_text and "left a note on the task" in out.reply_text
    (note,) = intake_env.posts
    assert note["url"].endswith("/issues/JOSA-9999/comments") and oai.OWNER_APPROVAL_V2_MARKER not in note["json"]["body"]
    assert "approves nothing" in note["json"]["body"]


@requires_ai_rules
@pytest.mark.parametrize("text", [
    "thanks", "thank you!", "\U0001f44d", "yes", "yes please", "ok", "no worries", "no problem, thanks", "don't worry", "why not?", "cancel that?",
    "no need to ask me again", "should I cancel it?", "not sure what you mean by that", "don't forget the milk", "stop the music in the lounge",
    "no, that's all for today, great work", "don't cancel it", "he said \"no\" to that", "cancel my dentist appointment", "what is the weather",
])
def test_anything_else_cancels_nothing_and_goes_on(intake_env, text):
    say, _ = _approved(intake_env)
    assert say(text, 60) is None
    assert _live(intake_env) == ["test-service-x"] and intake_env.posts == []


@requires_ai_rules
@pytest.mark.parametrize("how", ["ask", "yes", "confirmation"])
def test_cancel_after_a_restart_by_replying(intake_env, how):
    say, _ = _approved(intake_env, "svc-a", "svc-b", restart=True)
    rec = _read_store(intake_env.store_path)[1]
    out = say("not this one after all", 60, {"ask": 41, "yes": 51, "confirmation": f"Approval recorded ({rec['id']}) for svc-b / restart."}[how])
    if how == "ask":   # Hermes no longer knows that message, so it asks nothing and cancels nothing on a guess
        assert out is None and _live(intake_env) == ["svc-a", "svc-b"]
        out = say("cancel svc-b", 61)
    assert out.status == "withdrawn" and _live(intake_env) == ["svc-a"]
    assert "could not leave a note" in out.reply_text


@requires_ai_rules
def test_several_live_approvals_ask_which(intake_env):
    say, _ = _approved(intake_env, "svc-a", "svc-b", "svc-c")
    out = say("cancel that", 60)
    assert out.code == "which-approval" and out.reply_text.startswith("Nothing is cancelled yet")
    assert all(t in out.reply_text for t in ("svc-a", "svc-b", "svc-c")) and len(_live(intake_env)) == 3
    assert say("cancel svc-b", 61).status == "withdrawn" and _live(intake_env) == ["svc-a", "svc-c"]
    assert say("cancel svc-z", 62).code == "which-approval" and _live(intake_env) == ["svc-a", "svc-c"]
    code = _read_store(intake_env.store_path)[0]["id"]
    assert say(f"cancel approval {code}", 63).status == "withdrawn" and _live(intake_env) == ["svc-c"]


@requires_ai_rules
def test_cancel_all_cancels_every_one(intake_env):
    say, _ = _approved(intake_env, "svc-a", "svc-b")
    out = say("cancel all approvals", 60)
    assert out.status == "withdrawn" and "svc-a" in out.reply_text and "svc-b" in out.reply_text and _live(intake_env) == []


@requires_ai_rules
def test_two_commands_of_one_task_are_told_apart(intake_env):
    steps = {c: oai.command_step(c) for c in ("made-up-tool start a", "made-up-tool start b")}
    store = oai.PendingRequestStore(clock=lambda: NOW)
    kw = dict(config=intake_env.make_config(), http_post=intake_env.http_post, now=NOW)
    for n, (command, step) in enumerate(steps.items()):
        store.register(_pending(request_id=f"r{n}", target="JOSA-9", step=step, question=f"start: {command}", ask_message_id=str(40 + n)))
        assert oai.handle_chat_update(_tg_update(text="yes", message_id=50 + n, reply_to_message={"message_id": 40 + n}), store, **kw).status == "accepted"
    assert oai.handle_chat_update(_tg_update(text="cancel JOSA-9", message_id=60), store, **kw).code == "which-approval"
    assert oai.handle_chat_update(_tg_update(text="cancel made-up-tool start b", message_id=61), store, **kw).status == "withdrawn"
    assert [r["scope"]["steps"][0] for r in _read_store(intake_env.store_path) if r.get("sig")] == [steps["made-up-tool start a"]]


@requires_ai_rules
def test_no_to_a_waiting_request_leaves_the_other_approval_alone(intake_env):
    say, store = _approved(intake_env, "svc-a")
    store.register(_pending(request_id="req-w", target="svc-w", question="Restart svc-w?", ask_message_id="45"))
    assert say("no", 60, 45).status == "declined" and _live(intake_env) == ["svc-a"]
    assert say("no", 61).code == "which-approval" and _live(intake_env) == ["svc-a"]


@requires_ai_rules
def test_an_older_yes_after_a_no_is_refused(intake_env):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(_pending())
    say = lambda text, mid: oai.handle_chat_update(
        _tg_update(text=text, message_id=mid, reply_to_message={"message_id": 40}), store,
        config=intake_env.make_config(), http_post=intake_env.http_post, now=NOW)
    no = say("no", 52)
    assert no.status == "declined" and no.reply_text.startswith("Not approved")
    late = say("yes", 51)
    assert (late.status, late.code) == ("declined", "withdrawn") and _read_store(intake_env.store_path) == []
    assert say("yes", 53).status == "accepted"
    assert say("no", 49) is None and _live(intake_env) == ["test-service-x"]   # a no from before the yes, delivered late


@requires_ai_rules
def test_a_cancelled_yes_cannot_be_used_again(intake_env):
    say, store = _approved(intake_env)
    assert say("cancel that", 60).status == "withdrawn"
    for restarted in (store, oai.PendingRequestStore(clock=lambda: NOW)):   # the same request offered again
        restarted.register(_pending(request_id="req-0", question="Restart test-service-x?"))
        for mid in (50, 61):
            out = oai.handle_chat_update(_tg_update(text="yes", message_id=mid, reply_to_message={"message_id": 40}), restarted,
                                         config=intake_env.make_config(), http_post=intake_env.http_post, now=NOW)
            assert (out.status, out.code) == ("declined", "withdrawn") and "No typed reply" in out.reply_text
    store.clear("req-0")
    assert _live(intake_env) == [] and say("cancel that", 62) is None
    assert say("cancel that", 63, 50).code == "already-withdrawn"


@requires_ai_rules
def test_undelivered_yes_is_not_resent_after_a_cancel(intake_env):
    def down(*_a):
        raise OSError("http-503")

    say, _ = _approved(intake_env, http_post=down)
    out = say("stop", 60)
    assert out.status == "withdrawn" and "No copy was confirmed as delivered" in out.reply_text
    assert "could not leave a note" in out.reply_text
    assert say("yes", 50, 40) is None and _live(intake_env) == []


@requires_ai_rules
def test_command_already_answered_in_hermes_is_said(intake_env):
    say, store = _approved(intake_env)
    store.settle("req-0", answered=True)
    assert "may already have run" in say("cancel that", 60).reply_text


@requires_ai_rules
def test_expired_yes_is_not_called_cancelled(intake_env):
    say, _ = _approved(intake_env)
    later = NOW + dt.timedelta(hours=2)
    assert say("cancel that", 60, now=later) is None
    out = say("cancel that", 61, 50, now=later)
    assert out.code == "already-expired" and "Nothing to cancel" in out.reply_text


@requires_ai_rules
@pytest.mark.parametrize("text,cancels", [("no", True), ("yes, but after lunch", True), ("yes, restart other-service", True), ("yes please", False), ("yes?", True)])
def test_editing_the_yes(intake_env, text, cancels):
    say, _ = _approved(intake_env)
    out = say(text, 50, 40, envelope_key="edited_message", edit_date=SENT_EPOCH + 5)
    assert (_live(intake_env) == []) is cancels and (out is not None and out.status == "withdrawn") is cancels


@requires_ai_rules
@pytest.mark.parametrize("kw", [
    {"from_id": int(STRANGER_ID)}, {"forward_origin": {"type": "user"}}, {"via_bot": {"id": 1}}, {"from_is_bot": True},
    {"chat_id": int(GROUP_CHAT_ID), "chat_type": "group"}, {"chat_id": int(STRANGER_ID), "from_id": int(STRANGER_ID)},
])
def test_only_the_owner_in_his_own_chat_can_cancel(intake_env, kw):
    say, _ = _approved(intake_env)
    assert say("cancel that", 60, **kw) is None and _live(intake_env) == ["test-service-x"]


@requires_ai_rules
@pytest.mark.parametrize("step,text,code", [("stop", "stop it", "which-approval"), ("stop", "yes, stop it", None),
                                            ("stop", "cancel approval", "withdrawn"), ("stop", "no", "withdrawn"), ("stop", "stop the approval", "withdrawn")])
def test_stop_about_a_stop_request_is_asked_about(intake_env, step, text, code):
    say, _ = _approved(intake_env, step=step)
    out = say(text, 60)
    assert (out and out.code) == code


@requires_ai_rules
@pytest.mark.parametrize("how", ["damaged", "unreadable", "read-only", "no-rules"])
def test_failed_check_records_nothing_and_lets_chat_through(intake_env, monkeypatch, how):
    say, store = _approved(intake_env)
    store.register(_pending(request_id="req-w", target="svc-w", question="Restart svc-w?", ask_message_id="45"))
    before = intake_env.store_path.read_bytes()
    if how == "damaged":
        intake_env.store_path.write_bytes(before + b"{oops\n")
    elif how == "unreadable":
        intake_env.store_path.unlink()
        intake_env.store_path.mkdir()
    elif how == "read-only":
        monkeypatch.setattr(oai.os, "replace", lambda *_a: (_ for _ in ()).throw(PermissionError(13, "refused")))
    else:
        monkeypatch.setattr(oai, "load_channel_approval", lambda _p: (_ for _ in ()).throw(oai.IntakeUnavailable("ai-rules-missing")))
    out = say("cancel test-service-x", 60)
    assert out.code == "withdrawal-failed" and "Nothing was cancelled" in out.reply_text and "still live" in out.reply_text
    for n, text in enumerate(("don't forget the milk", "thanks", "not sure what you mean by that", "hello")):
        assert say(text, 70 + n) is None, text
    if how != "read-only":
        yes = say("yes", 80, 45)
        assert yes.status in ("declined", "unavailable") and yes.record is None and intake_env.posts == []
    assert not list(intake_env.tmp_path.glob("*.tmp"))


@requires_ai_rules
def test_busy_chat_cancels_once_and_the_message_still_reaches_the_agent(intake_env, monkeypatch):
    import asyncio
    import tools.approval as ta
    from gateway.run_busy import GatewayBusySessionMixin as Busy

    _, store = _approved(intake_env)
    said = []

    async def reply(event, adapter, content, **_kw):
        said.append(content)

    runner = SimpleNamespace(_owner_approval_config=intake_env.make_config(), _owner_approval_pending_store=store,
                             _owner_approval_now=lambda: NOW, _owner_approval_http_post=intake_env.http_post,
                             _delivery_adapter_for=lambda s: object(), _send_busy_reply=reply)
    _bind_owner_checks(runner)
    monkeypatch.setattr(ta, "has_blocking_approval", lambda key: False)
    event = SimpleNamespace(allow_gateway_control=True, text="stop", raw_message=_tg_update(text="stop", message_id=60),
                            source=SimpleNamespace(platform=Platform.TELEGRAM, chat_id=OWNER_ID))
    for _ in range(2):
        assert asyncio.run(Busy._route_plaintext_approval_while_busy(runner, event, "sk")) is False
    assert len(said) == 1 and _live(intake_env) == []


@pytest.mark.asyncio
@requires_ai_rules
async def test_gateway_tells_the_owner_what_was_cancelled(intake_env):
    _, store = _approved(intake_env)
    gw = _FakeGateway(intake_config=intake_env.make_config(), pending_store=store)
    gw._owner_approval_http_post = intake_env.http_post
    gw._owner_approval_now = lambda: NOW
    event, source = _make_gateway_event(_tg_update(text="cancel that", message_id=60))
    assert "is cancelled" in await gw._hm_pending_reply_intercepts(event, source, "k")
    event, source = _make_gateway_event(_tg_update(text="thanks", message_id=61))
    assert await gw._hm_pending_reply_intercepts(event, source, "k") is None


# ---------------------------------------------------------------------------
# 10. A "stop" always gets through, a pause blocks no withdrawal and signs nothing, and a failed delivery can be retried
# ---------------------------------------------------------------------------


@requires_ai_rules
def test_a_fault_is_told_once_in_ordinary_chat_and_each_time_while_a_yes_may_be_live(intake_env):
    say, _store = _approved(intake_env)
    good = intake_env.store_path.read_bytes()
    intake_env.store_path.write_bytes(good + b"{oops\n")
    assert [say("no", n).code for n in (60, 61)] == ["withdrawal-failed"] * 2
    assert say("no", 61) is None   # the same message, offered again
    later = oai.PendingRequestStore(clock=lambda: NOW)   # restarted: nothing known to be live

    def chat(text, message_id):
        return oai.handle_chat_update(_tg_update(text=text, message_id=message_id), later, config=intake_env.make_config(), now=NOW)

    assert chat("no", 62).code == "withdrawal-failed"
    assert chat("no", 63) is None and chat("cancel", 64) is None
    intake_env.store_path.write_bytes(good)
    assert chat("cancel that", 65).status == "withdrawn"


@requires_ai_rules
def test_unreadable_receipts_do_not_hide_that_it_was_cancelled(intake_env):
    say, _ = _approved(intake_env)
    receipts = Path(str(intake_env.store_path) + ".delivered")
    receipts.unlink()
    receipts.mkdir()
    out = say("cancel that", 60)
    assert out.status == "withdrawn" and "can't list" in out.reply_text and _live(intake_env) == []


@requires_ai_rules
@pytest.mark.parametrize("text", ["no", "stop", "cancel that", "no thanks"])
def test_an_answer_to_another_message_cancels_nothing(intake_env, text):
    say, store = _approved(intake_env)
    assert say(text, 60, "Shall I also tidy the notes?") is None
    assert _live(intake_env) == ["test-service-x"]
    assert say("cancel test-service-x", 61, "Shall I also tidy the notes?").status == "withdrawn"
    store.register(_pending(request_id="req-w", target="svc-w", question="Restart svc-w?", ask_message_id="45"))
    assert say(text, 62, "Shall I also tidy the notes?") is None
    assert say("yes", 63, 45).status == "accepted"


@requires_ai_rules
def test_every_message_in_a_topic_is_not_a_reply(intake_env):
    _, store = _approved(intake_env)
    raw = _tg_update(text="cancel that", message_id=60, reply_to_message={"message_id": 7})
    raw["message"].update(is_topic_message=True, message_thread_id=7)
    assert oai.handle_chat_update(raw, store, config=intake_env.make_config(), http_post=intake_env.http_post, now=NOW).status == "withdrawn"


@requires_ai_rules
def test_answering_the_list_of_live_approvals_cancels_the_one_he_names(intake_env):
    say, _ = _approved(intake_env, "svc-a", "svc-b")
    asked = say("cancel that", 60)
    assert asked.code == "which-approval"
    second = _read_store(intake_env.store_path)[1]["id"]
    assert say(f"cancel approval {second}", 61, asked.reply_text).status == "withdrawn"
    assert _live(intake_env) == ["svc-a"]


def _failing(env, *down):
    def post(url, headers, body, timeout):
        if any(url.startswith(d) for d in down):
            raise OSError("made-up outage")
        return env.http_post(url, headers, body, timeout)
    return post


@requires_ai_rules
@pytest.mark.parametrize("down", [(PAPERCLIP_URL, HUB_URL), (HUB_URL,), (PAPERCLIP_URL,)], ids=["both", "hub", "paperclip"])
def test_a_second_yes_sends_the_same_record_to_the_places_that_missed_it(intake_env, down):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(_pending())

    def say(text, message_id, post):
        return oai.handle_chat_update(_tg_update(text=text, message_id=message_id, reply_to_message={"message_id": 40}), store,
                                      config=intake_env.make_config(), http_post=post, now=NOW)

    first = say("yes", 50, _failing(intake_env, *down))
    assert first.status == "delivery_failed" and "to retry, reply yes" in first.reply_text
    intake_env.posts.clear()
    assert say("yes?", 51, intake_env.http_post).status == "declined" and intake_env.posts == []
    second = say("yes", 52, intake_env.http_post)
    assert second.status == "accepted" and second.record == first.record
    assert sorted(p["url"].split("/")[2] for p in intake_env.posts) == sorted(d.split("/")[2] for d in down)
    assert len(_read_store(intake_env.store_path)) == 1
    assert say("yes", 53, intake_env.http_post) is None   # settled: nothing waits any more


@requires_ai_rules
@pytest.mark.parametrize("how", ["taken back", "run out", "arrived"])
def test_no_retry_of_a_yes_that_was_taken_back_ran_out_or_arrived(intake_env, how):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(_pending())
    reply = {"message_id": 40}

    def say(text, message_id, post, now=NOW):
        return oai.handle_chat_update(_tg_update(text=text, message_id=message_id, reply_to_message=reply, date=int(now.timestamp()) - 5), store,
                                      config=intake_env.make_config(), http_post=post, now=now)

    say("yes", 50, intake_env.http_post if how == "arrived" else _failing(intake_env, PAPERCLIP_URL, HUB_URL))
    if how == "taken back":
        assert say("no", 51, intake_env.http_post).status == "withdrawn"
    store.register(_pending())
    intake_env.posts.clear()
    out = say("yes", 52, intake_env.http_post, NOW + dt.timedelta(hours=3) if how == "run out" else NOW)
    assert out.status == "declined" and intake_env.posts == []


@requires_ai_rules
def test_a_yes_while_paused_is_neither_signed_nor_sent(intake_env, monkeypatch, tmp_path):
    from agent import estop
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(_pending())

    def yes(message_id, post=intake_env.http_post):
        return oai.handle_chat_update(_tg_update(text="yes", message_id=message_id, reply_to_message={"message_id": 40}), store,
                                      config=intake_env.make_config(), http_post=post, now=NOW)

    estop.engage("test")
    out = yes(50)
    assert (out.status, out.code) == ("declined", "paused") and "Hermes is paused" in out.reply_text
    assert _read_store(intake_env.store_path) == [] and intake_env.posts == []
    assert estop.disengage() and yes(51, _failing(intake_env, PAPERCLIP_URL, HUB_URL)).status == "delivery_failed"
    estop.engage("test")
    assert yes(52).code == "paused" and intake_env.posts == []   # no retry either
    assert estop.disengage() and yes(53).status == "accepted"


# ---------------------------------------------------------------------------
# A plain yes without Reply (josh, 31 Dec 2026)
# ---------------------------------------------------------------------------


def _command_ask(command: str, why: str = "service restart") -> dict[str, Any]:
    return dict(target="JOSA-9", step=oai.command_step(command), question=f"{why}: {command}")


def _plain_yes(env, *, text="yes", ask=None, others=(), **msg):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    req = _pending(**(ask or {}))
    action = {k: getattr(req, k) for k in ("channel", "chat_id", "target", "step", "question", "hard_line")}
    req = dataclasses.replace(req, action_digest=oai.compute_action_digest(**action))
    for i, more in enumerate(others):
        store.register(_pending(request_id=f"other-{i}", ask_message_id=str(30 + i), **more))
    store.register(req, live_action=lambda: action)
    return oai.handle_chat_update(_tg_update(**{"text": text, "message_id": 41, **msg}), store, config=env.make_config(),
                                  http_post=env.http_post, now=NOW)


@requires_ai_rules
@pytest.mark.parametrize("text", ["yes", "Yes please", "yep, thanks", "yes thank you!", "approve", "I approve", "go ahead", "yes, go ahead please"])
@pytest.mark.parametrize("ask", [{}, _command_ask("systemctl restart made-up-service")])
def test_plain_yes_without_reply_answers_the_only_ask(intake_env, text, ask):
    out = _plain_yes(intake_env, text=text, ask=ask)
    assert out is not None and out.status == "accepted", out
    req = _pending(**ask)
    assert out.record["scope"] == {"targets": [req.target], "steps": [req.step]}
    assert out.record["words"] == text and req.target in out.reply_text


@requires_ai_rules
@pytest.mark.parametrize("change", [
    dict(others=[{}]),                                                      # two asks waiting
    dict(message_id=42), dict(message_id=39), dict(ask=dict(ask_message_id="")),   # something else was said in between, or before the ask
    dict(ask=dict(asked_at=(NOW - dt.timedelta(minutes=12)).isoformat())),
    dict(ask=dict(asked_at=(NOW + dt.timedelta(seconds=30)).isoformat())),
    dict(ask=dict(hard_line="new-spend")), dict(ask=dict(target="made-up-api-key", step="rotate", question="Rotate the API key?")),
    dict(ask=dict(step="delete", question="Delete test service X?")), dict(ask=dict(question="Restart test service X and wipe its data?")),
    dict(ask=dict(step="force_push", question="Update the branch?")), dict(ask=dict(step="send", question="Send the letter?")),
    dict(ask=_command_ask("rm -rf /srv/made-up")), dict(ask=_command_ask("rmdir made-up")), dict(ask=_command_ask("git push origin main")),
    dict(ask=_command_ask("systemctl restart a; systemctl restart b")), dict(ask=_command_ask("echo $(made-up)")),
    dict(ask=_command_ask("'r'm made-up")), dict(ask=_command_ask("systemctl restart a\nsystemctl restart b")),
    dict(from_id=int(STRANGER_ID)), dict(from_id=int(STRANGER_ID), chat_id=int(STRANGER_ID)), dict(chat_id=int(GROUP_CHAT_ID), chat_type="group"),
    dict(forward_origin={"type": "user"}), dict(via_bot={"id": 1}), dict(from_is_bot=True), dict(edit_date=SENT_EPOCH),
    dict(envelope_key="edited_message"), dict(reply_to_message={"message_id": 7}),
    *(dict(text=t) for t in ("ok", "sure", "yes?", "yes but wait", "yes, not now", "yes if it is green", "no", "yes\nno", "yes to the other one",
                             "\"yes\"", "y\u0435s", "yes \U0001f44e", "thanks", "yes yes delete it", "go ahead and wait")),
])
def test_plain_yes_without_reply_is_refused_outside_its_limits(intake_env, change):
    out = _plain_yes(intake_env, **change)
    assert out is None or out.status != "accepted", out
    assert not [r for r in _read_store(intake_env.store_path) if r.get("sig")] and not intake_env.posts


@requires_ai_rules
def test_plain_yes_is_refused_while_paused(intake_env, monkeypatch):
    monkeypatch.setattr(oai, "is_engaged", lambda: True)
    out = _plain_yes(intake_env)
    assert (out is None or out.status != "accepted") and not intake_env.posts


@requires_ai_rules
@pytest.mark.parametrize("text,taken", [("yes, restart it, thanks", True), ("yes please, thank you", True), ("yes thanks, restart test-service-y", False),
                                        ("thanks", False), ("thank you for asking, not yet", False), ("yes, thank you, delete it", False)])
def test_thanks_in_a_reply(intake_env, text, taken):
    out = _plain_yes(intake_env, text=text, message_id=44, reply_to_message={"message_id": 40})
    assert (out is not None and out.status == "accepted") is taken, out


@requires_ai_rules
def test_thanks_does_not_loosen_a_hard_line(intake_env):
    out = _plain_yes(intake_env, text="yes thanks", ask=dict(hard_line="new-spend"), message_id=44, reply_to_message={"message_id": 40})
    assert out.status == "declined"
