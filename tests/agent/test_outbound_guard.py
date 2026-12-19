"""Outbound guard: the shared patient/secret filter at every Hermes Cloud egress boundary.

Paths covered: Telegram adapter send/edit (+ retry), Telegram standalone sender, webhook delivery,
HTTP API JSON bodies and SSE streams, the send_message tool and cron delivery. Fixtures are synthetic
and assembled at run time; nothing here is a real identifier or credential.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agent import outbound_guard
from agent.outbound_guard import WITHHELD_NOTICE, StreamGuard, guard_text

VENDOR = Path(outbound_guard.__file__).resolve().parent / "vendor" / "ai_rules"
# Pinned to BigSimmo/ai-rules main @ 6dc4092c04e2c3c8aec73655b76fed8ec9ea394d (see PROVENANCE.md).
PIN_FILTER_SHA256 = "3a0eece8a45b9b5821a97fd98324ccdaac7b1e2ba798981a7942f1f2627d3b72"
PIN_SPEC_SHA256 = "31f6458dc04bc45da55423ab412369f030a77b85d386749b37b94364c8f6ab27"

CLEAN = "The ward round is at nine and bed 4 is free."
NAME = "Jo" + "hn Sm" + "ith"  # synthetic, assembled at run time
UMRN = "G" + "1234" + "567"  # synthetic
PAIR = f"Patient {NAME}, UMRN {UMRN}"
SECRET = "pass" + "word: " + "hunter2" + "hunter2"
RESTRICTED = f"Admitted: {PAIR}. Plan: review."


def _leaks(text: str) -> bool:
    return UMRN in text or NAME in text or "hunter2" in text


@pytest.fixture(autouse=True)
def _fresh_filter_cache():
    outbound_guard._cache.clear()
    yield
    outbound_guard._cache.clear()


@pytest.fixture
def filter_broken(monkeypatch):
    monkeypatch.setattr(outbound_guard, "FILTER_PATH", Path("/nonexistent/patient_filter.py"))
    outbound_guard._cache.clear()


@pytest.fixture
def filter_raises(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("filter exploded")

    monkeypatch.setattr(outbound_guard, "_load", lambda _p: MagicMock(redact_object_patient_data=boom))


# --- vendored copy ------------------------------------------------------------------------------------


def test_vendored_filter_is_pinned_byte_for_byte():
    assert hashlib.sha256((VENDOR / "patient_filter.py").read_bytes()).hexdigest() == PIN_FILTER_SHA256
    assert hashlib.sha256((VENDOR / "sensitive-patterns.json").read_bytes()).hexdigest() == PIN_SPEC_SHA256
    assert "6dc4092c04e2c3c8aec73655b76fed8ec9ea394d" in (VENDOR / "PROVENANCE.md").read_text()


# --- core wrapper -------------------------------------------------------------------------------------


def test_clean_text_passes_unchanged():
    assert guard_text(CLEAN) == CLEAN


def test_patient_pair_is_masked_and_secret_is_withheld():
    masked = guard_text(RESTRICTED)
    assert not _leaks(masked) and "review" in masked
    assert guard_text(f"ok {SECRET}") == WITHHELD_NOTICE


def test_guard_is_idempotent():
    assert guard_text(guard_text(RESTRICTED)) == guard_text(RESTRICTED)
    assert guard_text(WITHHELD_NOTICE) == WITHHELD_NOTICE


def test_missing_filter_fails_closed(filter_broken):
    assert guard_text(CLEAN) == WITHHELD_NOTICE


def test_raising_filter_fails_closed(filter_raises):
    assert guard_text(CLEAN) == WITHHELD_NOTICE


def test_stream_guard_catches_identifier_split_across_chunks():
    g = StreamGuard()
    out = [g.feed("Patient " + NAME[:4]), g.feed(NAME[4:] + ", UMRN "), g.feed(UMRN[:3]), g.feed(UMRN[3:] + " done")]
    assert not _leaks("".join(out)) or WITHHELD_NOTICE in out
    assert WITHHELD_NOTICE in out or "[patient details removed]" in "".join(out)
    assert g.feed("more") in ("", WITHHELD_NOTICE) or g.closed is False


def test_stream_guard_split_secret_stops_stream():
    g = StreamGuard()
    out = [g.feed("pass"), g.feed("word: hunter2"), g.feed("hunter2 trailing"), g.feed("later")]
    assert "hunter2hunter2" not in "".join(out)
    assert out[-1] == "" and g.closed


def test_stream_guard_clean_stream_flows():
    g = StreamGuard()
    assert [g.feed(c) for c in ("Hello ", "there, ", "ward.")] == ["Hello ", "there, ", "ward."]


# --- Telegram adapter ---------------------------------------------------------------------------------


def _tg_adapter(send_message):
    from gateway.config import PlatformConfig
    from plugins.platforms.telegram.adapter import TelegramAdapter

    adapter = TelegramAdapter(PlatformConfig(enabled=True, token="***"))
    adapter._rich_send_disabled = True
    adapter._bot = MagicMock()
    adapter._bot.send_message = send_message
    adapter._bot.edit_message_text = AsyncMock(return_value=MagicMock(message_id=7))
    return adapter


def _sent_texts(mock) -> list[str]:
    return [str(c.kwargs.get("text", "")) for c in mock.await_args_list]


@pytest.mark.asyncio
async def test_telegram_send_masks_restricted_and_passes_clean():
    send = AsyncMock(return_value=MagicMock(message_id=1))
    adapter = _tg_adapter(send)
    await adapter.send("123", RESTRICTED)
    await adapter.send("123", CLEAN)
    texts = _sent_texts(send)
    assert len(texts) == 2 and not any(_leaks(t) for t in texts)
    assert "nine" in texts[1]


@pytest.mark.asyncio
async def test_telegram_send_withholds_secret():
    send = AsyncMock(return_value=MagicMock(message_id=1))
    await _tg_adapter(send).send("123", f"key {SECRET}")
    assert not any(_leaks(t) for t in _sent_texts(send))


@pytest.mark.asyncio
async def test_telegram_send_fails_closed_without_filter(filter_broken):
    send = AsyncMock(return_value=MagicMock(message_id=1))
    await _tg_adapter(send).send("123", CLEAN)
    assert all("ward round" not in t for t in _sent_texts(send))


@pytest.mark.asyncio
async def test_telegram_retry_attempts_are_all_filtered():
    calls = {"n": 0}

    async def flaky(**kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("transient")
        return MagicMock(message_id=2)

    send = AsyncMock(side_effect=flaky)
    adapter = _tg_adapter(send)
    await adapter._send_with_retry(chat_id="123", content=RESTRICTED)
    texts = _sent_texts(send)
    assert len(texts) >= 2, "retry did not happen — assertion would be vacuous"
    assert not any(_leaks(t) for t in texts)


@pytest.mark.asyncio
async def test_telegram_chunk_layer_filters_even_if_called_directly():
    send = AsyncMock(return_value=MagicMock(message_id=3))
    adapter = _tg_adapter(send)
    await adapter._send_chunk_markdown_or_plain(RESTRICTED, {"chat_id": 1})
    assert not any(_leaks(t) for t in _sent_texts(send))


@pytest.mark.asyncio
async def test_telegram_streaming_edits_are_filtered_cumulatively():
    adapter = _tg_adapter(AsyncMock(return_value=MagicMock(message_id=1)))
    await adapter.edit_message("123", "7", f"partial {PAIR} tail", finalize=True)
    await adapter.edit_message("123", "7", f"partial {PAIR} tail", finalize=False)
    edits = [str(c.kwargs.get("text", "")) for c in adapter._bot.edit_message_text.await_args_list]
    assert edits and not any(_leaks(t) for t in edits)


# --- Telegram standalone sender (send_message / cron) -------------------------------------------------


@pytest.mark.asyncio
async def test_standalone_telegram_retry_layer_filters_text(monkeypatch):
    from tools import send_message_senders as senders

    bot = MagicMock()
    bot.sent = []
    n = {"c": 0}

    async def flaky(**kw):
        n["c"] += 1
        bot.sent.append(str(kw.get("text")))
        if n["c"] == 1:
            raise ConnectionError("transient")
        return MagicMock(message_id=1)

    bot.send_message = flaky
    monkeypatch.setattr(senders, "_telegram_retry_delay", lambda *_a, **_k: 0)
    await senders._send_telegram_message_with_retry(bot, chat_id=1, text=RESTRICTED)
    assert len(bot.sent) == 2 and not any(_leaks(t) for t in bot.sent)


@pytest.mark.asyncio
async def test_standalone_telegram_fails_closed(filter_broken):
    from tools import send_message_senders as senders

    bot = MagicMock()
    bot.send_message = AsyncMock(return_value=MagicMock(message_id=1))
    await senders._send_telegram_message_with_retry(bot, chat_id=1, text=CLEAN)
    assert bot.send_message.await_args.kwargs["text"] == WITHHELD_NOTICE


# --- send_message tool --------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("text, expect_clean", [(RESTRICTED, False), (CLEAN, True)])
async def test_send_message_tool_guards_message(text, expect_clean):
    from gateway.config import Platform
    from tools import send_message_tool as smt

    sender = AsyncMock(return_value={"success": True})
    pconfig = MagicMock(token="***", extra={})
    with patch.object(smt, "_send_telegram", sender):
        await smt._send_to_platform(Platform.TELEGRAM, pconfig, "123", text)
    sent = sender.await_args.args[2]
    assert (sent == CLEAN) is expect_clean and not _leaks(sent)


@pytest.mark.asyncio
async def test_send_message_tool_fails_closed(filter_broken):
    from gateway.config import Platform
    from tools import send_message_tool as smt

    sender = AsyncMock(return_value={"success": True})
    with patch.object(smt, "_send_telegram", sender):
        await smt._send_to_platform(Platform.TELEGRAM, MagicMock(token="***", extra={}), "123", CLEAN)
    assert sender.await_args.args[2] == WITHHELD_NOTICE


# --- webhook delivery ---------------------------------------------------------------------------------


def _webhook_with_target():
    from gateway.config import Platform, PlatformConfig
    from gateway.platforms.base import SendResult
    from gateway.platforms.webhook import WebhookAdapter

    adapter = WebhookAdapter(PlatformConfig(enabled=True, extra={"host": "127.0.0.1", "port": 0, "routes": {}}))
    target = AsyncMock()
    target.send = AsyncMock(return_value=SendResult(success=True))
    runner = MagicMock()
    runner.adapters = {Platform("telegram"): target}
    runner._authorization_adapter = lambda platform, profile=None: runner.adapters.get(platform)
    runner.config.get_home_channel.return_value = None
    adapter.gateway_runner = runner
    return adapter, target


@pytest.mark.asyncio
async def test_webhook_delivery_masks_restricted_and_passes_clean():
    adapter, target = _webhook_with_target()
    delivery = {"deliver": "telegram", "deliver_extra": {"chat_id": "123"}}
    await adapter._deliver_to(delivery, "chat", RESTRICTED)
    await adapter._deliver_to(delivery, "chat", CLEAN)
    sent = [str(c.args[1] if len(c.args) > 1 else c.kwargs.get("content")) for c in target.send.await_args_list]
    assert len(sent) == 2, "delivery did not reach the target — assertion would be vacuous"
    assert not any(_leaks(s) for s in sent) and sent[1] == CLEAN


@pytest.mark.asyncio
async def test_webhook_delivery_fails_closed(filter_broken):
    adapter, target = _webhook_with_target()
    await adapter._deliver_to({"deliver": "telegram", "deliver_extra": {"chat_id": "123"}}, "chat", CLEAN)
    sent = str(target.send.await_args)
    assert "ward round" not in sent


# --- HTTP API (JSON + SSE) ----------------------------------------------------------------------------


def _api_app(handler_json=None, sse_chunks=None):
    from aiohttp import web

    from gateway.platforms.api_server_outbound_guard import install_outbound_guard

    async def as_json(_req):
        return web.json_response(handler_json)

    async def as_sse(_req):
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(_req)
        for c in sse_chunks:
            data = {"choices": [{"delta": {"content": c}}]}
            await resp.write(f"data: {json.dumps(data)}\n\n".encode())
        await resp.write(b"data: [DONE]\n\n")
        return resp

    app = web.Application()
    app.router.add_get("/j", as_json)
    app.router.add_get("/s", as_sse)
    install_outbound_guard(app)
    return app


async def _client(app):
    from aiohttp.test_utils import TestClient, TestServer

    client = TestClient(TestServer(app))
    await client.start_server()
    return client


@pytest.mark.asyncio
async def test_api_json_response_masked_and_clean_passes():
    client = await _client(_api_app(handler_json={"choices": [{"message": {"content": RESTRICTED}}], "ok": CLEAN}))
    try:
        body = await (await client.get("/j")).text()
    finally:
        await client.close()
    assert not _leaks(body) and "nine" in body


@pytest.mark.asyncio
async def test_api_json_secret_response_is_withheld():
    client = await _client(_api_app(handler_json={"content": SECRET}))
    try:
        resp = await client.get("/j")
        body = await resp.text()
    finally:
        await client.close()
    assert resp.status >= 400 and not _leaks(body)


@pytest.mark.asyncio
async def test_api_json_fails_closed_without_filter(filter_broken):
    client = await _client(_api_app(handler_json={"content": CLEAN}))
    try:
        resp = await client.get("/j")
        body = await resp.text()
    finally:
        await client.close()
    assert resp.status >= 400 and "ward round" not in body


@pytest.mark.asyncio
async def test_api_sse_clean_stream_passes_unchanged():
    client = await _client(_api_app(sse_chunks=["Hello ", "ward ", "round."]))
    try:
        body = await (await client.get("/s")).text()
    finally:
        await client.close()
    assert "Hello " in body and "round." in body and "[DONE]" in body


@pytest.mark.asyncio
async def test_api_sse_identifier_split_across_chunks_is_stopped():
    chunks = ["Patient " + NAME[:4], NAME[4:] + ", UMRN ", UMRN[:3], UMRN[3:], " end"]
    client = await _client(_api_app(sse_chunks=chunks))
    try:
        body = await (await client.get("/s")).text()
    finally:
        await client.close()
    assert UMRN not in body and UMRN[3:] not in body.replace(WITHHELD_NOTICE, "")
    assert " end" not in body


@pytest.mark.asyncio
async def test_api_sse_fails_closed_without_filter(filter_broken):
    client = await _client(_api_app(sse_chunks=["Hello ", "there"]))
    try:
        body = await (await client.get("/s")).text()
    finally:
        await client.close()
    assert "Hello" not in body


def test_api_server_installs_the_guard():
    import inspect

    from gateway.platforms import api_server

    assert "install_outbound_guard(self._app)" in inspect.getsource(api_server.APIServerAdapter.connect)


# --- cron delivery ------------------------------------------------------------------------------------


def _cron_deliver(content: str) -> str:
    from cron.scheduler_delivery import _deliver_result
    from gateway.config import Platform

    pconfig = MagicMock(enabled=True)
    cfg = MagicMock(platforms={Platform.TELEGRAM: pconfig})
    job = {"id": "j", "name": "daily", "deliver": "origin", "origin": {"platform": "telegram", "chat_id": "123"}}
    send = AsyncMock(return_value={"success": True})
    with patch("gateway.config.load_gateway_config", return_value=cfg), \
         patch("tools.send_message_tool._send_to_platform", new=send), \
         patch("sys.is_finalizing", return_value=False):
        _deliver_result(job, content)
    assert send.called, "cron did not send — assertion would be vacuous"
    return " ".join(str(a) for a in send.call_args.args) + " ".join(str(v) for v in send.call_args.kwargs.values())


def test_cron_delivery_masks_restricted_and_passes_clean():
    assert not _leaks(_cron_deliver(RESTRICTED))
    assert "ward round" in _cron_deliver(CLEAN)


def test_cron_delivery_fails_closed(filter_broken):
    assert "ward round" not in _cron_deliver(CLEAN)
