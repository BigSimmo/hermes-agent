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
# Pinned to BigSimmo/ai-rules main @ 1301e31f3aa0b9c4a476dd7518c0315757a5698d (see PROVENANCE.md).
PIN_FILTER_SHA256 = "b54081c2d64cb945c452f41b34dc4da27c1ab9e0484a5a91b2086ea1c08cd540"
PIN_SPEC_SHA256 = "239560081fa3505e54b12ed05b603ee0d8e4618177e355d00f5fcd8538ecb6aa"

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
    assert "1301e31f3aa0b9c4a476dd7518c0315757a5698d" in (VENDOR / "PROVENANCE.md").read_text(encoding="utf-8-sig")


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


def test_stream_guard_split_secret_with_masked_phi_closes_and_withholds():
    g = StreamGuard()
    first = g.feed("token=" + "sk-an")
    secret_tail = "t-api03-" + "ABCDEFGHIJKLMNOPQRSTUVWX" + "1234567890"
    second = g.feed(f"{secret_tail} {NAME} UMRN 1234567")
    assert first == "token=sk-an"
    assert second == WITHHELD_NOTICE
    assert g.closed is True
    assert g.feed("trailing") == ""
    assert "ABCDEFGHIJKLMNOPQRSTUVWX" not in second


def test_stream_guard_cross_chunk_masked_phi_closes_and_withholds():
    # A name split across chunks whose number is masked in its own chunk: no number goes out, so it continues.
    g = StreamGuard()
    first = g.feed("Patient Jo" + "hn ")
    second = g.feed("Sm" + "ith UMRN 1234567 and Ja" + "ne Do" + "e UMRN 7654321")
    assert first == "Patient John "
    assert MASK in second
    assert "1234567" not in second and "7654321" not in second
    assert g.closed is False
    # The number itself split across chunks closes the stream.
    g = StreamGuard()
    first = g.feed(f"Patient {NAME} UMRN 1")
    second = g.feed("234567 and Ja" + "ne Do" + "e UMRN 7654321")
    assert first.endswith("UMRN 1")
    assert second == WITHHELD_NOTICE
    assert g.closed is True
    assert g.feed("trailing") == ""


@pytest.mark.parametrize("name", ["Dr Sarah Jones reviewed. ", "Patient Sarah Jones was seen. ", "JONES, Sarah attended. "])
@pytest.mark.parametrize("name_first", [False, True])
def test_stream_guard_ordinary_name_near_masked_pair_does_not_stop_reply(name, name_first):
    pair = f"Patient {NAME} UMRN 1234567 settled. "
    chunks = [name, pair] if name_first else [pair, name]
    g = StreamGuard()
    out = [g.feed(c) for c in [*chunks, "Continue olanzapine 10 mg nocte."]]
    assert g.closed is False
    assert name in out and out[-1] == "Continue olanzapine 10 mg nocte."
    assert MASK in "".join(out) and "1234567" not in "".join(out)


MASK = "[patient details removed]"
SPLIT_KEY = "sk-an" + "t-api03-" + "ABCDEFGHIJKLMNOPQRSTUVWX" + "1234567890"


def _feed_all(chunks):
    g = StreamGuard()
    return "".join(g.feed(c) for c in chunks if c), g.closed


@pytest.mark.parametrize("suffix", ["", f" {NAME} UMRN 1234567"])
def test_stream_guard_secret_split_in_two_or_three_never_goes_out(suffix):
    text = f"token={SPLIT_KEY}{suffix}"
    end = len("token=") + len(SPLIT_KEY)
    for i in range(1, end):
        for j in range(i, end, 3):  # j == i is the two-chunk split
            out, closed = _feed_all([text[:i], text[i:j], text[j:]])
            assert closed is True, (i, j)
            assert SPLIT_KEY not in out, (i, j)


def test_stream_guard_number_split_anywhere_never_goes_out():
    text = f"Patient {NAME} UMRN 1234567 and Ja" + "ne Do" + "e UMRN 7654321."
    for i in range(1, len(text)):
        for j in range(i, len(text), 3):
            out, _ = _feed_all([text[:i], text[i:j], text[j:]])
            assert "1234567" not in out and "7654321" not in out, (i, j)


def test_stream_guard_one_character_chunks():
    for text, hidden in ((f"Patient {NAME} UMRN 1234567.", "1234567"), (f"token={SPLIT_KEY} end", SPLIT_KEY)):
        out, closed = _feed_all(text)
        assert closed is True
        assert hidden not in out
    clean = "Dr Sarah Jones reviewed. Clozapine 300 mg nocte, ANC 2.1. "
    assert _feed_all(clean) == (clean, False)
    g = StreamGuard()
    g.feed(f"Patient {NAME} UMRN 1234567 settled. ")
    assert "".join(g.feed(c) for c in clean) == clean
    assert g.closed is False


@pytest.mark.parametrize("tail", [
    [" 2 weeks"], [" \u2014 2 weeks"], [" 1"], [" 8 beds"], [" - ", "2"], ["-", "2", " weeks"], [" 2", "0 mg"], [" ", "3", "00 mg nocte"], [" 2", "-3 weeks"],
])
def test_stream_guard_lone_digit_after_complete_masked_number_continues(tail):
    g = StreamGuard()
    assert "1234567" not in g.feed(f"Patient {NAME} UMRN 1234567")
    assert [g.feed(c) for c in tail] == tail
    assert g.feed(" Olanzapine continues.") == " Olanzapine continues."
    assert g.closed is False


@pytest.mark.parametrize("parts", [
    ["123456", "7"], ["1234 ", "567"], ["1234567", "8"], ["123", "4567 2 weeks"], ["12345", "6 2 weeks"], ["G123456", "7"],
    ["1234567 and Jane Doe UMRN ", "G7654321"], ["1234567. | Jane Doe | UMRN | ", "G7654321"], ["G1234567, ", "H7654321"],
    ["1234567 and Jane Doe ", "G7654321 (UMRN)"],
])
def test_stream_guard_split_or_labelled_number_still_stops(parts):
    g = StreamGuard()
    out = "".join(g.feed(c) for c in [f"Patient {NAME} UMRN {parts[0]}", *parts[1:]])
    assert g.closed is True
    assert out.endswith(WITHHELD_NOTICE)


@pytest.mark.parametrize("number", ["123456", "1234 567", "12 34 56 7", "12-34-56", "G123 4567", "no. G123456"])
@pytest.mark.parametrize("tail", [[" 2 weeks"], [" 2", " weeks"], [" - ", "2", " beds"], [" 1", "0 days"], ["-7"]])
def test_stream_guard_digit_set_apart_from_any_complete_number_continues(number, tail):
    g = StreamGuard()
    first = g.feed(f"Patient {NAME} MRN {number}")
    assert not any(ch.isdigit() for ch in first)  # six digits or more stay hidden, so the number is never whole
    assert [g.feed(c) for c in tail] == tail
    assert g.closed is False


@pytest.mark.parametrize("text", ["Document D1234567 version 3 is current.", "Model A1234567 pump, serial 7654321."])
@pytest.mark.parametrize("size", [1, 5, 12, 60])
def test_stream_guard_unlabelled_code_after_masked_patient_continues(text, size):
    g = StreamGuard()
    assert "1234567" not in g.feed(f"Patient {NAME} UMRN G1234567. ")
    assert "".join(g.feed(text[i:i + size]) for i in range(0, len(text), size)) == text
    assert g.closed is False


@pytest.mark.parametrize("sep", [" - ", ". ", " \u2013 "])
def test_stream_guard_second_number_in_a_labelled_list_still_stops(sep):
    g = StreamGuard()
    out = "".join(g.feed(c) for c in [f"Patient {NAME} URN Z4809189", f"{sep}A92 ", "36 71", "9"])
    assert g.closed is True
    assert out.endswith(WITHHELD_NOTICE)


def test_stream_guard_masked_tail_catches_second_patient_umrn_and_trailing_digit():
    other = "Ja" + "ne Do" + "e"
    for head, tail, leaked in (
        (f"Patient {NAME} UMRN 1234567 and {other} UMRN ", "7654321", "7654321"),
        (f"Patient {NAME} UMRN 1234567 and {other} ", "UMRN 7654321", "7654321"),
        (f"Patient {NAME} UMRN 123456", "7", "7"),
    ):
        g = StreamGuard()
        first = g.feed(head)
        second = g.feed(tail)
        assert "[patient details removed]" in first
        assert second == WITHHELD_NOTICE
        assert g.closed is True
        assert g.feed("trailing") == ""
        assert leaked not in second


def test_stream_guard_masked_tail_allows_clean_followup_and_self_contained_phi():
    other = "Ja" + "ne Do" + "e"
    g = StreamGuard()
    first = g.feed(f"Ward note: {NAME} UMRN 1234567. ")
    mid = g.feed("Still open. ")
    third = g.feed(f"{other} UMRN 7654321.")
    assert first == "Ward note: [patient details removed] [patient details removed]. "
    assert mid == "Still open. "
    assert third == "[patient details removed] [patient details removed]."
    assert g.closed is False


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


def _sse_app(writer):
    from aiohttp import web

    from gateway.platforms.api_server_outbound_guard import install_outbound_guard

    async def h(req):
        return await writer(req)

    app = web.Application()
    app.router.add_get("/p", h)
    install_outbound_guard(app)
    return app


async def _get_body(app) -> str:
    client = await _client(app)
    try:
        return await (await client.get("/p")).text()
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_api_production_chat_completions_writer_split_identifier_is_stopped():
    """Drives the real ``_write_sse_chat_completion`` (role chunk, content deltas, finish chunk, [DONE])."""
    import asyncio

    from gateway.platforms.api_server_openai_routes import OpenAICompatRoutesMixin

    class _Stub(OpenAICompatRoutesMixin):
        def _sse_headers(self, request, extra=None):
            return {"Content-Type": "text/event-stream"}

    async def writer(req):
        q: asyncio.Queue = asyncio.Queue()
        for d in ["Patient " + NAME[:4], NAME[4:] + ", UMRN ", UMRN[:3], UMRN[3:], " end", None]:
            q.put_nowait(d)
        task = asyncio.ensure_future(asyncio.sleep(0, result=({"final_response": "", "completed": True}, {})))
        return await _Stub()._write_sse_chat_completion(req, "chatcmpl-x", "m", 1, q, task)

    body = await _get_body(_sse_app(writer))
    assert UMRN not in body and UMRN[3:] not in body.replace(WITHHELD_NOTICE, "")
    assert "outbound_withheld" in body and " end" not in body


@pytest.mark.asyncio
async def test_api_production_chat_completions_writer_clean_stream_unchanged():
    import asyncio

    from gateway.platforms.api_server_openai_routes import OpenAICompatRoutesMixin

    class _Stub(OpenAICompatRoutesMixin):
        def _sse_headers(self, request, extra=None):
            return {"Content-Type": "text/event-stream"}

    async def writer(req):
        q: asyncio.Queue = asyncio.Queue()
        for d in ["The ward ", "round is ", "at nine.", None]:
            q.put_nowait(d)
        task = asyncio.ensure_future(asyncio.sleep(0, result=({"final_response": "The ward round is at nine.", "completed": True}, {})))
        return await _Stub()._write_sse_chat_completion(req, "chatcmpl-x", "m", 1, q, task)

    body = await _get_body(_sse_app(writer))
    assert "".join(
        json.loads(ln[6:])["choices"][0]["delta"].get("content", "")
        for ln in body.splitlines() if ln.startswith("data: {")
    ) == "The ward round is at nine."
    assert "outbound_withheld" not in body and "[DONE]" in body


def _frames(*chunks):
    from gateway.platforms.api_server import _sse_frame

    return b"".join(_sse_frame(c) for c in chunks)


def _choice_chunk(index, content):
    return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": index, "delta": {"content": content}}]}


@pytest.mark.asyncio
async def test_api_sse_guard_state_is_per_choice_index():
    """Interleaved choices: each choice's text is its own stream, so a split in choice 1 is caught even
    though choice 0's chunks arrive between its pieces, and choice 0 text never joins choice 1's."""
    async def writer(req):
        from aiohttp import web

        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)
        await resp.write(_frames(
            _choice_chunk(1, "Patient " + NAME[:4]), _choice_chunk(0, "Fine "), _choice_chunk(1, NAME[4:] + ", UMRN "),
            _choice_chunk(0, "text "), _choice_chunk(1, UMRN[:3]), _choice_chunk(0, "here"), _choice_chunk(1, UMRN[3:])))
        return resp

    body = await _get_body(_sse_app(writer))
    assert UMRN not in body and "outbound_withheld" in body


@pytest.mark.asyncio
async def test_api_sse_metadata_and_other_fields_do_not_join_text_stream():
    """A name in event metadata and a number in the text stream are different streams: no false hit."""
    async def writer(req):
        from aiohttp import web

        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)
        meta = {"id": "Patient " + NAME + ", UMRN ", "choices": [{"index": 0, "delta": {"content": UMRN[:3]}}]}
        more = {"id": "x", "choices": [{"index": 0, "delta": {"content": UMRN[3:] + " bed free"}}]}
        await resp.write(_frames(meta, more))
        return resp

    body = await _get_body(_sse_app(writer))
    # The id field itself is a restricted pair and is masked on its own; the text stream (digits only,
    # no name in it) is released untouched.
    assert NAME not in body or UMRN not in body.split("choices", 1)[0]
    assert UMRN[3:] + " bed free" in body


@pytest.mark.asyncio
async def test_api_sse_responses_api_events_split_identifier_is_stopped():
    from gateway.platforms.api_server import _sse_frame

    async def writer(req):
        from aiohttp import web

        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)

        def ev(text, out=0, item="msg_1"):
            return _sse_frame(
                {"type": "response.output_text.delta", "item_id": item, "output_index": out, "content_index": 0,
                 "delta": text, "logprobs": []}, event="response.output_text.delta")

        for t in ["Patient " + NAME[:4], NAME[4:] + ", UMRN ", UMRN[:3], UMRN[3:], " end"]:
            await resp.write(ev(t))
        await resp.write(b"data: [DONE]\n\n")
        return resp

    body = await _get_body(_sse_app(writer))
    assert UMRN not in body and " end" not in body and "outbound_withheld" in body


@pytest.mark.asyncio
async def test_api_sse_responses_api_items_are_independent_streams():
    from gateway.platforms.api_server import _sse_frame

    async def writer(req):
        from aiohttp import web

        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)
        for item, t in [("a", "Patient " + NAME + ", UMRN "), ("b", UMRN + " bed")]:
            await resp.write(_sse_frame(
                {"type": "response.output_text.delta", "item_id": item, "output_index": 0, "delta": t},
                event="response.output_text.delta"))
        return resp

    body = await _get_body(_sse_app(writer))
    # Item "a" ends with ", UMRN " and item "b" starts with the number: not one stream, nothing joined.
    assert "outbound_withheld" not in body


def test_api_server_installs_the_guard():
    import inspect

    from gateway.platforms import api_server

    assert "install_outbound_guard(self._app)" in inspect.getsource(api_server.APIServerAdapter.connect)


# --- Telegram native media captions ------------------------------------------------------------------


def _media_adapter():
    adapter = _tg_adapter(AsyncMock(return_value=MagicMock(message_id=1)))
    for name in ("send_photo", "send_document", "send_video", "send_animation", "send_audio", "send_voice", "send_media_group"):
        setattr(adapter._bot, name, AsyncMock(return_value=MagicMock(message_id=2)))
    return adapter


@pytest.mark.asyncio
@pytest.mark.parametrize("method,key", [
    ("send_photo", "photo"), ("send_document", "document"), ("send_video", "video"),
    ("send_animation", "animation"), ("send_audio", "audio"), ("send_voice", "voice")])
async def test_telegram_native_media_caption_is_guarded(method, key):
    adapter = _media_adapter()
    await adapter._send_media(getattr(adapter._bot, method), "123", None, None, key, **{key: b"x"}, caption=RESTRICTED, parse_mode="MarkdownV2")
    kwargs = getattr(adapter._bot, method).await_args.kwargs
    assert not _leaks(kwargs["caption"]) and "parse_mode" not in kwargs
    await adapter._send_media(getattr(adapter._bot, method), "123", None, None, key, **{key: b"x"}, caption=CLEAN)
    assert getattr(adapter._bot, method).await_args.kwargs["caption"] == CLEAN


@pytest.mark.asyncio
async def test_telegram_native_media_secret_caption_is_withheld():
    adapter = _media_adapter()
    await adapter._send_media(adapter._bot.send_photo, "123", None, None, "photo", photo=b"x", caption=SECRET)
    assert adapter._bot.send_photo.await_args.kwargs["caption"] == WITHHELD_NOTICE


@pytest.mark.asyncio
async def test_telegram_native_media_caption_fails_closed_without_filter(filter_broken):
    adapter = _media_adapter()
    await adapter._send_media(adapter._bot.send_document, "123", None, None, "document", document=b"x", caption=CLEAN)
    assert adapter._bot.send_document.await_args.kwargs["caption"] == WITHHELD_NOTICE


@pytest.mark.asyncio
async def test_telegram_native_media_retry_attempt_is_guarded(monkeypatch):
    """The stale-topic retry rebuilds kwargs; both attempts must carry a guarded caption."""
    adapter = _media_adapter()
    monkeypatch.setattr(adapter, "_should_retry_without_dm_topic_reply_anchor", lambda *a, **k: True)
    calls = []

    async def flaky(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise RuntimeError("reply target gone")
        return MagicMock(message_id=3)

    await adapter._send_with_dm_topic_reply_anchor_retry(
        flaky, {"chat_id": "123", "photo": b"x", "caption": RESTRICTED, "reply_to_message_id": 5}, {}, 5, "photo")
    assert len(calls) == 2, "retry did not happen — assertion would be vacuous"
    assert not any(_leaks(str(c["caption"])) for c in calls)


@pytest.mark.asyncio
async def test_telegram_media_group_captions_are_guarded():
    class InputMediaPhoto:  # stand-in: other tests replace the telegram module with a mock
        def __init__(self, media, caption=None, parse_mode="MarkdownV2"):
            self.media, self.caption, self.parse_mode = media, caption, parse_mode

    adapter = _media_adapter()
    media = [InputMediaPhoto(media=b"x", caption=RESTRICTED), InputMediaPhoto(media=b"y", caption=CLEAN)]
    await adapter._send_media(adapter._bot.send_media_group, "123", None, None, "media group", media=media)
    sent = adapter._bot.send_media_group.await_args.kwargs["media"]
    assert not _leaks(sent[0].caption) and sent[1].caption == CLEAN
    assert _leaks(media[0].caption), "caller's object must not be mutated"


@pytest.mark.asyncio
async def test_telegram_public_send_document_and_photo_caption_reach_bot_guarded(tmp_path):
    adapter = _media_adapter()
    f = tmp_path / "a.txt"
    f.write_text("x")
    await adapter.send_document("123", str(f), caption=RESTRICTED)
    assert not _leaks(adapter._bot.send_document.await_args.kwargs["caption"])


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
