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
from agent.outbound_guard import HIDDEN, WITHHELD_NOTICE, StreamGuard, guard_text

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


def test_patient_pair_and_secret_are_hidden():
    masked = guard_text(RESTRICTED)
    assert not _leaks(masked) and "review" in masked
    assert guard_text(f"ok {SECRET}") == f"ok {HIDDEN}"


def test_guard_is_idempotent():
    assert guard_text(guard_text(RESTRICTED)) == guard_text(RESTRICTED)
    assert guard_text(WITHHELD_NOTICE) == WITHHELD_NOTICE


def test_missing_filter_fails_closed(filter_broken):
    assert guard_text(CLEAN) == WITHHELD_NOTICE


def test_raising_filter_fails_closed(filter_raises):
    assert guard_text(CLEAN) == WITHHELD_NOTICE


MASK = "[patient details removed]"
SPLIT_KEY = "sk-an" + "t-api03-" + "ABCDEFGHIJKLMNOPQRSTUVWX" + "1234567890"
OTHER = "Ja" + "ne Do" + "e"
KEY_BLOCK = "\n".join(["-----BEGIN " + "PRIVATE KEY-----", "MIIEvQIBADANBgkqh" + "kiG9w0BAQEF", "AASCBKcwggSjAgEAAoIB", "-----END " + "PRIVATE KEY-----"])
REST = "Olanzapine 10 mg nocte continues, review in 2 weeks."


def _stream(chunks):
    g = StreamGuard()
    return "".join(g.feed(c) for c in chunks if c) + g.finish(), g


def _pieces_of(value, size):
    return [value[i:i + size] for i in range(len(value) - size + 1)]


# (text, values that must not appear even in part, words that must still be sent)
HIDE_CASES = {
    "number_mid": (f"Patient {NAME} UMRN 1234567 settled. {REST}", ["1234567"], ["settled. " + REST]),
    "number_letter": (f"Patient {NAME}, UMRN {UMRN}. {REST}", [UMRN], [REST]),
    "number_groups": (f"Patient {NAME} MRN 123 45 67, {REST}", ["123 45 67"], [REST]),
    "number_dashes": (f"Patient {NAME} MRN 123-4567, {REST}", ["123-4567"], [REST]),
    "number_first": (f"UMRN 7654389 is {OTHER}. {REST}", ["7654389"], [REST]),
    "number_first_far": (f"MRN 7654389 {'was seen on the ward today, and ' * 5}by {OTHER}. {REST}", ["7654389"], [REST]),
    "number_end": (f"{REST} Patient {NAME} UMRN 7654389", ["7654389"], [REST]),
    "number_web": (f"Patient {NAME} MRN 123<b class=\"x y\">4567</b> seen. {REST}", ["123", "4567"], [REST]),
    "two_numbers": (f"Patient {NAME} UMRN 7654389 and {OTHER} UMRN 8975643. {REST}", ["7654389", "8975643"], [REST]),
    "medicare": (f"Patient {NAME} medicare 2345 67891 1. {REST}", ["2345 67891 1"], [REST]),
    "key": (f"Use token={SPLIT_KEY} now.\n{REST}", [SPLIT_KEY[7:]], ["Use ", "\n" + REST]),
    "key_start": (f"{SPLIT_KEY} is it.\n{REST}", [SPLIT_KEY[7:]], ["\n" + REST]),
    "key_end": (f"{REST} {SPLIT_KEY}", [SPLIT_KEY[7:]], [REST]),
    "two_keys": (f"{SPLIT_KEY} and pass" + f"word: hunter2hunter2 ok.\n{REST}", [SPLIT_KEY[7:], "hunter2hunter2"], ["\n" + REST]),
    "key_and_number": (f"token={SPLIT_KEY} \n{NAME} UMRN 7654389. {REST}", [SPLIT_KEY[7:], "7654389"], [REST]),
    "quoted": ('The pass' + f'word is "correct horse battery staple" today.\n{REST}', ["correct horse battery staple"], ["\n" + REST]),
    "json": ('{"api_' + f'key": "Qm3xV8 zLp0 Rt7w",\n "note": "{REST}"}}', ["Qm3xV8 zLp0 Rt7w"], [REST]),
    "url": (f"See https://user:Tr0ub4dor@example.org/x now.\n{REST}", ["Tr0ub4dor"], ["\n" + REST]),
    "key_block": (f"Key:\n{KEY_BLOCK}\nDone. {REST}", KEY_BLOCK.split("\n")[1:3], ["Key:\n", "\nDone. " + REST]),
    # Only the start of these is recognised; the rest of the line goes with it, and lines that can be more of it.
    "phrase": ("pass" + f"word: Correct7 horse battery staple\n{REST}", ["Correct7", "horse", "battery", "staple"], ["\n" + REST]),
    "key_two_lines": (f"token={SPLIT_KEY[:28]}\n{SPLIT_KEY[28:]}\n{REST}", [SPLIT_KEY[7:28], SPLIT_KEY[28:]], ["\n" + REST]),
    "key_second_line_words": (f"token={SPLIT_KEY[:28]}\n{SPLIT_KEY[28:]} is it\n{REST}", [SPLIT_KEY[7:28], SPLIT_KEY[28:]], ["\n" + REST]),
    "key_after_blank": (f"token={SPLIT_KEY[:28]}\n\n{SPLIT_KEY[28:]}\n{REST}", [SPLIT_KEY[7:28], SPLIT_KEY[28:]], ["\n" + REST]),
    "key_after_blanks": (f"token={SPLIT_KEY[:28]}\r\n \n\n{SPLIT_KEY[28:]}\n\n{REST}", [SPLIT_KEY[7:28], SPLIT_KEY[28:]], ["\n\n" + REST]),
    "key_then_blank": (f"token={SPLIT_KEY}\n\n{REST}", [SPLIT_KEY[7:]], ["\n\n" + REST]),
    "pin_groups": (f"pin: 4821 9933\n{REST}", ["4821", "9933"], ["\n" + REST]),
    "two_quoted": ("pass" + f'word: "abc12345" "defg6789"\n{REST}', ["abc12345", "defg6789"], ["\n" + REST]),
    "unclosed": ("pass" + f'word: "correct horse battery\n{REST}', ["correct", "horse", "battery"], ["\n" + REST]),
    "unclosed_end": (f"{REST}\npass" + 'word: "correct horse battery', ["correct", "horse", "battery"], [REST]),
    "number_after_tags": (f"Patient {NAME} {'<b></b>' * 100} UMRN 7654389. {REST}", ["7654389"], [REST]),
    "number_after_hidden": (f"Patient {NAME} {chr(0x200b) * 900} UMRN 7654389. {REST}", ["7654389"], [REST]),
    "number_before_tags": (f"UMRN 7654389 {'<b></b>' * 100} for {OTHER}. {REST}", ["7654389"], [REST]),
    "number_around_tags": (f"Patient {NAME} MRN 123{'<b></b>' * 400}4567 seen. {REST}", ["123", "4567"], [REST]),
}


def _assert_hidden(out, secrets, kept, where):
    for value in secrets:
        # Not even four characters in a row (three for the short halves of a number).
        assert not [p for p in _pieces_of(value, min(4, len(value))) if p in out], (where, out)
    for words in kept:
        assert words in out, (where, out)
    assert MASK in out or HIDDEN in out, (where, out)


@pytest.mark.parametrize("case", HIDE_CASES)
def test_whole_text_hides_the_part_and_sends_the_rest(case):
    text, secrets, kept = HIDE_CASES[case]
    out = guard_text(text)
    _assert_hidden(out, secrets, kept, case)
    assert guard_text(out) == out


@pytest.mark.parametrize("case", HIDE_CASES)
def test_stream_hides_the_part_at_every_split_position(case):
    text, secrets, kept = HIDE_CASES[case]
    for i in range(0, len(text), 1 + len(text) // 400):
        out, g = _stream([text[:i], text[i:]])
        assert g.closed is False
        _assert_hidden(out, secrets, kept, i)


@pytest.mark.parametrize("case", HIDE_CASES)
@pytest.mark.parametrize("size", [1, 2, 3, 5, 11])
def test_stream_hides_the_part_in_small_chunks_and_never_shows_it_midway(case, size):
    text, secrets, kept = HIDE_CASES[case]
    out, g = _stream([text[i:i + size] for i in range(0, len(text), size)])
    assert g.closed is False
    _assert_hidden(out, secrets, kept, size)


@pytest.mark.parametrize("chunks", [["Hello ", "there, ", "ward."], ["One", "word"], ["\n", "  ", "x"]])
def test_stream_clean_text_is_unchanged(chunks):
    out, g = _stream(chunks)
    assert out == "".join(chunks) and not g.closed


@pytest.mark.parametrize("text", [
    f"Dr Sarah Jones reviewed. {REST} ANC 2.1, BP 120/80, HR 72. ",
    "Ring 08 9224 2244 at 10:30 on 14/03/2026; bed 4 of 12 is free.\n\n| Day | Dose |\n| 1 | 12.5 mg |\n| 2 | 25 mg |\n",
    "Set the password in Settings, then rotate the token. The \"secret\" is regular review.\n`x = f(1, 2)`",
    "\u60a3\u8005\u306f\u5143\u6c17\u3067\u3059\u3002\u6b21\u56de\u306e\u8a3a\u5bdf\u306f3\u67085\u65e5\u3067\u3059\u3002" * 3,
    "UMRN format: a letter and seven digits, for example G0000000, with no name beside it.",
])
@pytest.mark.parametrize("size", [1, 4, 17, 1000])
def test_stream_ordinary_text_is_unchanged(text, size):
    out, g = _stream([text[i:i + size] for i in range(0, len(text), size)])
    assert out == text and not g.closed


def test_stream_ordinary_text_is_not_held_for_long():
    g = StreamGuard()
    sent = 0
    for i, ch in enumerate(f"Dr Sarah Jones reviewed the ward list. {REST} " * 5):
        sent += len(g.feed(ch))
        assert i + 1 - sent <= 24
    g = StreamGuard()  # text in a script without spaces does not wait for one
    assert g.feed("\u6b21\u56de\u306e\u8a3a\u5bdf" * 50)


def test_stream_remembers_a_name_after_finish():
    g = StreamGuard()
    first = g.feed(f"Patient {NAME} MRN 123") + g.finish()
    assert first.endswith("MRN 123")  # a finished message: three digits are not a number
    assert "4567" not in g.feed("4567 seen") + g.finish()


def test_stream_long_reply_with_many_numbers_hides_each():
    rows = "".join(f"{i}. Patient {NAME} UMRN {7000000 + i * 1357} stable on the ward.\n" for i in range(40))
    out, g = _stream([rows[i:i + 7] for i in range(0, len(rows), 7)])
    assert not g.closed and out.count("stable on the ward.") == 40
    assert not [i for i in range(40) if str(7000000 + i * 1357) in out]


@pytest.mark.parametrize("size", [1, 9, 1000])
def test_unfinished_key_block_is_not_sent(size):
    text = f"Key follows.\n{KEY_BLOCK[:-12]}"
    out, g = _stream([text[i:i + size] for i in range(0, len(text), size)])
    assert out.startswith("Key follows.\n") and out.endswith(WITHHELD_NOTICE) and g.closed
    assert not [p for line in KEY_BLOCK.split("\n")[1:3] for p in _pieces_of(line, 4) if p in out]
    assert g.feed("more ") == "" and g.finish() == ""
    assert guard_text(text) == WITHHELD_NOTICE


def test_stream_checker_failure_sends_nothing_more(filter_raises):
    g = StreamGuard()
    assert g.feed("Hello there, ward. ") == WITHHELD_NOTICE and g.closed
    assert g.feed("more ") == "" and g.finish() == ""


def test_stream_checker_failure_midway_sends_nothing_more(monkeypatch):
    g = StreamGuard()
    assert g.feed("Hello there. ") == "Hello there. "
    monkeypatch.setattr(outbound_guard, "_marked_spans", MagicMock(side_effect=RuntimeError("boom")))
    assert g.feed(f"Patient {NAME} UMRN 1234567") == WITHHELD_NOTICE
    assert g.finish() == ""


def test_checker_that_never_answers_withholds(monkeypatch):
    monkeypatch.setattr(outbound_guard, "_LOCK_WAIT_SECONDS", 0.01)
    with outbound_guard._filter_lock:
        assert guard_text(CLEAN) == WITHHELD_NOTICE
        assert StreamGuard().feed("Hello there. ") == WITHHELD_NOTICE


def test_hit_that_cannot_be_placed_is_not_sent(monkeypatch):
    monkeypatch.setattr(outbound_guard, "_secret_spans", lambda _m, _t: [])
    assert guard_text(f"ok {SECRET}") == WITHHELD_NOTICE
    out, g = _stream([f"ok {SECRET}", " later"])
    assert not _leaks(out) and g.closed


def test_result_is_checked_again_before_sending(monkeypatch):
    # A marker that would itself be refused must not go out.
    monkeypatch.setattr(outbound_guard, "HIDDEN", SECRET)
    assert guard_text(f"ok token={SPLIT_KEY}") == WITHHELD_NOTICE


def test_object_hides_fields_and_keeps_the_rest():
    value = {"pass" + "word": "hunter2hunter2", "note": f"token={SPLIT_KEY} ok", "n": 3, "list": ["fine", PAIR]}
    out, withheld = outbound_guard.guard_object(value)
    assert withheld is False and out["n"] == 3 and out["list"][0] == "fine"
    assert out["pass" + "word"] == HIDDEN and out["note"] == HIDDEN
    assert not _leaks(json.dumps(out)) and SPLIT_KEY not in json.dumps(out)


def test_object_hides_a_whole_structured_secret():
    halves = [SPLIT_KEY[:28], SPLIT_KEY[28:]]
    for value in ({"api_" + "key": halves, "note": "fine"}, {"auth_" + "token": {"a": halves[0], "b": [halves[1]]}, "note": "fine"},
                  {"token": halves, "note": "fine"}, {"lines": [f"token={halves[0]}", halves[1]], "note": "fine"}):
        out, withheld = outbound_guard.guard_object(value)
        text = json.dumps(out)
        assert not withheld and out["note"] == "fine"
        assert not [p for v in (SPLIT_KEY[7:28], SPLIT_KEY[28:]) for p in _pieces_of(v, 4) if p in text], text
    for value in ({"rows": [{"t": f"token={halves[0]}"}, {"t": halves[1]}]}, {"a": f"token={halves[0]}", "n": 3, "gap": "", "b": halves[1]}):
        out, withheld = outbound_guard.guard_object({**value, "finish_reason": "stop", "note": REST})
        text = json.dumps(out)
        assert not withheld and out["note"] == REST and out["finish_reason"] == "stop" and out.get("n", 3) == 3
        assert not [p for v in (SPLIT_KEY[7:28], SPLIT_KEY[28:]) for p in _pieces_of(v, 4) if p in text], text
    out, _ = outbound_guard.guard_object({"text": "pass" + 'word: "correct horse battery'})
    assert out == {"text": HIDDEN}


def test_finish_does_not_release_an_unclosed_value():
    g = StreamGuard()
    out = g.feed("The ward is quiet.\npass" + 'word: "correct horse ') + g.feed("battery") + g.finish()
    assert out.startswith("The ward is quiet.\n") and not any(w in out for w in ("correct", "horse", "battery"))
    more = g.feed("staple and more\n") + g.feed(REST) + g.finish()  # the next message can go on with it
    assert "staple" not in more and REST in more


@pytest.mark.parametrize("size", [40, 400])
def test_long_unfinished_key_block_is_read_in_reasonable_time(size):
    import time

    line = "MIIEvQIBADANBgkqh" + "kiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
    text = KEY_BLOCK.split("\n")[0] + "\n" + line * 2100  # about 110 KB
    began = time.monotonic()
    out, g = _stream([text[i:i + size] for i in range(0, len(text), size)])
    assert out == WITHHELD_NOTICE and g.closed
    assert time.monotonic() - began < 20


def test_too_much_held_text_is_withheld(monkeypatch):
    monkeypatch.setattr(outbound_guard, "_MAX_HELD", 5000)
    g = StreamGuard()
    out = "".join(g.feed(f"token={SPLIT_KEY} " if i == 0 else "more words ") for i in range(1000)) + g.finish()
    assert out == WITHHELD_NOTICE and g.closed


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


async def _telegram_stream(text, size, *, limit=4096, transport="edit", stream_last=True):
    """Every text the chat showed while ``text`` streamed in, and the last text of each message."""
    import asyncio

    from gateway.stream_consumer import GatewayStreamConsumer, StreamConsumerConfig

    shown, messages, ids = [], {}, iter(range(100, 10_000))

    async def send(**kw):
        mid = next(ids)
        shown.append(kw["text"])
        messages[mid] = kw["text"]
        return MagicMock(message_id=mid)

    async def edit(**kw):
        shown.append(kw["text"])
        messages[int(kw["message_id"])] = kw["text"]

    async def draft(**kw):
        shown.append(kw["text"])
        return True

    adapter = _tg_adapter(AsyncMock(side_effect=send))
    adapter.MAX_MESSAGE_LENGTH = limit
    adapter._rich_messages_enabled = False
    adapter._bot.edit_message_text = AsyncMock(side_effect=edit)
    adapter._bot.send_message_draft = AsyncMock(side_effect=draft)
    adapter._chat_outbound_slot_remaining = lambda _c: 0
    *earlier, text = [text] if isinstance(text, str) else text  # several: a tool call between each
    consumer = GatewayStreamConsumer(adapter, "123", StreamConsumerConfig(
        edit_interval=0.0, buffer_threshold=1, cursor=" \u2589", transport=transport, chat_type="dm"))
    real_sleep = asyncio.sleep
    with patch("gateway.stream_consumer.asyncio.sleep", lambda _s: real_sleep(0.0005)):
        task = asyncio.create_task(consumer.run())
        for part in [*earlier, text if stream_last else ""]:
            for i in range(0, len(part), size):
                consumer.on_delta(part[i:i + size])
                await real_sleep(0.004)
            if part is not text:
                consumer.on_segment_break()
        consumer.finish(text)
        await task
    return shown, list(messages.values()), consumer


def _plain(text: str) -> str:
    return text.replace("\\", "")


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["edit", "draft"])
@pytest.mark.parametrize("size", [1, 4, 9])
@pytest.mark.parametrize("case", ["number_letter", "number_groups", "key", "quoted", "two_numbers"])
async def test_telegram_live_message_never_shows_a_half(case, size, transport):
    text, secrets, _ = HIDE_CASES[case]
    shown, messages, consumer = await _telegram_stream(text, size, transport=transport)
    assert len(shown) > 3
    for state in map(_plain, shown):
        for value in secrets:
            assert not [p for p in _pieces_of(value, min(4, len(value))) if p in state], state
    assert _plain(messages[-1]).endswith(REST) and consumer.delivered_final_matches(text) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("pad", range(0, 60, 3))
async def test_telegram_split_at_the_length_limit_never_shows_a_half(pad):
    text = "\u00b7" * 340 + "x" * pad + f" {NAME} UMRN 7654389 token={SPLIT_KEY}\nand the rest of it. " + "Reviewed on the ward. " * 40
    shown, messages, consumer = await _telegram_stream(text, 13, limit=500)
    assert len(messages) > 1
    for state in map(_plain, shown):
        assert not [p for v in ("7654389", SPLIT_KEY[7:]) for p in _pieces_of(v, 4) if p in state], state
    assert "andtherestofit" in "".join(_plain("".join(messages)).split())
    assert consumer.delivered_final_matches(text) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [4, 1000])
@pytest.mark.parametrize("stream_last", [True, False])
@pytest.mark.parametrize("parts, secret", [
    ((f"Patient {NAME} here.", f"UMRN 7654389 is stable. {REST}"), "7654389"),
    ((f"The token={SPLIT_KEY[:28]}", f"{SPLIT_KEY[28:]}\n{REST}"), SPLIT_KEY[28:]),
])
async def test_telegram_final_reply_is_read_with_the_messages_before_it(parts, secret, stream_last, size):
    shown, messages, consumer = await _telegram_stream(parts, size, stream_last=stream_last)
    for state in map(_plain, shown):
        assert not [p for p in _pieces_of(secret, 4) if p in state], state
    own_send = await _gateway_own_send(consumer, parts[-1])
    assert not [p for p in _pieces_of(secret, 4) if p in own_send] and REST in own_send
    if stream_last:
        assert REST in _plain(messages[-1]) and consumer.delivered_final_matches(parts[-1]) is True


async def _gateway_own_send(consumer, text):
    """The reply the gateway is left with when it has to send it itself."""
    from gateway.run_turn import GatewayTurnMixin

    turn, response = object.__new__(type("Turn", (GatewayTurnMixin,), {})), {"final_response": text}
    ctx = MagicMock(stream_consumer_holder=[consumer], session_key="s")
    with patch.object(GatewayTurnMixin, "_run_agent_stream_confirmed_final_delivery", lambda *_a, **_k: False):
        consumer._final_content_delivered = False
        await turn._run_agent_mark_streamed_delivery(response, ctx)
    return response["final_response"]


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
async def test_api_json_secret_is_hidden_and_the_rest_sent():
    client = await _client(_api_app(handler_json={"content": f"Hi {SECRET}", "ok": CLEAN}))
    try:
        resp = await client.get("/j")
        body = await resp.text()
    finally:
        await client.close()
    assert resp.status == 200 and json.loads(body) == {"content": f"Hi {HIDDEN}", "ok": CLEAN}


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
async def test_api_sse_identifier_split_across_chunks_is_hidden():
    chunks = ["Patient " + NAME[:4], NAME[4:] + ", UMRN ", UMRN[:3], UMRN[3:], " end"]
    client = await _client(_api_app(sse_chunks=chunks))
    try:
        body = await (await client.get("/s")).text()
    finally:
        await client.close()
    assert _content(body) == f"Patient {NAME}, UMRN {MASK} end"
    assert body.endswith("data: [DONE]\n\n") and UMRN[:3] not in body and UMRN[3:] not in body


def _content(body: str, index: int = 0) -> str:
    """The text a client would put together for one choice."""
    out = ""
    for ln in body.splitlines():
        if ln.startswith("data: {"):
            for choice in json.loads(ln[6:]).get("choices", []):
                if choice.get("index", 0) == index:
                    out += choice.get("delta", {}).get("content") or ""
    return out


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
async def test_api_production_chat_completions_writer_split_identifier_is_hidden():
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
    assert _content(body) == f"Patient {NAME}, UMRN {MASK} end"
    assert UMRN[:3] not in body and UMRN[3:] not in body and "outbound_withheld" not in body
    # All of the text comes before the frame that ends the answer.
    assert body.index(" end") < body.index('"finish_reason": "stop"') < body.index("[DONE]")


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
    assert _content(body, 0) == "Fine text here" and _content(body, 1) == f"Patient {NAME}, UMRN {MASK}"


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
async def test_api_sse_responses_api_events_split_identifier_is_hidden():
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
    deltas = [json.loads(ln[6:])["delta"] for ln in body.splitlines() if ln.startswith("data: {")]
    assert "".join(deltas) == f"Patient {NAME}, UMRN {MASK} end"
    assert len(deltas) == 5  # every frame is still sent once


async def _sse_body(frames) -> str:
    async def writer(req):
        from aiohttp import web

        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)
        for frame in frames:
            await resp.write(frame)
        return resp

    return await _get_body(_sse_app(writer))


@pytest.mark.asyncio
async def test_api_sse_frame_hides_a_key_that_runs_on_into_the_next_field():
    from gateway.platforms.api_server import _sse_frame

    rows = [{"t": f"token={SPLIT_KEY[:28]}"}, {"t": SPLIT_KEY[28:]}]
    body = await _sse_body([_sse_frame({"type": "tool.output", "rows": rows, "status": "ok", "note": REST}, event="tool.output")])
    assert REST in body and '"ok"' in body
    assert not [p for v in (SPLIT_KEY[7:28], SPLIT_KEY[28:]) for p in _pieces_of(v, 4) if p in body], body


@pytest.mark.asyncio
async def test_api_sse_frames_keep_order_and_numbers_and_text_precedes_its_end():
    from gateway.platforms.api_server import _sse_frame

    names = ["Patient " + NAME, ", MRN 12", "34", "567 is ", "well"]
    seq = [{"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "delta": d} for d in names]
    seq.insert(3, {"type": "response.output_item.done", "output_index": 5, "item": {"id": "tool"}})
    seq += [{"type": "response.output_text.done", "item_id": "m", "output_index": 0, "text": "".join(names)}, {"type": "response.completed"}]
    body = await _sse_body([_sse_frame({**f, "sequence_number": i}, event=f["type"]) for i, f in enumerate(seq)])
    got = [json.loads(ln[6:]) for ln in body.splitlines() if ln.startswith("data: ")]
    assert [f["sequence_number"] for f in got] == list(range(len(seq)))
    assert "".join(f.get("delta", "") for f in got) == f"Patient {NAME}, MRN {MASK} is well"
    assert "1234567" not in body and "".join(f.get("delta", "") for f in got[:-2]).endswith("well")


@pytest.mark.asyncio
async def test_api_sse_held_text_goes_out_when_the_stream_just_ends():
    assert _content(await _sse_body([_frames(_choice_chunk(0, "One ")), b": keepalive\n\n", _frames(_choice_chunk(0, "word"))])) == "One word"


@pytest.mark.asyncio
async def test_api_sse_unfinished_key_block_ends_the_stream_with_an_error():
    body = await _sse_body([_frames(_choice_chunk(0, f"Key: {KEY_BLOCK[:60]}")), _frames(_choice_chunk(0, " more text")), b"data: [DONE]\n\n"])
    assert KEY_BLOCK[30:50] not in body and "more" not in body
    assert "outbound_withheld" in body and "[DONE]" not in body


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [1, 3, 8])
@pytest.mark.parametrize("case", ["number_letter", "key", "key_block", "two_numbers", "quoted"])
async def test_api_sse_hides_the_part_in_small_chunks(case, size):
    text, secrets, kept = HIDE_CASES[case]
    frames = [_frames(_choice_chunk(0, text[i:i + size])) for i in range(0, len(text), size)]
    body = await _sse_body([*frames, b"data: [DONE]\n\n"])
    _assert_hidden(_content(body), secrets, kept, size)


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
async def test_telegram_native_media_secret_caption_is_hidden():
    adapter = _media_adapter()
    await adapter._send_media(adapter._bot.send_photo, "123", None, None, "photo", photo=b"x", caption=SECRET)
    assert adapter._bot.send_photo.await_args.kwargs["caption"] == HIDDEN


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
