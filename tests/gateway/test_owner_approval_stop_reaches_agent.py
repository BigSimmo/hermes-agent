"""Typed "stop" with owner approvals on: it cancels the approval AND reaches the running job, whatever is broken.

Real GatewayRunner, TelegramAdapter and session authority; messages enter through ``adapter.handle_message``. Only the
agent, the sends and the approval endpoints are stand-ins, and all data is made up.
"""
import asyncio
import datetime as dt
import threading
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from agent import estop
from agent import owner_approval_intake as oai
from tests.agent.test_owner_approval_intake import (  # noqa: F401  (intake_env is a fixture)
    OWNER_ID, _pending, _read_store, _tg_update, intake_env, requires_ai_rules)
from tests.waiting import async_wait_until

pytestmark = [pytest.mark.asyncio, requires_ai_rules]


@pytest_asyncio.fixture
async def chat(monkeypatch, intake_env):  # noqa: F811
    from gateway.config import GatewayConfig, Platform, PlatformConfig
    from gateway.platforms.base import SendResult
    from gateway.platforms.event import MessageEvent
    from gateway.run import GatewayRunner
    from gateway.run_turn_runner import TurnRunner
    from gateway.session_authority import initialize_session_authority
    from plugins.platforms.telegram.adapter import TelegramAdapter

    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", OWNER_ID)
    runner = GatewayRunner(GatewayConfig())
    adapter = TelegramAdapter(PlatformConfig(enabled=True, token="fixture-token", typing_indicator=False))
    sent, seen, interrupts = [], [], []

    async def send(chat_id, content, reply_to=None, metadata=None):
        sent.append(content)
        return SendResult(success=True, message_id="900")

    monkeypatch.setattr(adapter, "send", send)
    adapter.gateway_runner = runner
    runner.adapters = {Platform.TELEGRAM: adapter}
    await initialize_session_authority(runner, profile_id="default", instance_id="owner")
    runner._wire_adapter_handlers(adapter)
    store = oai.PendingRequestStore()
    runner._owner_approval_config = intake_env.make_config()
    runner._owner_approval_pending_store = store
    runner._owner_approval_http_post = intake_env.http_post
    source = adapter.build_source(chat_id=OWNER_ID, chat_type="dm", user_id=OWNER_ID)
    key = runner.session_store._generate_session_key(source)
    release, ready = threading.Event(), threading.Event()

    class Agent:
        def interrupt(self, message=None, *_a, **_k):
            interrupts.append(message)
            release.set()

    def run_sync(self):
        seen.append(self._ctx.message)
        if len(seen) == 1:
            self._runner._session_state(self._ctx.session_key).turn.agent = Agent()
            ready.set()
            release.wait(20)
        result = {"final_response": "ok", "messages": [], "completed": True}
        self._ctx.result_holder[0] = result
        return result

    monkeypatch.setattr(TurnRunner, "run_sync", run_sync)

    async def say(text, message_id, reply_to=None):
        raw = _tg_update(text=text, message_id=message_id, date=int(time.time()),
                         reply_to_message={"message_id": reply_to} if reply_to else None)["message"]
        await adapter.handle_message(MessageEvent(text=text, source=source, message_id=str(message_id), raw_message=raw))

    opened = []

    async def work():
        opened.append(asyncio.create_task(say("start the long job", 10)))
        await async_wait_until(ready.is_set, what="the running agent")

    def ask(**kw):
        asked = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat()
        store.register(_pending(asked_at=asked, **kw))

    yield SimpleNamespace(say=say, work=work, ask=ask, sent=sent, seen=seen, interrupts=interrupts, runner=runner, env=intake_env)
    release.set()
    await asyncio.gather(*opened)
    await async_wait_until(lambda: not runner._is_session_running(key) and not adapter._background_tasks, what="the turns to end")


async def _approve(chat):
    """One yes is signed, and he has been told."""
    chat.ask()
    await chat.say("yes", 50, 40)
    await async_wait_until(lambda: chat.sent, what="the answer to his yes")
    assert len(_signed(chat.env)) == 1, chat.sent


async def _told(chat, text):
    await async_wait_until(lambda: any(text in s for s in chat.sent), what=f"{text!r} to be said")
    await asyncio.sleep(0.05)
    assert sum(text in s for s in chat.sent) == 1, chat.sent


def _signed(env):
    return [rec for rec in _read_store(env.store_path) if rec.get("sig")]


@pytest.mark.parametrize("text", ["stop", "no", "wait", "cancel that", "ok stop"])
async def test_stop_cancels_the_live_yes_and_interrupts_the_job(chat, text):
    await _approve(chat)
    await chat.work()
    await chat.say(text, 60)
    await _told(chat, "is cancelled")
    await async_wait_until(lambda: chat.interrupts, what="the job to be interrupted")
    assert _signed(chat.env) == []


@pytest.mark.parametrize("text", ["stop", "no", "cancel that"])
async def test_stop_with_a_request_waiting_refuses_it_and_interrupts_the_job(chat, text):
    chat.ask()
    await chat.work()
    await chat.say(text, 60)
    await _told(chat, "Not approved")
    await async_wait_until(lambda: chat.interrupts, what="the job to be interrupted")
    assert _read_store(chat.env.store_path) == []


@pytest.mark.parametrize("fault", ["no rules", "damaged record", "crash"])
@pytest.mark.parametrize("busy", [True, False], ids=["busy", "idle"])
async def test_a_fault_never_uses_the_message_up(chat, monkeypatch, fault, busy):
    await _approve(chat)
    if fault == "no rules":
        monkeypatch.setattr(oai, "load_channel_approval", lambda _p: (_ for _ in ()).throw(oai.IntakeUnavailable("ai-rules-missing")))
    elif fault == "damaged record":
        chat.env.store_path.write_bytes(chat.env.store_path.read_bytes() + b"{oops\n")
    else:
        monkeypatch.setattr(oai, "_withdraw", lambda *_a, **_k: 1 / 0)
    if busy:
        await chat.work()
        await chat.say("stop", 60)
        await async_wait_until(lambda: chat.interrupts, what="the job to be interrupted")
    else:   # nothing runs: the message must become the agent's next turn
        chat.seen.append("(no held turn)")
        await chat.say("no", 60)
        await async_wait_until(lambda: any("no" == str(m).strip().splitlines()[-1] for m in chat.seen), what="the agent to get the message")
    await _told(chat, "Nothing was cancelled")


async def test_a_slow_approval_check_does_not_hold_up_stop(chat, monkeypatch):
    await _approve(chat)
    await chat.work()
    held = threading.Event()
    real = oai._withdraw
    monkeypatch.setattr(oai, "_withdraw", lambda *a, **k: held.wait(15) and real(*a, **k))
    monkeypatch.setattr(type(chat.runner), "_OWNER_CHECK_WAIT_S", 0.2)
    try:
        await asyncio.wait_for(chat.say("stop", 60), 5)
        await async_wait_until(lambda: chat.interrupts, timeout=5, what="the job to be interrupted")
    finally:
        held.set()
    await async_wait_until(lambda: any("is cancelled" in s for s in chat.sent), what="the late cancellation notice")
    assert _signed(chat.env) == []


async def test_stop_with_approvals_off_is_unchanged(chat):
    chat.runner._owner_approval_config = oai.OwnerIntakeConfig(enabled=False)
    await chat.work()
    before = len(chat.sent)
    await chat.say("stop", 60)
    await async_wait_until(lambda: chat.interrupts, what="the job to be interrupted")
    assert not any("approv" in s.lower() or "cancelled" in s for s in chat.sent[before:])


async def test_a_paused_idle_hermes_still_takes_a_yes_back(chat, monkeypatch, tmp_path):
    home = tmp_path / "paused-home"
    home.mkdir()
    await _approve(chat)
    monkeypatch.setenv("HERMES_HOME", str(home))
    estop.engage("test")
    turns = len(chat.seen)
    await chat.say("cancel that", 60)
    await _told(chat, "is cancelled")
    assert _signed(chat.env) == [] and "Hermes is paused" in chat.sent[-1]
    before = len(chat.sent)
    await chat.say("hello", 61)
    await async_wait_until(lambda: len(chat.sent) > before, what="the pause notice")
    assert chat.sent[-1].startswith("\u23f8") and len(chat.seen) == turns
    estop.disengage()
