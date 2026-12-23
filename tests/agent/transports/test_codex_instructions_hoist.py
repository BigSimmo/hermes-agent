"""GPT-6.2+ on api.openai.com: the system prompt goes in a leading developer message, not top-level
``instructions``, which OpenAI bills at the uncached rate on every request for those models."""

import pytest

from agent.codex_responses_adapter import _preflight_codex_api_kwargs
from agent.conversation_loop import _system_prompt_for_hooks
from agent.transports import get_transport
from agent.transports.codex import _bills_top_level_instructions_uncached

OPENAI = "https://api.openai.com/v1"
CODEX_BACKEND = "https://chatgpt.com/backend-api/codex"
SYSTEM = "You are Hermes. Stable system prompt."


@pytest.fixture
def transport():
    import agent.transports.codex  # noqa: F401  (registers the transport)
    return get_transport("codex_responses")


def _build(transport, model, base_url, **extra):
    return transport.build_kwargs(
        model=model,
        messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": "Hi"}],
        tools=[],
        base_url=base_url,
        **extra,
    )


@pytest.mark.parametrize("model", ["gpt-6.2-sol", "gpt-6.2-astra", "openai/gpt-6.3-astra", "gpt-7", "gpt-6.10-luna"])
def test_newer_models_on_openai_api_are_judged(model):
    assert _bills_top_level_instructions_uncached(model, OPENAI)


@pytest.mark.parametrize(
    "model,base_url",
    [
        ("gpt-6.1-terra", OPENAI),
        ("gpt-6-astra", OPENAI),
        ("gpt-5.6", OPENAI),
        ("claude-opus-5-6", OPENAI),
        ("gpt-6.2-sol", CODEX_BACKEND),
        ("gpt-6.2-sol", "https://openrouter.ai/api/v1"),
        ("gpt-6.2-sol", None),
    ],
)
def test_other_models_and_routes_are_left_alone(model, base_url):
    assert not _bills_top_level_instructions_uncached(model, base_url)


def test_build_kwargs_moves_system_prompt_into_leading_developer_message(transport):
    kw = _build(transport, "gpt-6.2-sol", OPENAI)

    assert "instructions" not in kw
    first = kw["input"][0]
    assert first == {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": SYSTEM}]}
    assert kw["input"][1]["role"] == "user"


def test_cache_key_is_unchanged_by_the_move(transport):
    moved = _build(transport, "gpt-6.2-sol", OPENAI, session_id="s1")
    kept = _build(transport, "gpt-6.1-terra", OPENAI, session_id="s1")

    assert moved["prompt_cache_key"] == kept["prompt_cache_key"]


@pytest.mark.parametrize("model,base_url", [("gpt-6.1-terra", OPENAI), ("gpt-6.2-sol", CODEX_BACKEND)])
def test_build_kwargs_keeps_instructions_elsewhere(transport, model, base_url):
    kw = _build(transport, model, base_url)

    assert kw["instructions"] == SYSTEM
    assert all(item.get("role") != "developer" for item in kw["input"] if isinstance(item, dict))


def test_preflight_accepts_the_moved_prompt_and_is_idempotent(transport):
    kw = _build(transport, "gpt-6.2-sol", OPENAI)

    once = _preflight_codex_api_kwargs(kw)
    twice = _preflight_codex_api_kwargs(once)

    assert "instructions" not in once
    assert once["input"][0]["role"] == "developer"
    assert once["input"][0]["content"] == [{"type": "input_text", "text": SYSTEM}]
    assert twice == once


def test_preflight_still_refuses_a_developer_message_after_the_start():
    kwargs = {
        "model": "gpt-6.2-sol",
        "instructions": SYSTEM,
        "input": [
            {"type": "message", "role": "user", "content": "Hi"},
            {"type": "message", "role": "developer", "content": "late"},
        ],
        "store": False,
    }
    with pytest.raises(ValueError, match="unsupported item shape"):
        _preflight_codex_api_kwargs(kwargs)


def test_preflight_still_requires_instructions_without_a_moved_prompt():
    kwargs = {"model": "gpt-6.1-terra", "input": [{"type": "message", "role": "user", "content": "Hi"}], "store": False}
    with pytest.raises(ValueError, match="instructions"):
        _preflight_codex_api_kwargs(kwargs)


def test_hooks_still_see_the_moved_system_prompt(transport):
    kw = _build(transport, "gpt-6.2-sol", OPENAI)

    assert _system_prompt_for_hooks(kw, kw["input"]) == SYSTEM
