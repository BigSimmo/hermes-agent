"""Tests for sanitize_anthropic_kwargs (#31673).

Guards the Anthropic Messages dispatch boundary against Responses-API-only
kwargs (``instructions``, ``input``, ``store``, ``parallel_tool_calls``)
leaking in under an api_mode-flip race. The Anthropic SDK raises a
non-retryable ``TypeError`` on any of them, killing the whole turn.
"""

from agent.anthropic_adapter import (
    sanitize_anthropic_kwargs,
)

def _fake_anthropic_call(**kwargs):
    """Mimic the Anthropic SDK's strict kwarg signature."""
    allowed = {
        "model", "messages", "max_tokens", "system", "tools", "tool_choice",
        "extra_body", "extra_headers",  # anthropic 1.x: no temperature/top_p/top_k kwargs
        "thinking", "timeout",
    }
    bad = set(kwargs) - allowed
    if bad:
        raise TypeError(
            "Messages.stream() got an unexpected keyword argument "
            f"{min(bad)!r}"
        )
    return "OK"

def test_strips_all_responses_only_keys():
    payload = {
        "model": "claude-sonnet-4-6",
        "instructions": "You are Hermes.",
        "input": [{"role": "user", "content": "hi"}],
        "store": False,
        "parallel_tool_calls": True,
    }
    out = sanitize_anthropic_kwargs(payload)
    assert out is payload  # mutates in place and returns same dict
    assert payload == {"model": "claude-sonnet-4-6"}
    assert _fake_anthropic_call(**payload) == "OK"


def test_sampling_params_move_to_extra_body_for_anthropic_1x():
    """anthropic 1.x rejects temperature/top_p/top_k as method kwargs (TypeError); API version
    2023-06-01 still accepts them in the body, so they travel in ``extra_body`` unchanged."""
    from agent.anthropic_adapter import sanitize_anthropic_kwargs

    kwargs = {"model": "claude-sonnet-4-6", "messages": [], "max_tokens": 8, "temperature": 0.2, "top_p": 0.9,
              "top_k": None, "extra_body": {"speed": "fast"}}
    sanitize_anthropic_kwargs(kwargs)
    assert "temperature" not in kwargs and "top_p" not in kwargs and "top_k" not in kwargs
    assert kwargs["extra_body"] == {"temperature": 0.2, "top_p": 0.9, "speed": "fast"}


def test_sampling_params_in_extra_body_are_not_overwritten():
    from agent.anthropic_adapter import sanitize_anthropic_kwargs

    kwargs = {"model": "m", "messages": [], "max_tokens": 8, "temperature": 1, "extra_body": {"temperature": 0.5}}
    sanitize_anthropic_kwargs(kwargs)
    assert kwargs["extra_body"] == {"temperature": 0.5}


def test_no_sampling_params_leaves_kwargs_alone():
    from agent.anthropic_adapter import sanitize_anthropic_kwargs

    kwargs = {"model": "m", "messages": [], "max_tokens": 8}
    sanitize_anthropic_kwargs(kwargs)
    assert kwargs == {"model": "m", "messages": [], "max_tokens": 8}
