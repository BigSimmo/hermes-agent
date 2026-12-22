"""Optional patient-detail mask for everything handed to a memory provider.

Off unless the ``HERMES_PATIENT_FILTER`` environment variable names a ``patient_filter.py``
(the shared filter from the ai-rules repo, with its ``sensitive-patterns.json`` beside it).
When it is set, every string the MemoryManager hands a provider (turn sync, session-end and
pre-compress transcripts, memory-tool mirrors, recall queries) goes through that filter's write
tier: a hospital number next to a likely patient name becomes "[patient details removed]".

Fails closed: if the filter is configured but cannot load, or raises, the text is withheld.
"""

from __future__ import annotations

import importlib.util
import os
import threading
from typing import Any

ENV_VAR = "HERMES_PATIENT_FILTER"
UNAVAILABLE = "[patient-filter-unavailable]"
_DEFAULT_MASK = "[patient details removed]"
MINIMAX_BLOCK_NOTICE = (
    "Stopped failover to MiniMax: this conversation appears to contain patient details, "
    "which are not permitted on MiniMax. Retry when the primary model recovers or mask patient details first."
)
MINIMAX_CONVERSATION_UNAVAILABLE_NOTICE = (
    "Stopped failover to MiniMax: conversation history is unavailable or empty, so patient details "
    "could not be screened before switching to MiniMax. Retry when the primary model recovers."
)
MINIMAX_FILTER_UNAVAILABLE_NOTICE = (
    "Stopped failover to MiniMax: the patient filter is unavailable or returned an invalid verdict, "
    "so this conversation cannot be screened before switching to MiniMax. Retry when the primary model recovers."
)
_MINIMAX_PROVIDERS = frozenset({"minimax", "minimax-oauth", "minimax-cn"})
_MINIMAX_HOST_TOKENS = ("minimax.io", "minimaxi.com", "minimax.chat", "api.minimax.")

_lock = threading.Lock()
_cache: dict[str, Any] = {}  # path -> loaded module, or the exception that stopped it loading


def _load(path: str) -> Any:
    with _lock:
        if path not in _cache:
            try:
                spec = importlib.util.spec_from_file_location("_hermes_patient_filter", path)
                if spec is None or spec.loader is None:
                    raise ImportError(f"cannot load patient filter from {path}")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                if not callable(getattr(module, "redact_object_patient_data", None)):
                    raise ImportError("patient filter has no redact_object_patient_data")
                _cache[path] = module
            except Exception as exc:  # noqa: BLE001 - any failure must fail closed
                _cache[path] = exc
        return _cache[path]


def is_enabled() -> bool:
    return bool(os.environ.get(ENV_VAR, "").strip())


def is_supermemory_provider(name: Any) -> bool:
    """True when a MemoryProvider writes to Supermemory (must fail closed when filter is unset)."""
    return str(name or "").strip().lower().startswith("supermemory")


def mask_patient_details(text: str, *, require_filter: bool = False) -> str:
    """``text`` with patient details masked; fails closed when ``require_filter`` is True or filter errors."""
    if not isinstance(text, str) or not text:
        return text
    path = os.environ.get(ENV_VAR, "").strip()
    if not path:
        return UNAVAILABLE if require_filter else text
    module = _load(path)
    if isinstance(module, Exception):
        return UNAVAILABLE
    try:
        result = module.redact_object_patient_data(text)
    except Exception:  # noqa: BLE001
        return UNAVAILABLE
    if not isinstance(result, dict) or not isinstance(result.get("blocked"), bool):
        return UNAVAILABLE
    if result["blocked"]:
        return getattr(module, "PATIENT_MASK", _DEFAULT_MASK)
    value = result.get("value", text)
    return value if isinstance(value, str) else UNAVAILABLE


def patient_withheld_mask(payload: Any) -> str | None:
    """Screen a whole structured payload for a strict (Supermemory) dispatch.

    String-by-string masking cannot see a name and a hospital identifier held in sibling fields.
    Returns None when the payload as a whole is clean, else the text that must replace its values.
    Fails closed when the filter is unset, unloadable, raises or returns an invalid verdict.
    """
    path = os.environ.get(ENV_VAR, "").strip()
    if not path:
        return UNAVAILABLE
    module = _load(path)
    if isinstance(module, Exception):
        return UNAVAILABLE
    try:
        check = getattr(module, "check_object_patient_data", None)
        if callable(check):
            result = check(payload, tier=getattr(module, "PATIENT_WRITE_TIER", "paperclip_write"))
        else:
            result = module.redact_object_patient_data(payload)
        if not isinstance(result, dict) or not isinstance(result.get("blocked"), bool):
            return UNAVAILABLE
        clean = not result["blocked"] and (callable(check) or result.get("value", payload) == payload)
    except Exception:  # noqa: BLE001 - fail closed on filter errors
        return UNAVAILABLE
    return None if clean else getattr(module, "PATIENT_MASK", _DEFAULT_MASK)


def failover_dispatch_block(agent: Any, messages: Any) -> str | None:
    """Notice when ``agent`` is about to send patient data over a route it failed over to on MiniMax.

    Screening at activation is not enough: a fallback stays bound through later tool rounds and,
    during a primary cooldown, later turns. A MiniMax route the user selected is not a failover.
    """
    route = (str(getattr(agent, "model", "")), str(getattr(agent, "provider", "")))
    failover_routes = [getattr(agent, "_init_failover_route", None)]
    if getattr(agent, "_provider_fallback_active", False) is True:
        failover_routes.append(getattr(agent, "_provider_fallback_route", None))
    if route not in failover_routes:
        return None
    if not is_minimax_target(route[1], str(getattr(agent, "base_url", "") or ""), route[0]):
        return None
    blocked, reason = check_messages_for_patient_data(messages)
    return minimax_notice_for_reason(reason) if blocked else None


def _reset_cache_for_tests() -> None:
    with _lock:
        _cache.clear()


def is_minimax_target(provider: str, base_url: str = "", model: str = "") -> bool:
    """True when a fallback target routes to MiniMax (never permitted for patient-bearing chats)."""
    p = str(provider or "").strip().lower()
    if p in _MINIMAX_PROVIDERS or p.startswith("minimax"):
        return True
    url = str(base_url or "").strip().lower()
    if url and any(tok in url for tok in _MINIMAX_HOST_TOKENS):
        return True
    m = str(model or "").strip().lower()
    return m.startswith("minimax")


def _default_filter_path() -> str:
    env_path = os.environ.get(ENV_VAR, "").strip()
    if env_path:
        return env_path
    from pathlib import Path
    for cand in (Path.home() / "ai-rules" / "patient_filter.py", Path(r"C:\Users\joshs\ai-rules\patient_filter.py")):
        if cand.is_file():
            return str(cand)
    return ""


def minimax_notice_for_reason(reason: str) -> str:
    if reason == "conversation_unavailable":
        return MINIMAX_CONVERSATION_UNAVAILABLE_NOTICE
    if reason in ("patient_filter_unavailable", "patient_filter_error", "invalid_filter_result"):
        return MINIMAX_FILTER_UNAVAILABLE_NOTICE
    return MINIMAX_BLOCK_NOTICE


def check_messages_for_patient_data(messages: Any) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for a conversation message list before MiniMax failover.

    Fails closed for MiniMax targets whenever the conversation is unavailable/empty, no patient
    filter is available/loadable, the filter raises, or it returns an invalid/incomplete verdict.
    Never logs message text.
    """
    if not isinstance(messages, (list, tuple)) or len(messages) == 0:
        return True, "conversation_unavailable"
    path = _default_filter_path()
    if not path:
        return True, "patient_filter_unavailable"
    module = _load(path)
    if isinstance(module, Exception):
        return True, "patient_filter_unavailable"
    try:
        tier = getattr(module, "PATIENT_WRITE_TIER", "paperclip_write")
        check_obj = getattr(module, "check_object_patient_data", None)
        if callable(check_obj):
            res = check_obj(messages, tier=tier)
            if not isinstance(res, dict) or not isinstance(res.get("blocked"), bool):
                return True, "invalid_filter_result"
            if res["blocked"]:
                reasons = [str(r) for r in (res.get("reasons") or []) if r]
                return True, ",".join(reasons) or "patient_data_detected"
            return False, "ok"
        res = module.redact_object_patient_data(str(messages))
        if (
            not isinstance(res, dict)
            or not isinstance(res.get("blocked"), bool)
            or not isinstance(res.get("changed"), bool)
        ):
            return True, "invalid_filter_result"
        if res["blocked"] or res["changed"]:
            return True, "patient_data_detected"
        return False, "ok"
    except Exception:  # noqa: BLE001 - fail closed on filter errors
        return True, "patient_filter_error"
