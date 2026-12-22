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


def mask_patient_details(text: str) -> str:
    """``text`` with patient details masked, unchanged when the filter is off."""
    path = os.environ.get(ENV_VAR, "").strip()
    if not path or not isinstance(text, str) or not text:
        return text
    module = _load(path)
    if isinstance(module, Exception):
        return UNAVAILABLE
    try:
        result = module.redact_object_patient_data(text)
    except Exception:  # noqa: BLE001
        return UNAVAILABLE
    if result.get("blocked"):
        return getattr(module, "PATIENT_MASK", _DEFAULT_MASK)
    value = result.get("value", text)
    return value if isinstance(value, str) else text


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


def check_messages_for_patient_data(messages: Any) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for a conversation message list before MiniMax failover.

    Uses ``HERMES_PATIENT_FILTER`` when set (failing closed if broken), or auto-discovers the local
    ``ai-rules/patient_filter.py`` when installed. Never logs or returns message text.
    """
    env_set = bool(os.environ.get(ENV_VAR, "").strip())
    path = _default_filter_path()
    if not path:
        return (True, "patient_filter_unavailable") if env_set else (False, "filter_not_installed")
    module = _load(path)
    if isinstance(module, Exception):
        return True, "patient_filter_unavailable"
    try:
        tier = getattr(module, "PATIENT_WRITE_TIER", "paperclip_write")
        check_obj = getattr(module, "check_object_patient_data", None)
        if callable(check_obj):
            res = check_obj(messages, tier=tier)
            if isinstance(res, dict) and res.get("blocked"):
                reasons = [str(r) for r in (res.get("reasons") or []) if r]
                return True, ",".join(reasons) or "patient_data_detected"
            return False, "ok"
        res = module.redact_object_patient_data(str(messages))
        if isinstance(res, dict) and (res.get("blocked") or res.get("changed")):
            return True, "patient_data_detected"
        return False, "ok"
    except Exception:  # noqa: BLE001 - fail closed on filter errors
        return True, "patient_filter_error"
