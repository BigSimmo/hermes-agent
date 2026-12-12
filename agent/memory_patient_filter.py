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
