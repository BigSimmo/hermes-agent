"""Shared patient/secret filter at every Hermes Cloud outbound boundary.

One wrapper, called just before transmission by the Telegram adapter and standalone sender, the
webhook delivery lane, the HTTP API server (JSON bodies and SSE streams), the ``send_message``
tool and cron delivery. It runs the vendored ai-rules filter (``agent/vendor/ai_rules``,
see ``PROVENANCE.md``): a UMRN/MRN next to a likely patient name is masked, and a secret, card,
bank or ID number withholds the whole text.

Always on, and it fails CLOSED: if the filter cannot load or raises, the text is replaced by
``WITHHELD_NOTICE`` and never sent. It is idempotent (a masked or withheld text passes again
unchanged), so wrapping retry paths and nested layers is safe. This only ever tightens: it runs
in addition to the existing secret redaction and the optional memory filter.
"""

from __future__ import annotations

import importlib.util
import logging
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

WITHHELD_NOTICE = "[withheld: restricted data]"
FILTER_PATH = Path(__file__).resolve().parent / "vendor" / "ai_rules" / "patient_filter.py"

_lock = threading.Lock()
# The vendored filter keeps a small unlocked result cache, so two threads inside it at once can raise.
_filter_lock = threading.Lock()
_cache: dict[str, Any] = {}  # path -> module, or the exception that stopped it loading


def _load(path: Path) -> Any:
    key = str(path)
    with _lock:
        if key not in _cache:
            try:
                spec = importlib.util.spec_from_file_location("_hermes_outbound_patient_filter", key)
                if spec is None or spec.loader is None:
                    raise ImportError(f"cannot load patient filter from {key}")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                if not callable(getattr(module, "redact_object_patient_data", None)):
                    raise ImportError("patient filter has no redact_object_patient_data")
                _cache[key] = module
            except Exception as exc:
                _cache[key] = exc
        return _cache[key]


def _run_filter(value: Any) -> tuple[Any, bool]:
    """``(value_to_send, withheld)``. Never raises."""
    try:
        module = _load(FILTER_PATH)
        if isinstance(module, Exception):
            return None, True
        with _filter_lock:
            result = module.redact_object_patient_data(value)
        if result.get("blocked"):
            return None, True
        return result.get("value", value), False
    except Exception as exc:  # health: allow BLE001 -- fail-closed PHI boundary: never log traceback or message that could echo withheld text
        # Type only: the message or traceback can hold the very text being withheld.
        logger.warning("outbound guard: filter raised %s; withholding", type(exc).__name__)
        return None, True


def guard_text(text: Any, path: str = "outbound") -> str:
    """``text`` safe to transmit: masked, or ``WITHHELD_NOTICE`` when restricted or the filter fails."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text:
        return text
    out, withheld = _run_filter(text)
    if withheld or not isinstance(out, str):
        logger.warning("outbound guard (%s): text withheld", path)
        return WITHHELD_NOTICE
    if out != text:
        logger.info("outbound guard (%s): patient details masked", path)
    return out


def guard_object(value: Any, path: str = "outbound") -> tuple[Any, bool]:
    """``(safe_value, withheld)`` for a JSON-like object; the whole object is dropped when withheld."""
    out, withheld = _run_filter(value)
    if withheld:
        logger.warning("outbound guard (%s): object withheld", path)
        return None, True
    return out, False


class StreamGuard:
    """Cumulative guard for a text stream whose chunks may split an identifier.

    Keeps the trailing ``window`` characters of both the raw input and masked output seen so far,
    and checks each new chunk together with those tails, so an identifier or name+number pair split
    across chunks is still caught even after an earlier chunk was masked. When a cross-chunk hit
    appears the chunk is replaced by the notice and the stream stays closed (nothing further is
    released).
    """

    def __init__(self, *, path: str = "stream", window: int = 512) -> None:
        self.path = path
        self.window = window
        self._tail = ""
        self._raw_tail = ""
        self.closed = False

    def feed(self, chunk: str) -> str:
        if self.closed:
            return ""
        if not chunk:
            return chunk
        safe = guard_text(chunk, path=self.path)
        if safe == WITHHELD_NOTICE and chunk != WITHHELD_NOTICE:
            self.closed = True
            return WITHHELD_NOTICE
        raw_joined = self._raw_tail + chunk
        combined_raw = guard_text(raw_joined, path=self.path)
        if self._raw_tail == self._tail:
            if safe != chunk or combined_raw != self._tail + chunk:
                # Masked on its own, or only restricted once joined to earlier chunks.
                # Close and withhold if the joined stream is withheld or if joining the tail with
                # the individually-masked chunk still reveals a cross-chunk hit.
                if (
                    safe == chunk
                    or combined_raw == WITHHELD_NOTICE
                    or combined_raw != self._tail + safe
                    or guard_text(self._tail + safe, path=self.path) != self._tail + safe
                ):
                    self.closed = True
                    return WITHHELD_NOTICE
        else:
            # A prior chunk in the window was masked, so compare combined raw text against the
            # masked raw tail + individually-masked chunk (and verify the emitted tail stays clean).
            prev_raw = guard_text(self._raw_tail, path=self.path)
            if (
                prev_raw == WITHHELD_NOTICE
                or combined_raw == WITHHELD_NOTICE
                or combined_raw != prev_raw + safe
                or guard_text(self._tail + safe, path=self.path) != self._tail + safe
            ):
                self.closed = True
                return WITHHELD_NOTICE
        self._tail = (self._tail + safe)[-self.window:]
        self._raw_tail = raw_joined[-self.window:]
        return safe
