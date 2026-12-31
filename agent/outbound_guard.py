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
import re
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


def _digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isdigit())


_SEP = r"[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2015\u2212-]"  # what the filter allows between the digits of one number
# Digits written as one number, possibly in groups: "1234567", "12-34-567", "123456 2".
_DIGIT_GROUPS = re.compile(rf"\d(?:{_SEP}{{0,3}}\d)+")
_GROUP_GAP = re.compile(rf"{_SEP}+")
# A code shaped like a UMRN. It counts as one only with a label beside it, or in a list or table under one.
_CODE = re.compile(rf"(?<![A-Za-z0-9])([A-Za-z])({_SEP}{{0,3}}\d(?:{_SEP}?\d){{6}})(?!\w)")
_LABEL = r"(?<![A-Za-z])(?:u?mrn|urn|hospital[\s_]{0,3}(?:number|num|no|id))s?(?![A-Za-z])"
_LABEL_BEFORE = re.compile(
    rf"{_LABEL}(?:(?:\s*no\.)?[^\d.]{{0,40}}|\.\s*)"
    rf"(?:(?:[A-Za-z]{_SEP}{{0,3}})?\d(?:{_SEP}{{0,3}}\d){{5,7}}(?:[\s,;:./&|()\u2010-\u2014-]|and\b|or\b)+)*$", re.IGNORECASE)
_LABEL_AFTER = re.compile(rf"[\s,(\[-]{{0,3}}(?:is\s+(?:(?:the|her|his|their)\s+)?)?{_LABEL}(?!\W{{0,4}}[A-Za-z]?\d)", re.IGNORECASE)


def _split_digit_groups(match: re.Match) -> str:
    """Set one or two digits that follow a complete number (six digits or more) apart: "123456 2" -> "123456. 2"."""
    text = match.group()
    seen, start = 0, 0  # digits so far, and where the current group starts
    gaps = [(gap.start(), gap.end()) for gap in _GROUP_GAP.finditer(text)]
    for (end, following), (next_end, _) in zip(gaps, [*gaps, (len(text), 0)][1:], strict=True):
        seen, start = seen + end - start, following
        if seen >= 6 and next_end - following <= 2:
            return f"{text[:end]}. {text[following:]}"
    return text


def _set_apart(text: str) -> str:
    """``text`` with unlabelled codes and digits after a complete number written so the filter reads them separately."""

    def code(match: re.Match) -> str:
        labelled = _LABEL_BEFORE.search(text[max(0, match.start() - 160):match.start()]) or _LABEL_AFTER.match(text, match.end())
        return match.group() if labelled else f"{match.group(1)}. {match.group(2)}"

    return _DIGIT_GROUPS.sub(_split_digit_groups, _CODE.sub(code, text))


class StreamGuard:
    """Cumulative guard for a text stream whose chunks may split an identifier.

    Keeps the trailing ``window`` characters of both the raw input and masked output seen so far,
    and checks each new chunk together with those tails, so an identifier or name+number pair split
    across chunks is still caught even after an earlier chunk was masked. When a cross-chunk hit
    appears the chunk is replaced by the notice and the stream stays closed (nothing further is
    released). A name on its own near an already-masked number is not a hit, nor are one or two
    digits written after a complete one ("123456 2 weeks") or a code with no UMRN label. Nothing is held back,
    so the part of a split number or key sent before the hit is recognised has already gone out.
    """

    def __init__(self, *, path: str = "stream", window: int = 512) -> None:
        self.path = path
        self.window = window
        self._tail = ""
        self._raw_tail = ""
        self._masked_tail: str | None = ""  # the filter's result for _raw_tail; None when not known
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
        emitted = self._tail + safe
        if not (combined_raw == raw_joined == emitted):
            # Something in the window is masked or restricted. Stop only if the joined raw text is
            # withheld, joining masks digits that would otherwise go out (a split number), or what the
            # reader would hold is itself restricted. A name whose number is already masked passes.
            if self._masked_tail is None:
                self._masked_tail = guard_text(self._raw_tail, path=self.path)
            if (
                combined_raw == WITHHELD_NOTICE
                or (
                    _digits(combined_raw) != _digits(self._masked_tail + safe)
                    and self._splits_number(raw_joined, chunk)
                )
                or guard_text(emitted, path=self.path) != emitted
            ):
                self.closed = True
                return WITHHELD_NOTICE
        self._tail, self._raw_tail, self._masked_tail = emitted, raw_joined, combined_raw
        if len(raw_joined) > self.window * 5 // 4:  # cut back now and then: each cut costs one more filter run
            self._tail, self._raw_tail, self._masked_tail = emitted[-self.window:], raw_joined[-self.window:], None
        return safe

    def _splits_number(self, raw_joined: str, chunk: str) -> bool:
        """Whether joining still masks digits that neither part masks alone, once separate numbers are set apart."""
        before, own, after = (guard_text(_set_apart(t), path=self.path) for t in (self._raw_tail, chunk, raw_joined))
        return _digits(after) != _digits(before + own)
