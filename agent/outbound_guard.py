"""Shared patient/secret filter at every Hermes Cloud outbound boundary.

One wrapper, called just before transmission by the Telegram adapter and standalone sender, the
webhook delivery lane, the HTTP API server (JSON bodies and SSE streams), the ``send_message``
tool and cron delivery. It runs the vendored ai-rules filter (``agent/vendor/ai_rules``,
see ``PROVENANCE.md``). What that filter detects is hidden and the rest is sent: a UMRN/MRN next to
a likely patient name becomes the filter's own mask, a secret becomes ``HIDDEN``. The result is
checked again before it goes out.

Always on, and it fails CLOSED: if the filter cannot load, raises, or a hit cannot be hidden with
certainty (an unfinished key block, a result that still fails the check), the text is replaced by
``WITHHELD_NOTICE`` and never sent. It is idempotent (a masked or withheld text passes again
unchanged), so wrapping retry paths and nested layers is safe. It runs in addition to the existing
secret redaction and the optional memory filter.
"""

from __future__ import annotations

import contextlib
import importlib.util
import logging
import re
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

WITHHELD_NOTICE = "[withheld: restricted data]"
HIDDEN = "[details removed]"  # the filter reads "[... removed]" as a placeholder, so this never trips it again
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


_LOCK_WAIT_SECONDS = 30.0
_MAX_PASSES = 4  # hiding one thing can bring two others side by side, so the result is read again


class _Withhold(Exception):
    """The text cannot be made safe: do not send it."""


@contextlib.contextmanager
def _filter():
    """The vendored module, one caller at a time. Raises when it is not usable."""
    module = _load(FILTER_PATH)
    if isinstance(module, Exception):
        raise _Withhold("filter not loaded")
    if not _filter_lock.acquire(timeout=_LOCK_WAIT_SECONDS):
        raise _Withhold("filter busy")
    try:
        yield module
    finally:
        _filter_lock.release()


def _log_withheld(path: str, exc: Exception) -> None:
    # Type only: the message or traceback can hold the very text being withheld.
    logger.warning("outbound guard (%s): withheld (%s)", path, type(exc).__name__)


# --- where the hits are ---------------------------------------------------------------------------------

_KEYISH = re.compile(r"(?<![A-Za-z0-9+/_=-])(?=[^\sa-z]*[a-z])(?=[^\sA-Z]*[A-Z])(?=[^\s0-9]*[0-9])[A-Za-z0-9+/_=-]{24,}")
_KEYISH_REACH = 200


def _secret_end(text: str, start: int, end: int) -> int:
    """End of the hidden part: everything written on to an unquoted value goes with it ("abc,def")."""
    if end > start and text[end - 1] in "\"'":
        return end
    while end < len(text) and not text[end].isspace():
        if text.startswith("</", end) or (text[end] in "\"'`\\" and not text[end + 1:end + 2].isalnum()):
            break
        end += 1
    return end


def _open_block(module: Any, text: str) -> int | None:
    """Start of a private key block whose last line has not been seen (its length is unknown)."""
    starts = []
    for begin_re, end_re in module._CORE_KEY_BLOCKS:
        for start, end in module._pem_spans(text, begin_re, end_re):
            begin = begin_re.match(text, start)
            if begin is None or begin.end() == end:
                starts.append(start)
    return min(starts, default=None)


def _secret_spans(module: Any, text: str) -> list[tuple[int, int]]:
    found = [(s, _secret_end(text, s, e)) for s, e in module.find_core_spans(text).get("secret", [])]
    if found:
        # A key is often written as a pair and only one half has a recognisable form.
        found += [m.span() for m in _KEYISH.finditer(text)
                  if any(m.start() - e <= _KEYISH_REACH and s - m.end() <= _KEYISH_REACH for s, e in found)]
    return found


def _marked_spans(module: Any, text: str) -> list[tuple[int, int, str]]:
    """``(start, end, marker)`` of everything the filter would mask or refuse, in order and not overlapping."""
    spec = module.load_patient_spec()
    result = module._evaluate_text(text, module.PATIENT_WRITE_TIER, spec)
    if not result["reasons"]:
        return []
    secrets = _secret_spans(module, text)
    patient: list[tuple[int, int]] = []
    if any(reason != "secret" for reason in result["reasons"]):
        known = module._evaluate_text(text, module.PATIENT_WRITE_TIER, {**spec, module._KNOWN_ONLY: True})
        patient = [(s[0], s[1]) for s in [*result["spans"], *known["spans"]]]
    return [
        (s, e, HIDDEN if any(a < e and s < b for a, b in secrets) else module.PATIENT_MASK)
        for s, e in module._merge_spans([*secrets, *patient])
    ]


def _render(text: str, spans: list[tuple[int, int, str]], start: int, stop: int) -> str:
    parts, at = [], start
    for s, e, marker in spans:
        if e <= at or s >= stop or at >= stop:
            continue
        parts += [text[at:max(at, s)], marker]
        at = min(e, stop)
    return "".join([*parts, text[at:stop]])


def _refused(module: Any, value: Any) -> tuple[bool, Any]:
    result = module.redact_object_patient_data(value)
    if not isinstance(result, dict):
        raise _Withhold("unexpected filter result")
    return bool(result.get("blocked")), result.get("value", value)


def _hide_secrets(module: Any, text: str) -> str:
    if _open_block(module, text) is not None:
        raise _Withhold("unfinished key block")
    return _render(text, [(s, e, HIDDEN) for s, e in module._merge_spans(_secret_spans(module, text))], 0, len(text))


def _safe_text(module: Any, text: str) -> str:
    for _ in range(_MAX_PASSES):
        refused, value = _refused(module, text)
        if not refused:
            if not isinstance(value, str):
                raise _Withhold("unexpected filter result")
            return value
        hidden = _hide_secrets(module, text)
        if hidden == text:
            break
        text = hidden
    raise _Withhold("still refused")


def _hide_leaves(module: Any, value: Any, key: str = "", path: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        return {k: _hide_leaves(module, v, k if isinstance(k, str) else "", (*path, str(k))) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_hide_leaves(module, v, key, path) for v in value]
    leaf = module._as_leaf_text(value)
    if not leaf:
        return value
    hidden = _hide_secrets(module, leaf)
    # A plain value under a secret's name ({"password": "..."}) is only recognisable with that name.
    if module.find_core_spans(module._format_clinical_leaf(list(path), key, hidden)).get("secret"):
        return HIDDEN
    return value if hidden == leaf else hidden


def guard_text(text: Any, path: str = "outbound") -> str:
    """``text`` safe to transmit: hits hidden, or ``WITHHELD_NOTICE`` when that is not certain."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text:
        return text
    try:
        with _filter() as module:
            out = _safe_text(module, text)
    except Exception as exc:  # health: allow BLE001 -- fail-closed PHI boundary
        _log_withheld(path, exc)
        return WITHHELD_NOTICE
    if out != text:
        logger.info("outbound guard (%s): details hidden", path)
    return out


def guard_object(value: Any, path: str = "outbound") -> tuple[Any, bool]:
    """``(safe_value, withheld)`` for a JSON-like object: hits hidden field by field, else the whole object is dropped."""
    try:
        with _filter() as module:
            refused, out = _refused(module, value)
            if refused:
                refused, out = _refused(module, _hide_leaves(module, value))
            if refused:
                raise _Withhold("still refused")
    except Exception as exc:  # health: allow BLE001 -- fail-closed PHI boundary
        _log_withheld(path, exc)
        return None, True
    return out, False


# --- streams --------------------------------------------------------------------------------------------

_CONTEXT = 640  # characters already sent that new text is read together with
_NAME_REACH = 400  # a number is hidden when a name stands within 240 characters of it; a long name may still be arriving
_MAX_HELD = 4_000_000
# Scripts written without spaces: each such character ends the word before it (digits are left out).
_NO_SPACE = r"\u0e00-\u0e4f\u3001-\u3003\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\uff0c\uff1a\uff1b"
_BREAK = re.compile(rf"[ \t\r\n\f\v{_NO_SPACE}]")
_NO_SPACE_CHAR = re.compile(rf"[{_NO_SPACE}]")
_TOKEN = re.compile(rf"</?[A-Za-z][^<>]{{0,300}}(?:>|\Z)|\s+|[{_NO_SPACE}]|[^\s<{_NO_SPACE}]+|<")
_WS = r"[\s\u00a0\u2000-\u200a\u202f\u3000]"
_SECRET_NAME = r"(?:key|key[_-]?id|token|password|pass[ _-]?phrase|passwd|pwd|secret|passcode|pin(?:[ \t]+(?:code|number|no\.?))?)"
_SECRET_NEAR = re.compile(rf"{_SECRET_NAME}|bearer|authorization|basic|://", re.IGNORECASE)
# A quoted or bracketed value after such a name can hold spaces, so it is not complete until it is closed.
_VALUE_OPEN = re.compile(rf"{_SECRET_NAME}(?:\\?[\"'])?(?:{_WS}|is\b|[:=#])+(\\?[\"']|\[)", re.IGNORECASE)
_VALUE_DONE = {
    '\\"': re.compile(r'\\"[^"\\\n]*(?:\\"|\n)'),
    "\\'": re.compile(r"\\'[^'\\\n]*(?:\\'|\n)"),
    '"': re.compile(r'"(?:[^"\\\n]|\\.)*["\n]'),
    "'": re.compile(r"'(?:[^'\\\n]|\\.)*['\n]"),
    "[": re.compile(r"\[(?:[^\]\n]{0,64}[\]\n]|[^\]\n]{65})"),
}


_TAG_OPEN = re.compile(r"</?[A-Za-z][^<>]{0,300}")
_PLAIN_WORD = re.compile(r"[A-Za-z]{3}")


def _number_start(text: str, end: int) -> int:
    """Start of the digits (possibly in groups, or with web tags between) that run up to ``end``."""
    low = max(0, end - 2000)
    tag = text.rfind("<", low, end)
    if tag >= 0 and _TAG_OPEN.fullmatch(text, tag, end):
        inner = _number_start(text, tag)  # the end is inside a tag: do digits run up to it?
        return inner if inner < tag else end
    if _PLAIN_WORD.match(text, end):  # the word being written cannot be part of a number
        return end
    start, walked = end, 0
    for token in reversed(list(_TOKEN.finditer(text, low, end))):
        word = token.group()
        if word[0] == "<" and len(word) > 1:
            continue
        digits = any(ch.isdigit() for ch in word)
        if _NO_SPACE_CHAR.fullmatch(word) or walked > 64 or not (word.isspace() or len(word) <= 2 or digits):
            break
        walked += len(word)
        if digits or (start < end and word.isalpha()):  # a letter in front belongs to the number
            start = token.start()
    return start


class StreamGuard:
    """Guard for a text stream whose chunks may split a number or key anywhere.

    ``feed`` returns the text that is ready to send and holds the rest back: the word being written,
    digits that may still grow, an open quoted value, a private key block until its last line, and a
    complete hospital or Medicare number until no name can follow it closely. ``finish`` checks and
    releases what is left; call it at every point after which the reader gets nothing more (the
    guard can be fed again afterwards and remembers what came before). ``feed_whole`` is for a value
    that arrives complete. Hits are hidden and the stream goes on. When something cannot be hidden
    with certainty that piece is replaced by the notice and the stream stays closed.
    """

    def __init__(self, *, path: str = "stream") -> None:
        self.path = path
        self.held = ""
        self.closed = False
        self._sent_raw = ""  # the end of the original text already released, and what the reader saw of it
        self._sent = ""
        self._ready = 0  # nothing in held after this offset can be released yet

    def feed(self, chunk: str) -> str:
        if self.closed or not chunk:
            return ""
        offset = len(self.held)
        self.held += chunk
        cut = self._last_break(chunk, offset)
        if cut <= self._ready and len(self.held) <= _MAX_HELD:
            return ""
        self._ready = max(cut, self._ready)
        return self._release(final=False)

    def finish(self) -> str:
        return self._release(final=True) if self.held and not self.closed else ""

    def feed_whole(self, value: str) -> str:
        if self.closed or not value:
            return ""
        self.held += value
        return self._release(final=True)

    def _last_break(self, chunk: str, offset: int) -> int:
        before = self._sent_raw[-200:] + self.held
        shift = len(before) - len(self.held)
        for m in reversed(list(_BREAK.finditer(chunk))):
            end = offset + m.end()
            # A value may contain such a character; it ends a word only where no key is being written.
            if not _NO_SPACE_CHAR.match(m.group()) or not _SECRET_NEAR.search(before, max(0, shift + end - 200), shift + end):
                return end
        return 0

    def _release(self, *, final: bool) -> str:
        try:
            with _filter() as module:
                return self._release_checked(module, final)
        except Exception as exc:  # health: allow BLE001 -- fail-closed PHI boundary
            _log_withheld(self.path, exc)
            self.closed, self.held = True, ""
            return WITHHELD_NOTICE

    def _release_checked(self, module: Any, final: bool) -> str:
        if len(self.held) > _MAX_HELD:
            raise _Withhold("too much held")
        base = len(self._sent_raw)
        text = self._sent_raw + self.held
        block = _open_block(module, text)
        if final:
            stop = len(text) if block is None else max(block, base)
        else:
            stop = self._hold_from(module, text, base, base + self._ready, block)
        if stop <= base and not (final and block is not None):
            return ""
        spans = _marked_spans(module, text)
        if not final:
            moved = True
            while moved:  # never cut through something that is hidden
                inside = [max(base, s) for s, e, _ in spans if s < stop < e]
                moved = bool(inside) and min(inside) < stop
                stop = min([stop, *inside])
            if stop <= base:
                return ""
        out = self._recheck(module, _render(text, spans, base, stop))
        self._sent_raw = text[:stop][-_CONTEXT:]
        self._sent = (self._sent + out)[-_CONTEXT:]
        self._ready = max(0, base + self._ready - stop)
        self.held = text[stop:]
        if final and block is not None:
            _log_withheld(self.path, _Withhold())
            self.closed, self.held = True, ""
            return out + WITHHELD_NOTICE
        return out

    def _hold_from(self, module: Any, text: str, base: int, stop: int, block: int | None) -> int:
        """Offset up to which later text can no longer change what is hidden."""
        stop = _number_start(text, stop)
        if block is not None:
            stop = min(stop, block)
        for m in _VALUE_OPEN.finditer(text, max(0, base - 200)):
            if m.start(1) < stop and not _VALUE_DONE[m.group(1)].match(text, m.start(1)):
                stop = m.start(1)
                break
        if module._SIX_DIGITS_RE.search(text):
            numbers = [tuple(sp[:2]) for sp in module.find_core_spans(text).get("medicare_number", [])]
            compiled = module._compile_spec(module.load_patient_spec())
            for view in module._paperclip_views(text):
                bare, labelled = module._identifier_spans(compiled, view, text)
                numbers += [tuple(sp[:2]) for sp in module._map_view_spans(bare + labelled, view, len(text))]
            stop = min([stop, *(s for s, e in numbers if e > base and e + _NAME_REACH > len(text))])
        return max(base, stop)

    def _recheck(self, module: Any, out: str) -> str:
        """``out`` once more, read after what the reader already has."""
        before = len(self._sent)
        joined = self._sent + out
        if _refused(module, joined) == (False, joined):
            return out
        for _ in range(_MAX_PASSES):
            joined = self._sent + out
            spans = [sp for sp in _marked_spans(module, joined) if sp[1] > before]
            if not spans:
                if _refused(module, out)[0] or _refused(module, joined)[0]:
                    break
                return out
            out = _render(joined, spans, before, len(joined))
        raise _Withhold("still refused")
