"""Outbound patient/secret filter for the HTTP API server (JSON bodies and SSE streams).

Installed once on the aiohttp app, so no route (including ones added later) can skip it:

* An outermost middleware filters every ``web.Response`` with a JSON or text body (and HTTP-exception
  pages): hits are hidden, or the body is replaced by a 502 error when that is not certain or the filter fails.
* ``on_response_prepare`` (fires before a response's headers go out) wraps ``write`` on
  ``text/event-stream`` responses. Every frame's string values pass through one
  per-logical-stream :class:`agent.outbound_guard.StreamGuard` (one per choice/item/text field), so an
  identifier split across frames is caught before any of it is sent. Hits are hidden and the stream
  goes on; when one cannot be hidden with certainty, one error frame ends the stream.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from aiohttp import web

from agent.outbound_guard import HIDDEN, WITHHELD_NOTICE, SecretRun, StreamGuard, guard_field, guard_object, guard_text

_ERROR_BODY = {
    "error": {
        "message": "Response withheld: it contained restricted data or the safety filter was unavailable.",
        "type": "outbound_guard",
        "code": "outbound_withheld",
    }
}
_TEXTUAL = ("json", "text/")


def _withhold_response(response: web.Response) -> None:
    response.set_status(502)
    response.content_type = "application/json"
    response.body = json.dumps(_ERROR_BODY).encode()


def _guard_body(response: web.Response) -> None:
    ctype = (response.content_type or "").lower()
    body = response.body
    if body is None or not any(t in ctype for t in _TEXTUAL):
        return
    if not isinstance(body, (bytes, bytearray)):
        return _withhold_response(response)  # an unknown payload type cannot be inspected: fail closed
    try:
        text = bytes(body).decode(response.charset or "utf-8")
    except Exception:
        return _withhold_response(response)
    if "json" in ctype:
        try:
            value = json.loads(text)
        except ValueError:
            value = None
        else:
            safe, withheld = guard_object(value, path="api_server.json")
            if withheld:
                return _withhold_response(response)
            if safe != value:
                response.body = json.dumps(safe, ensure_ascii=False).encode()
            return
    safe_text = guard_text(text, path="api_server.body")
    if safe_text == WITHHELD_NOTICE and text != WITHHELD_NOTICE:
        return _withhold_response(response)
    if safe_text != text:
        response.body = safe_text.encode(response.charset or "utf-8")


_DISCRIMINATORS = ("index", "output_index", "content_index", "summary_index", "item_id", "call_id", "type")


_NOT_TEXT = frozenset({"id", "type", "role", "name", "object", "status"})
_TERMINAL = ("done", "completed", "failed", "cancelled", "incomplete", "error", "stopped", "interrupted")


class _Frame:
    """One ``data:`` JSON frame: its text pieces can still be filled in until it is sent."""

    def __init__(self, head: list[str], payload: str, original: Any, tail: list[str]) -> None:
        self.head, self.payload, self.original, self.tail = head, payload, original, tail
        self.value: Any = None
        self.run = SecretRun()
        self.slots: dict[tuple, tuple[dict, str]] = {}  # stream key -> where its text sits in value

    def add(self, key: tuple, text: str) -> None:
        owner, field = self.slots[key]
        owner[field] += text

    def encode(self) -> bytes:
        data = "data: " + (self.payload if self.value == self.original else json.dumps(self.value, ensure_ascii=False))
        return ("\n".join([*self.head, data, *self.tail]) + "\n\n").encode()


class _SseGuards:
    """One :class:`StreamGuard` per logical text stream of an SSE response, and the frame waiting for its text.

    A stream is one string field of one choice/item, so ``choices[0].delta.content`` chunks join
    each other but never the event metadata, another choice's text or another field (a split
    identifier is caught, and unrelated fields cannot join into a false hit). The key is the JSON
    path with list positions replaced by the element's own ``index`` where present, plus the sibling
    ``index``/``output_index``/``content_index``/``summary_index``/``item_id``/``call_id``/``type``
    of each enclosing object (the Responses API event types).

    A guard may hold back the end of a text piece. The frame it came in then waits, and goes out with
    what was released by the time the next frame arrives, so frames keep their order and number. Held
    text is released at the end of its stream. Text that cannot be made safe closes the whole response.
    """

    def __init__(self) -> None:
        self._guards: dict[tuple, StreamGuard] = {}
        self._last: dict[tuple, _Frame] = {}  # the latest frame of each stream, a pattern for a final piece
        self._pending: _Frame | None = None
        self.closed = False

    def _guard(self, key: tuple) -> StreamGuard:
        if key not in self._guards:
            self._guards[key] = StreamGuard(path="api_server.sse")
        return self._guards[key]

    def _checked(self, guard: StreamGuard, out: str) -> str:
        if guard.closed:
            self.closed = True
            return out.removesuffix(WITHHELD_NOTICE)
        return out

    def whole(self, key: tuple, text: str) -> str:
        guard = self._guard(key)
        return self._checked(guard, guard.feed_whole(text))

    def _send_pending(self) -> bytes:
        frame, self._pending = self._pending, None
        return frame.encode() if frame is not None else b""

    def push(self, head: list[str], payload: str, value: Any, tail: list[str], event: str) -> bytes:
        """Bytes to send now for one JSON frame."""
        frame = _Frame(head, payload, value, tail)
        texts: dict[tuple, str] = {}
        frame.value = self._walk(value, frame, texts, (), event)
        if self.closed:
            return self._send_pending() + _error_frame()
        out = b""
        if not texts:
            for key in _ending(value, event, self._guards):  # this frame ends a text: send its rest first
                out += self._finish(key, self._pending)
            out = self._send_pending() + out
            return out + (_error_frame() if self.closed else frame.encode())
        waiting = self._pending
        if waiting is not None and waiting.slots.keys() != frame.slots.keys():
            out, waiting = self._send_pending(), None
        for key, text in texts.items():
            guard = self._guard(key)
            (waiting or frame).add(key, self._checked(guard, guard.feed(text)))
            self._last[key] = frame
        out += self._send_pending()
        if not self.closed:
            for key in _ending(value, event, self._guards):
                out += self._finish(key, frame)
        if self.closed:
            return out + _error_frame()
        if any(self._guards[key].held for key in frame.slots):
            self._pending = frame
            return out
        return out + frame.encode()

    def _finish(self, key: tuple, frame: _Frame | None = None) -> bytes:
        guard = self._guards[key]
        text = self._checked(guard, guard.finish())
        if not text:
            return b""
        if frame is not None and key in frame.slots:
            frame.add(key, text)
            return b""
        extra = copy.deepcopy(self._last[key])
        for other, (owner, field) in extra.slots.items():
            owner[field] = text if other == key else ""
        return extra.encode()

    def finish(self) -> bytes:
        """Everything still held, at the end of the stream."""
        if self.closed:
            return b""
        out = b""
        waiting = self._pending
        for key in list(self._last):
            out += self._finish(key, waiting)
        out = self._send_pending() + out
        return out + _error_frame() if self.closed else out

    def _walk(self, value: Any, frame: _Frame, texts: dict[tuple, str], key: tuple, event: str) -> Any:
        if isinstance(value, str):
            name = next((p for p in reversed(key) if isinstance(p, str)), "")
            shown = HIDDEN if frame.run.goes_on(name, value) else self.whole(key, value)
            frame.run.ended(name, shown)
            return shown
        if isinstance(value, list):
            out = []
            for i, v in enumerate(value):
                pos = v.get("index", i) if isinstance(v, dict) and isinstance(v.get("index"), int) else i
                out.append(self._walk(v, frame, texts, key + (pos,), event))
            return out
        if isinstance(value, dict):
            scope = _scope(value, event)
            result: dict = {}
            for k, v in value.items():
                path = key + (scope, k)
                if isinstance(v, str) and _is_piece(path, event):
                    result[k] = ""
                    texts[path] = v
                    frame.slots[path] = (result, k)
                    continue
                checked = guard_field(k, v, path="api_server.sse") if v and isinstance(k, str) else None
                if checked is not None and checked[1]:
                    self.closed = True
                result[k] = "" if self.closed else self._walk(v if checked is None else checked[0], frame, texts, path, event)
            return result
        return value


def _is_piece(path: tuple, event: str) -> bool:
    """Whether a string is one piece of a longer text (a delta), not a complete value."""
    names = [p for p in path if isinstance(p, str)]
    if names[-1] in _NOT_TEXT or "tool.progress" in event:
        return False
    return "delta" in names or names == ["choices", "text"]


def _scope(value: dict, event: str) -> tuple:
    return tuple((k, value[k]) for k in _DISCRIMINATORS if isinstance(value.get(k), (str, int))) + ((("event", event),) if event else ())


def _ending(value: Any, event: str, guards: dict[tuple, StreamGuard]) -> list[tuple]:
    """Keys of the held streams that this frame ends."""
    if not isinstance(value, dict):
        return []
    held = [key for key, guard in guards.items() if guard.held]
    choices = value.get("choices")
    if isinstance(choices, list):
        ended = {c.get("index", i) for i, c in enumerate(choices) if isinstance(c, dict) and c.get("finish_reason")}
        return [key for key in held if len(key) > 2 and key[1] == "choices" and key[2] in ended]
    name = next((n for n in (event, value.get("type"), value.get("event")) if isinstance(n, str) and n), "")
    if "tool" in name or name.rpartition(".")[2] not in _TERMINAL:
        return []
    item = [(k, value[k]) for k in ("item_id", "output_index") if k in value]
    return [key for key in held if not item or any(pair in key[0] for pair in item)]


def _guard_sse_bytes(data: bytes, guard: _SseGuards) -> bytes:
    """Filtered bytes for one ``write`` (whole SSE frames, comments or [DONE]); b"" once the stream is closed."""
    if guard.closed:
        return b""
    try:
        text = data.decode("utf-8")
    except Exception:
        guard.closed = True
        return _error_frame()
    out = b""
    for frame in text.split("\n\n"):
        if not frame:
            continue
        lines = frame.split("\n")
        event = next((ln[6:].strip() for ln in lines if ln.startswith("event:")), "")
        at = [i for i, ln in enumerate(lines) if ln.startswith("data:")]
        if not at:
            out += (frame + "\n\n").encode()  # id:/event:/retry: fields and ': keepalive' comments carry no response text
            continue
        payload = "\n".join(lines[i][5:].lstrip() for i in at)
        head, tail = lines[:at[0]], [ln for ln in lines[at[0]:] if not ln.startswith("data:")]
        if payload.strip() == "[DONE]":
            out += guard.finish()
            if not guard.closed:
                out += (frame + "\n\n").encode()
        else:
            try:
                value = json.loads(payload)
            except ValueError:
                safe = guard.whole(("raw", event), payload)
                body = [f"data: {ln}" for ln in safe.split("\n")]
                out += _error_frame() if guard.closed else ("\n".join([*head, *body, *tail]) + "\n\n").encode()
            else:
                out += guard.push(head, payload, value, tail, event)
        if guard.closed:
            return out
    return out


def _error_frame() -> bytes:
    return ("event: error\ndata: " + json.dumps(_ERROR_BODY, ensure_ascii=False) + "\n\n").encode()


@web.middleware
async def _guard_bodies(request: web.Request, handler):
    """Outermost middleware: every non-streamed body, including error pages raised as HTTP exceptions."""
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        _guard_body_safely(exc)
        raise
    if isinstance(response, web.Response):
        _guard_body_safely(response)
    return response


def _guard_body_safely(response: web.Response) -> None:
    try:
        _guard_body(response)
    except Exception:
        _withhold_response(response)


async def _on_response_prepare(request: web.Request, response: web.StreamResponse) -> None:
    if isinstance(response, web.Response) or (response.content_type or "").lower() != "text/event-stream":
        return  # bodies are handled by the middleware (the status can still change there)
    guard = _SseGuards()
    original, original_eof = response.write, response.write_eof

    async def write(data: bytes) -> None:
        try:
            safe = _guard_sse_bytes(bytes(data), guard)
        except Exception:  # never let an unscanned frame out
            guard.closed = True
            safe = _error_frame()
        if safe:
            await original(safe)

    async def write_eof(data: bytes = b"") -> None:
        if data:
            await write(data)
        try:
            rest = guard.finish()
        except Exception:  # health: allow BLE001 -- fail-closed PHI boundary
            guard.closed = True
            rest = _error_frame()
        if rest:
            await original(rest)
        await original_eof()

    response.write = write  # type: ignore[method-assign]
    response.write_eof = write_eof  # type: ignore[method-assign]


def install_outbound_guard(app: web.Application) -> None:
    app.middlewares.insert(0, _guard_bodies)
    app.on_response_prepare.append(_on_response_prepare)
