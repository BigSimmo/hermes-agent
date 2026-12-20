"""Outbound patient/secret filter for the HTTP API server (JSON bodies and SSE streams).

Installed once on the aiohttp app, so no route (including ones added later) can skip it:

* An outermost middleware filters every ``web.Response`` with a JSON or text body (and HTTP-exception
  pages): masked, or replaced by a 502 error when the content is restricted or the filter fails.
* ``on_response_prepare`` (fires before a response's headers go out) wraps ``write`` on
  ``text/event-stream`` responses. Every frame's string values pass through one
  per-logical-stream :class:`agent.outbound_guard.StreamGuard` (one per choice/item/text field), which also checks the tail of earlier chunks so
  an identifier split across frames is caught. A hit emits one error frame and ends the stream.
"""

from __future__ import annotations

import json
from typing import Any

from aiohttp import web

from agent.outbound_guard import WITHHELD_NOTICE, StreamGuard, guard_object, guard_text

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


class _SseGuards:
    """One :class:`StreamGuard` per logical text stream of an SSE response.

    A stream is one string field of one choice/item, so ``choices[0].delta.content`` chunks join
    each other but never the event metadata, another choice's text or another field (a split
    identifier is caught, and unrelated fields cannot join into a false hit). The key is the JSON
    path with list positions replaced by the element's own ``index`` where present, plus the sibling
    ``index``/``output_index``/``content_index``/``summary_index``/``item_id``/``call_id``/``type``
    of each enclosing object (the Responses API event types). Any hit closes the whole response.
    """

    def __init__(self) -> None:
        self._guards: dict[tuple, StreamGuard] = {}
        self.closed = False

    def feed(self, key: tuple, text: str) -> str:
        if self.closed:
            return ""
        guard = self._guards.get(key)
        if guard is None:
            guard = self._guards[key] = StreamGuard(path="api_server.sse")
        out = guard.feed(text)
        if guard.closed:
            self.closed = True
        return out


def _scope(value: dict, event: str) -> tuple:
    return tuple((k, value[k]) for k in _DISCRIMINATORS if isinstance(value.get(k), (str, int))) + ((("event", event),) if event else ())


def _walk(value: Any, guards: _SseGuards, key: tuple = (), event: str = "") -> Any:
    if isinstance(value, str):
        return guards.feed(key, value)
    if isinstance(value, list):
        out = []
        for i, v in enumerate(value):
            pos = v.get("index", i) if isinstance(v, dict) and isinstance(v.get("index"), int) else i
            out.append(_walk(v, guards, key + (pos,), event))
        return out
    if isinstance(value, dict):
        scope = _scope(value, event)
        return {k: _walk(v, guards, key + (scope, k), event) for k, v in value.items()}
    return value


def _guard_sse_bytes(data: bytes, guard: _SseGuards) -> bytes:
    """Filtered bytes for one ``write`` (whole SSE frames, comments or [DONE]); b"" once the stream is closed."""
    if guard.closed:
        return b""
    try:
        text = data.decode("utf-8")
    except Exception:
        guard.closed = True
        return _error_frame()
    out_frames: list[str] = []
    for frame in text.split("\n\n"):
        if not frame:
            continue
        lines = []
        event = next((ln[6:].strip() for ln in frame.split("\n") if ln.startswith("event:")), "")
        for line in frame.split("\n"):
            if line.startswith("data:"):
                payload = line[5:].lstrip()
                if payload == "[DONE]":
                    lines.append(line)
                    continue
                try:
                    value = json.loads(payload)
                except ValueError:
                    lines.append("data: " + guard.feed(("raw", event), payload))
                else:
                    safe = _walk(value, guard, event=event)
                    lines.append(line if safe == value else "data: " + json.dumps(safe, ensure_ascii=False))
            else:
                lines.append(line)  # id:/event:/retry: fields and ': keepalive' comments carry no response text
            if guard.closed:
                return b"".join(f.encode() for f in out_frames) + _error_frame()
        out_frames.append("\n".join(lines) + "\n\n")
    return "".join(out_frames).encode()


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
    original = response.write

    async def write(data: bytes) -> None:
        try:
            safe = _guard_sse_bytes(bytes(data), guard)
        except Exception:  # never let an unscanned frame out
            guard.closed = True
            safe = _error_frame()
        if safe:
            await original(safe)

    response.write = write  # type: ignore[method-assign]


def install_outbound_guard(app: web.Application) -> None:
    app.middlewares.insert(0, _guard_bodies)
    app.on_response_prepare.append(_on_response_prepare)
