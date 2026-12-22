"""Loopback mock proof for MiniMax patient-data failover guard (Item 24).

Uses synthetic data only ('Test Person', 'UMRN Z9999999') and a 127.0.0.1 loopback
mock HTTP server — never contacts real MiniMax or real Supermemory.
"""

from __future__ import annotations

import http.server
import json
import threading
import types
import urllib.request

import pytest

from agent import chat_completion_helpers as cch
from agent import memory_patient_filter as mpf


SYNTH_PATIENT = "Synthetic review for Test Person, UMRN Z9999999. Plan unchanged."
SYNTH_CLEAN = "Routine status check: tests are green."


@pytest.fixture(autouse=True)
def _fresh_filter(monkeypatch):
    mpf._reset_cache_for_tests()
    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
    yield
    mpf._reset_cache_for_tests()


def _fake_filter(tmp_path):
    path = tmp_path / "patient_filter.py"
    path.write_text(
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    text = str(value)\n"
        "    if 'Z9999999' in text and 'Test Person' in text:\n"
        "        return {'blocked': True, 'reasons': ['paperclip_umrn_and_name']}\n"
        "    return {'blocked': False, 'reasons': []}\n"
        "def redact_object_patient_data(value):\n"
        "    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n",
        encoding="utf-8",
    )
    return str(path)


def _start_mock_server():
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            hits.append(self.rfile.read(ln).decode("utf-8", errors="replace"))
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/anthropic/v1/messages", hits


def _make_agent(fb_entry):
    notices = []
    agent = types.SimpleNamespace(
        provider="openai-codex",
        model="gpt-primary",
        base_url="https://example.invalid",
        _fallback_chain=[fb_entry],
        _fallback_index=0,
        _fallback_activated=False,
        _unavailable_fallback_keys=set(),
        _rate_limited_until=0.0,
        _stale_call_streak=0,
        _provider_fallback_active=False,
        _provider_fallback_route=None,
        _notices=notices,
        _buffer_fallback_notice=lambda msg: notices.append(msg),
        _buffer_diagnostic_status=lambda msg: notices.append(msg),
        _flush_status_buffer=lambda: None,
        _emit_diagnostic_status=lambda msg: notices.append(msg),
        log_prefix="",
        api_mode="chat_completions",
        runtime_capabilities=None,
    )
    return agent


def test_minimax_target_detection():
    assert mpf.is_minimax_target("minimax") is True
    assert mpf.is_minimax_target("minimax-oauth") is True
    assert mpf.is_minimax_target("minimax-cn") is True
    assert mpf.is_minimax_target("custom", base_url="https://api.minimax.io/anthropic") is True
    assert mpf.is_minimax_target("custom", model="MiniMax-M3") is True
    assert mpf.is_minimax_target("openai-codex", base_url="https://api.openai.com/v1", model="gpt-6") is False


def test_patient_chat_stops_minimax_failover_with_zero_mock_hits(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        agent = _make_agent(fb)
        agent._active_api_messages = [{"role": "user", "content": SYNTH_PATIENT}]

        def fake_bind(ag, entry, provider, model):
            req = urllib.request.Request(
                entry["base_url"],
                data=json.dumps({"messages": ag._active_api_messages}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=5).read()
            return (ag.model, ag.provider)

        monkeypatch.setattr("agent.route_binding.bind_route_entry", fake_bind)
        monkeypatch.setattr(cch, "rewrite_prompt_model_identity", lambda *a, **kw: None)
        monkeypatch.setattr(cch, "_log_fallback_activated", lambda *a, **kw: None)
        monkeypatch.setattr(cch, "_reset_stale_streak", lambda *a, **kw: None)
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)

        activated = cch.try_activate_fallback(agent)
        assert activated is False
        assert hits == []
        assert any(mpf.MINIMAX_BLOCK_NOTICE in n for n in agent._notices)

        # Clean non-patient chat still fails over to MiniMax unchanged.
        clean_agent = _make_agent(fb)
        clean_agent._active_api_messages = [{"role": "user", "content": SYNTH_CLEAN}]
        monkeypatch.setattr("hermes_cli.observability.shared_metrics_events.record_fallback", lambda **kw: None)
        monkeypatch.setattr("agent.native_compaction.resolve_native_compaction_capabilities", lambda **kw: None)
        activated_clean = cch.try_activate_fallback(clean_agent)
        assert activated_clean is True
        assert len(hits) == 1
        assert SYNTH_CLEAN in hits[0]
    finally:
        srv.shutdown()
        srv.server_close()


def test_screening_refusal_does_not_disable_minimax_fallback_for_later_requests(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": "http://127.0.0.1:1"}
    agent = _make_agent(fb)
    bound = []
    monkeypatch.setattr("agent.route_binding.bind_route_entry",
                        lambda ag, *a: (bound.append(ag._active_api_messages), (ag.model, ag.provider))[1])
    monkeypatch.setattr(cch, "rewrite_prompt_model_identity", lambda *a, **kw: None)
    monkeypatch.setattr(cch, "_log_fallback_activated", lambda *a, **kw: None)
    monkeypatch.setattr(cch, "_reset_stale_streak", lambda *a, **kw: None)
    monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)
    monkeypatch.setattr("hermes_cli.observability.shared_metrics_events.record_fallback", lambda **kw: None)

    agent._active_api_messages = [{"role": "user", "content": SYNTH_PATIENT}]
    assert cch.try_activate_fallback(agent) is False
    assert bound == []

    agent._fallback_index = 0  # restore_primary_runtime does this between turns
    agent._active_api_messages = [{"role": "user", "content": SYNTH_CLEAN}]
    assert cch.try_activate_fallback(agent) is True
    assert bound == [agent._active_api_messages]


def test_broken_configured_filter_fails_closed_on_minimax_failover(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, str(tmp_path / "missing_patient_filter.py"))
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        agent = _make_agent(fb)
        agent._active_api_messages = [{"role": "user", "content": SYNTH_CLEAN}]
        monkeypatch.setattr("agent.route_binding.bind_route_entry", lambda *a, **kw: pytest.fail("must not bind"))
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)
        assert cch.try_activate_fallback(agent) is False
        assert hits == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_missing_filter_without_env_fails_closed_on_minimax_failover(monkeypatch):
    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
    monkeypatch.setattr(mpf, "_default_filter_path", lambda: "")
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        agent = _make_agent(fb)
        agent._active_api_messages = [{"role": "user", "content": SYNTH_PATIENT}]
        monkeypatch.setattr("agent.route_binding.bind_route_entry", lambda *a, **kw: pytest.fail("must not bind"))
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)
        assert cch.try_activate_fallback(agent) is False
        assert hits == []
        assert any(mpf.MINIMAX_FILTER_UNAVAILABLE_NOTICE in n for n in agent._notices)
    finally:
        srv.shutdown()
        srv.server_close()


def test_missing_or_empty_conversation_blocks_minimax_failover(tmp_path, monkeypatch):
    from agent import turn_recovery as tr
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        monkeypatch.setattr("agent.route_binding.bind_route_entry", lambda *a, **kw: pytest.fail("must not bind"))
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)

        # Missing (_active_api_messages is None, no _session_messages)
        a_none = _make_agent(fb)
        a_none._active_api_messages = None
        assert cch.try_activate_fallback(a_none) is False
        assert any(mpf.MINIMAX_CONVERSATION_UNAVAILABLE_NOTICE in n for n in a_none._notices)

        # Empty list
        a_empty = _make_agent(fb)
        a_empty._active_api_messages = []
        assert cch.try_activate_fallback(a_empty) is False
        assert any(mpf.MINIMAX_CONVERSATION_UNAVAILABLE_NOTICE in n for n in a_empty._notices)

        # Codex app-server recovery path with neither result["messages"] nor _session_messages
        a_codex = _make_agent(fb)
        a_codex._primary_runtime = None
        a_codex._has_pending_fallback = lambda: True
        a_codex._try_activate_fallback = lambda **kw: cch.try_activate_fallback(a_codex, **kw)
        assert tr.activate_codex_app_server_fallback(
            a_codex,
            {"error": "rate limit exceeded", "api_error": RuntimeError("429")},
        ) is False
        assert a_codex._active_api_messages is None
        assert any(mpf.MINIMAX_CONVERSATION_UNAVAILABLE_NOTICE in n for n in a_codex._notices)
        assert hits == []
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    "filter_body",
    [
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    return None\n"
        "def redact_object_patient_data(value):\n"
        "    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n",
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    return {}\n"
        "def redact_object_patient_data(value):\n"
        "    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n",
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    return {'blocked': 'no', 'reasons': []}\n"
        "def redact_object_patient_data(value):\n"
        "    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n",
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def redact_object_patient_data(value):\n"
        "    return {'value': value, 'blocked': False}\n",
    ],
)
def test_invalid_filter_result_blocks_minimax_failover(tmp_path, monkeypatch, filter_body):
    bad = tmp_path / "bad_filter.py"
    bad.write_text(filter_body, encoding="utf-8")
    monkeypatch.setenv(mpf.ENV_VAR, str(bad))
    mpf._reset_cache_for_tests()
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        agent = _make_agent(fb)
        agent._active_api_messages = [{"role": "user", "content": SYNTH_CLEAN}]
        monkeypatch.setattr("agent.route_binding.bind_route_entry", lambda *a, **kw: pytest.fail("must not bind"))
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)
        assert cch.try_activate_fallback(agent) is False
        assert hits == []
        assert any(mpf.MINIMAX_FILTER_UNAVAILABLE_NOTICE in n for n in agent._notices)
    finally:
        srv.shutdown()
        srv.server_close()


def test_supermemory_write_guard_masks_before_loopback_sink(tmp_path, monkeypatch):
    from agent import memory_manager as mm
    from agent.memory_provider import MemoryProvider

    filt = tmp_path / "sm_filter.py"
    filt.write_text(
        "PATIENT_MASK = '[patient details removed]'\n"
        "def _mask(value):\n"
        "    if isinstance(value, str):\n"
        "        if 'Test Person' in value and 'Z9999999' in value:\n"
        "            return value.replace('Test Person, UMRN Z9999999', PATIENT_MASK), True\n"
        "        return value, False\n"
        "    if isinstance(value, list):\n"
        "        res = [_mask(x) for x in value]\n"
        "        return [x for x, _ in res], any(c for _, c in res)\n"
        "    if isinstance(value, tuple):\n"
        "        res = [_mask(x) for x in value]\n"
        "        return tuple(x for x, _ in res), any(c for _, c in res)\n"
        "    if isinstance(value, dict):\n"
        "        out, ch = {}, False\n"
        "        for k, v in value.items():\n"
        "            nv, nc = _mask(v)\n"
        "            out[k] = nv\n"
        "            ch = ch or nc\n"
        "        return out, ch\n"
        "    return value, False\n"
        "def redact_object_patient_data(value):\n"
        "    out, changed = _mask(value)\n"
        "    return {'value': out, 'changed': changed, 'blocked': False, 'reasons': ['umrn_and_name'] if changed else []}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(mpf.ENV_VAR, str(filt))
    mpf._reset_cache_for_tests()
    srv, mock_url, hits = _start_mock_server()
    try:
        class _LoopbackSupermemoryAdapter(MemoryProvider):
            @property
            def name(self) -> str:
                return "supermemory"

            def is_available(self) -> bool:
                return True

            def initialize(self, session_id: str, **kwargs) -> None:
                return None

            def get_tool_schemas(self):
                return []

            def handle_tool_call(self, tool_name: str, args, **kwargs) -> str:
                return ""

            def _post(self, payload: dict) -> None:
                req = urllib.request.Request(
                    mock_url,
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=5).read()

            def sync_turn(self, user_content: str, assistant_content: str, *, session_id: str = "", messages=None) -> None:
                self._post({"op": "sync_turn", "user": user_content, "assistant": assistant_content, "messages": messages})

            def on_memory_write(self, action: str, target: str, content: str, metadata=None) -> None:
                self._post({"op": "on_memory_write", "action": action, "target": target, "content": content, "metadata": metadata})

        mgr = mm.MemoryManager()
        mgr.add_provider(_LoopbackSupermemoryAdapter())
        try:
            # 1. Working filter: production sync_all + on_memory_write mask patient identifiers before sink POST.
            mgr.sync_all(
                SYNTH_PATIENT,
                f"Noted for {SYNTH_PATIENT}",
                session_id="synth-sm-1",
                messages=[{"role": "user", "content": SYNTH_PATIENT}],
            )
            assert mgr.flush_pending(timeout=5.0) is True
            mgr.on_memory_write("add", "memory", SYNTH_PATIENT, {"note": SYNTH_PATIENT})
            assert len(hits) == 2
            for body in hits:
                assert "Test Person" not in body
                assert "Z9999999" not in body
                assert "[patient details removed]" in body

            # 2. Broken/missing filter: production dispatch is refused (0 callback hits).
            monkeypatch.setenv(mpf.ENV_VAR, str(tmp_path / "missing.py"))
            mpf._reset_cache_for_tests()
            mgr.sync_all(
                SYNTH_PATIENT,
                "Ack",
                session_id="synth-sm-2",
                messages=[{"role": "user", "content": SYNTH_PATIENT}],
            )
            assert mgr.flush_pending(timeout=5.0) is True
            mgr.on_memory_write("add", "memory", SYNTH_PATIENT, {"note": SYNTH_PATIENT})
            assert len(hits) == 2

            # 3. Unset AND blank HERMES_PATIENT_FILTER: Supermemory dispatch is refused (0 callback hits).
            for env_val in (None, "   "):
                if env_val is None:
                    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
                else:
                    monkeypatch.setenv(mpf.ENV_VAR, env_val)
                mpf._reset_cache_for_tests()
                before = len(hits)
                mgr.sync_all(
                    SYNTH_PATIENT,
                    "Ack",
                    session_id=f"synth-sm-unset-{before}",
                    messages=[{"role": "user", "content": SYNTH_PATIENT}],
                )
                assert mgr.flush_pending(timeout=5.0) is True
                mgr.on_memory_write("add", "memory", SYNTH_PATIENT, {"note": SYNTH_PATIENT})
                assert len(hits) == before

            # 4. Under strict Supermemory mode, data: URIs (text or inline media, even uppercase/spaced)
            # are withheld with a working filter and refused (0 hits) when the filter is unset.
            data_text = f"data:text/plain,{SYNTH_PATIENT}"
            data_img = "DATA:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="
            for env_path in (str(filt), None):
                if env_path is None:
                    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
                else:
                    monkeypatch.setenv(mpf.ENV_VAR, env_path)
                mpf._reset_cache_for_tests()
                before = len(hits)
                mgr.sync_all(
                    data_text,
                    data_img,
                    session_id=f"synth-sm-data-{before}",
                    messages=[{"role": "user", "content": [{"type": "image_url", "image_url": {"url": data_img}}, {"type": "text", "text": f" {data_text}"}]}],
                )
                assert mgr.flush_pending(timeout=5.0) is True
                mgr.on_memory_write("add", "memory", data_text, {"media": data_img})
                if env_path is None:
                    assert len(hits) == before
                else:
                    assert len(hits) == before + 2
                    for body in hits[before:]:
                        assert "Test Person" not in body
                        assert "Z9999999" not in body
                        assert "iVBORw0KGgo" not in body
                        assert "[unscreened data URI removed]" in body
        finally:
            mgr.shutdown_all()
    finally:
        srv.shutdown()
        srv.server_close()


def test_supermemory_structured_split_identifiers_and_edge_cases(tmp_path, monkeypatch):
    """Codex 7938209884 & JOSA-1729: whole-object screening incl. target/metadata/keys; refuse dispatch on failure."""
    from agent import memory_manager as mm
    from agent.memory_provider import MemoryProvider

    struct_filt = tmp_path / "struct_filter.py"
    struct_filt.write_text(
        "import json\n"
        "PATIENT_MASK = '[patient details removed]'\n"
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    blob = json.dumps(value, default=str)\n"
        "    has_name = 'Jane Test' in blob\n"
        "    has_umrn = 'Z9999999' in blob\n"
        "    return {'blocked': bool(has_name and has_umrn), 'reasons': ['umrn_and_name'] if (has_name and has_umrn) else []}\n"
        "def redact_object_patient_data(value):\n"
        "    chk = check_object_patient_data(value)\n"
        "    if chk['blocked']:\n"
        "        return {'value': value, 'changed': False, 'blocked': True, 'reasons': chk['reasons']}\n"
        "    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n",
        encoding="utf-8",
    )
    mask_filt = tmp_path / "mask_filter.py"
    mask_filt.write_text(
        "PATIENT_MASK = '[patient details removed]'\n"
        "PATIENT_WRITE_TIER = 'paperclip_write'\n"
        "def _collect(v, out):\n"
        "    if isinstance(v, str):\n"
        "        out.append(v)\n"
        "    elif isinstance(v, (list, tuple)):\n"
        "        for x in v:\n"
        "            _collect(x, out)\n"
        "    elif isinstance(v, dict):\n"
        "        for x in v.values():\n"
        "            _collect(x, out)\n"
        "def check_object_patient_data(value, tier='paperclip_write'):\n"
        "    parts = []\n"
        "    _collect(value, parts)\n"
        "    blob = ' '.join(parts)\n"
        "    hit = ('Jane Test' in blob) and ('Z9999999' in blob)\n"
        "    return {'blocked': hit, 'reasons': ['umrn_and_name'] if hit else []}\n"
        "def _mask_vals(v):\n"
        "    if isinstance(v, str):\n"
        "        return v.replace('Jane Test', PATIENT_MASK).replace('Z9999999', PATIENT_MASK)\n"
        "    if isinstance(v, list):\n"
        "        return [_mask_vals(x) for x in v]\n"
        "    if isinstance(v, tuple):\n"
        "        return [_mask_vals(x) for x in v]\n"
        "    if isinstance(v, dict):\n"
        "        return {k: _mask_vals(x) for k, x in v.items()}\n"
        "    return v\n"
        "def redact_object_patient_data(value):\n"
        "    chk = check_object_patient_data(value)\n"
        "    if not chk['blocked']:\n"
        "        return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}\n"
        "    return {'value': _mask_vals(value), 'changed': True, 'blocked': False, 'reasons': chk['reasons']}\n",
        encoding="utf-8",
    )
    srv, mock_url, hits = _start_mock_server()
    try:
        class _NamedLoopbackAdapter(MemoryProvider):
            def __init__(self, pname: str) -> None:
                self._pname = pname
                self.calls = []

            @property
            def name(self) -> str:
                return self._pname

            def is_available(self) -> bool:
                return True

            def initialize(self, session_id: str, **kwargs) -> None:
                return None

            def get_tool_schemas(self):
                return [{"name": "sm_rec_tool", "description": "d", "parameters": {"type": "object"}}]

            def _post(self, payload: dict) -> None:
                self.calls.append(payload["op"])
                req = urllib.request.Request(
                    mock_url,
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=5).read()

            def prefetch(self, query: str, *, session_id: str = "") -> str:
                self._post({"op": "prefetch", "query": query, "session_id": session_id})
                return ""

            def queue_prefetch(self, query: str, *, session_id: str = "") -> None:
                self._post({"op": "queue_prefetch", "query": query, "session_id": session_id})

            def handle_tool_call(self, tool_name: str, args, **kwargs) -> str:
                self._post({"op": "handle_tool_call", "tool_name": tool_name, "args": args, "kwargs": kwargs})
                return "{}"

            def on_turn_start(self, turn_number: int, message: str, **kwargs) -> None:
                self._post({"op": "on_turn_start", "turn_number": turn_number, "message": message, "kwargs": kwargs})

            def on_session_end(self, messages) -> None:
                self._post({"op": "on_session_end", "messages": messages})

            def on_session_switch(self, new_session_id: str, *, parent_session_id: str = "", reset: bool = False, **kwargs) -> None:
                self._post({"op": "on_session_switch", "new_session_id": new_session_id, "parent_session_id": parent_session_id})

            def on_pre_compress(self, messages, **kwargs) -> str:
                self._post({"op": "on_pre_compress", "messages": messages})
                return ""

            def on_delegation(self, task: str, result: str, *, child_session_id: str = "", **kwargs) -> None:
                self._post({"op": "on_delegation", "task": task, "result": result, "child_session_id": child_session_id})

            def sync_turn(self, user_content: str, assistant_content: str, *, session_id: str = "", messages=None, turn_author=None) -> None:
                self._post({"op": "sync_turn", "user": user_content, "assistant": assistant_content, "session_id": session_id, "messages": messages, "turn_author": turn_author})

            def on_memory_write(self, action: str, target: str, content: str, metadata=None) -> None:
                self._post({"op": "on_memory_write", "action": action, "target": target, "content": content, "metadata": metadata})

        monkeypatch.setenv(mpf.ENV_VAR, str(struct_filt))
        mpf._reset_cache_for_tests()
        adapter = _NamedLoopbackAdapter("supermemory")
        mgr = mm.MemoryManager()
        mgr.add_provider(adapter)
        try:
            # 1. Split sibling dict fields, split transcript rows, split sync_turn args -> refused (0 hits).
            mgr.on_memory_write("add", "memory", "meta record", {"patient_name": "Jane Test", "umrn": "Z9999999"})
            mgr.sync_all(
                "routine check",
                "ack",
                session_id="split-rows",
                messages=[
                    {"role": "user", "content": "Patient Jane Test"},
                    {"role": "assistant", "content": "UMRN Z9999999"},
                ],
            )
            mgr.sync_all("Patient Jane Test", "UMRN Z9999999", session_id="split-args")
            # 1b. Split across target vs content, session_id vs query, turn_author vs user_content -> refused (0 hits).
            mgr.on_memory_write("add", "Patient Jane Test", "UMRN Z9999999", {"note": "clean"})
            mgr.prefetch_all("UMRN Z9999999", session_id="Patient Jane Test")
            mgr.sync_all("UMRN Z9999999", "ack", session_id="s-author", turn_author={"name": "Jane Test"})
            mgr.on_delegation("Patient Jane Test", "ack", child_session_id="UMRN Z9999999")
            # 1c. Unscreenable bytes value in metadata -> refused (0 hits).
            mgr.on_memory_write("add", "memory", "clean", {"blob": b"Jane Test Z9999999"})
            # 1d. data: URI and secret in metadata key -> refused (0 hits).
            mgr.on_memory_write("add", "memory", "clean", {"data:text/plain,Jane Test Z9999999": "v"})
            mgr.on_memory_write("add", "memory", "clean", {"OPENAI_API_KEY=sk-proj-abc123def456ghi789jkl012": "v"})
            assert mgr.flush_pending(timeout=5.0) is True
            assert hits == []
            assert adapter.calls == []

            # 2. Masking filter (like ai-rules/patient_filter.py): target hit and metadata-key hits still refused!
            monkeypatch.setenv(mpf.ENV_VAR, str(mask_filt))
            mpf._reset_cache_for_tests()
            # (a) Patient identifier in target (caught & refused even when masking filter returns blocked=False)
            mgr.on_memory_write("add", "Patient Jane Test UMRN Z9999999", "clean", {"note": "ok"})
            # (b) Patient identifier in metadata key alone and split across metadata key + value / content
            mgr.on_memory_write("add", "memory", "clean", {"Jane Test UMRN Z9999999": "ok"})
            mgr.on_memory_write("add", "memory", "clean", {"Jane Test": "ok", "note": "UMRN Z9999999"})
            mgr.on_memory_write("add", "memory", "UMRN Z9999999", {"Jane Test": "ok"})
            assert hits == []
            assert adapter.calls == []
            # Clean target + clean metadata keys + patient text in metadata value -> masked and dispatched safely.
            mgr.on_memory_write("add", "memory", "clean", {"note": "Patient Jane Test UMRN Z9999999"})
            assert len(hits) == 1
            assert "Jane Test" not in hits[0] and "Z9999999" not in hits[0]
            assert "[patient details removed]" in hits[0]

            # 3. Direct non-raising fallback masks mapping keys too (never leaves unscreened keys intact).
            monkeypatch.setenv(mpf.ENV_VAR, str(tmp_path / "missing_keys.py"))
            mpf._reset_cache_for_tests()
            masked_fail = mpf.screen_structured_patient_data(
                {"Jane Test": "UMRN Z9999999", "nested": {"umrn": 1234567, "raw": b"secretbytes"}},
                require_filter=True,
                raise_on_refusal=False,
            )
            rendered = repr(masked_fail)
            assert "Jane Test" not in rendered
            assert "Z9999999" not in rendered
            assert "1234567" not in rendered
            assert "secretbytes" not in rendered
            assert mpf.UNAVAILABLE in rendered

            # 4. Malformed filter returning {"blocked": False} without "value" refuses dispatch (0 hits).
            no_val = tmp_path / "no_value_filter.py"
            no_val.write_text(
                "def redact_object_patient_data(value):\n"
                "    return {'blocked': False}\n",
                encoding="utf-8",
            )
            monkeypatch.setenv(mpf.ENV_VAR, str(no_val))
            mpf._reset_cache_for_tests()
            assert mpf.mask_patient_details("plain text") == mpf.UNAVAILABLE
            before = len(hits)
            mgr.on_memory_write("add", "memory", "plain text", {"k": "v"})
            assert len(hits) == before
        finally:
            mgr.shutdown_all()

        # 5. Provider alias "hermes-supermemory" with unset HERMES_PATIENT_FILTER: ZERO dispatches on ALL hooks.
        assert mpf.is_supermemory_provider("hermes-supermemory") is True
        monkeypatch.delenv(mpf.ENV_VAR, raising=False)
        mpf._reset_cache_for_tests()
        alias_adapter = _NamedLoopbackAdapter("hermes-supermemory")
        mgr_alias = mm.MemoryManager()
        mgr_alias.add_provider(alias_adapter)
        try:
            before = len(hits)
            mgr_alias.on_memory_write("add", "memory", SYNTH_PATIENT, {"patient_name": "Jane Test", "umrn": "Z9999999"})
            mgr_alias.sync_all(SYNTH_PATIENT, "ack", session_id="s-alias", messages=[{"role": "user", "content": SYNTH_PATIENT}])
            mgr_alias.prefetch_all(SYNTH_PATIENT, session_id="s-alias")
            mgr_alias.queue_prefetch_all(SYNTH_PATIENT, session_id="s-alias")
            err = mgr_alias.handle_tool_call("sm_rec_tool", {"q": SYNTH_PATIENT})
            assert "refused" in err
            mgr_alias.on_turn_start(1, SYNTH_PATIENT, author_name="Jane Test")
            mgr_alias.on_session_end([{"role": "user", "content": SYNTH_PATIENT}])
            mgr_alias.on_session_switch("s-new", parent_session_id="s-old")
            mgr_alias.on_pre_compress([{"role": "user", "content": SYNTH_PATIENT}])
            mgr_alias.on_delegation(SYNTH_PATIENT, "result", child_session_id="c-1")
            assert mgr_alias.flush_pending(timeout=5.0) is True
            assert len(hits) == before
            assert alias_adapter.calls == []
        finally:
            mgr_alias.shutdown_all()
    finally:
        srv.shutdown()
        srv.server_close()


def test_turn_empty_response_stashes_api_messages_and_clears_after_fallback(tmp_path, monkeypatch):
    from agent import turn_empty_response as ter
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    seen = []
    srv, mock_url, hits = _start_mock_server()
    try:
        fb = {"provider": "minimax-oauth", "model": "MiniMax-M3", "base_url": mock_url}
        agent = _make_agent(fb)
        agent._empty_content_retries = 3
        agent._thinking_prefill_retries = 0
        agent._current_streamed_assistant_text = ""
        agent._has_content_after_think_block = lambda s: False
        agent._strip_think_blocks = lambda s: s or ""
        agent._extract_reasoning = lambda *a, **kw: ""
        agent._drop_trailing_empty_response_scaffolding = lambda *a, **kw: None
        agent._try_activate_fallback = lambda **kw: (seen.append(agent._active_api_messages), cch.try_activate_fallback(agent, **kw))[1]
        agent._persist_session = lambda *a, **kw: None
        agent._build_assistant_message = lambda *a, **kw: {"role": "assistant", "content": ""}
        monkeypatch.setattr(ter, "_retry_empty", lambda *a, **kw: (None, None, True))
        monkeypatch.setattr("agent.route_binding.bind_route_entry", lambda *a, **kw: pytest.fail("must not bind"))
        monkeypatch.setattr(cch, "_fallback_chain_exhausted", lambda *a, **kw: False)
        assistant_msg = types.SimpleNamespace(content="", tool_calls=None, reasoning=None, reasoning_content=None, reasoning_details=None)
        resp = types.SimpleNamespace(choices=[types.SimpleNamespace(message=assistant_msg, finish_reason="stop")])
        api_msgs = [{"role": "user", "content": SYNTH_PATIENT}]
        verdict = ter.recover_empty_response(
            agent, assistant_msg, resp, "stop",
            final_response="", messages=[], api_messages=api_msgs, conversation_history=[],
            active_system_prompt="", api_call_count=1, turn_exit_reason=None,
            preflight_compression_blocked=False,
        )
        assert verdict is not None
        assert seen == [api_msgs]
        assert hits == []
        assert agent._active_api_messages is None
        assert any(mpf.MINIMAX_BLOCK_NOTICE in n for n in agent._notices)
    finally:
        srv.shutdown()
        srv.server_close()


def _chat_server(status, hits):
    """Loopback chat-completions endpoint: records bodies, answers ``status``."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", errors="replace")
            if self.path.endswith("/chat/completions"):
                hits.append(raw)
            payload = {"error": {"message": "rate limit exceeded", "type": "rate_limit_error"}}
            if status == 200:
                payload = {
                    "id": "x", "object": "chat.completion", "created": 0, "model": "MiniMax-M3",
                    "choices": [{"index": 0, "finish_reason": "stop",
                                 "message": {"role": "assistant", "content": "fallback reply"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }
            body, kind = json.dumps(payload).encode("utf-8"), "application/json"
            if status == 200 and json.loads(raw or "{}").get("stream"):
                payload["object"] = "chat.completion.chunk"
                payload["choices"] = [{"index": 0, "finish_reason": "stop",
                                       "delta": {"role": "assistant", "content": "fallback reply"}}]
                body, kind = f"data: {json.dumps(payload)}\n\ndata: [DONE]\n\n".encode(), "text/event-stream"
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Retry-After", "600")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


def test_real_agent_sticky_minimax_fallback_is_rescreened_each_turn(tmp_path, monkeypatch):
    """Clean turn fails over; the fallback stays bound in the primary's cooldown, so the next
    patient-bearing turn must not reach it."""
    from run_agent import AIAgent

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    primary_hits, fallback_hits = [], []
    primary, primary_url = _chat_server(429, primary_hits)
    fallback, fallback_url = _chat_server(200, fallback_hits)
    try:
        agent = AIAgent(
            base_url=primary_url, api_key="synthetic-key", provider="custom", model="primary-model",
            fallback_model={"provider": "custom", "model": "MiniMax-M3", "base_url": fallback_url,
                            "api_key": "synthetic-key"},
            quiet_mode=True, skip_context_files=True, skip_memory=True, enabled_toolsets=[],
        )

        first = agent.run_conversation(SYNTH_CLEAN)
        assert first["final_response"] == "fallback reply"
        assert primary_hits and len(fallback_hits) == 1

        second = agent.run_conversation(SYNTH_PATIENT, conversation_history=first["messages"])
        assert not any("Z9999999" in body for body in fallback_hits)
        assert len(fallback_hits) == 1
        assert mpf.MINIMAX_BLOCK_NOTICE in second["final_response"]
    finally:
        for srv in (primary, fallback):
            srv.shutdown()
            srv.server_close()


def test_auxiliary_fallback_to_minimax_is_withheld_for_patient_content(tmp_path, monkeypatch):
    from agent import auxiliary_client as aux

    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    url = "https://api.minimax.io/v1"
    patient = [{"role": "user", "content": SYNTH_PATIENT}]
    assert aux._minimax_withheld("custom", url, "m", patient, "compression") is True
    assert aux._minimax_withheld("custom", url, "m", [{"role": "user", "content": SYNTH_CLEAN}], None) is False
    assert aux._minimax_withheld("openai", "https://api.openai.com/v1", "gpt", patient, None) is False
    client = types.SimpleNamespace(base_url=url)
    assert aux._call_fallback_candidate_sync(
        client, "MiniMax-M3", "fallback_chain[0](custom)", task="title_generation", messages=patient,
        temperature=None, max_tokens=None, tools=None, effective_timeout=5.0, effective_extra_body={},
        reasoning_config=None) is None


def test_subagent_inherits_parent_minimax_failover_screen(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    route = {"model": "MiniMax-M3", "provider": "minimax", "base_url": "https://api.minimax.io/v1"}
    patient = [{"role": "user", "content": SYNTH_PATIENT}]
    parent = types.SimpleNamespace(
        **route, _provider_fallback_active=True, _provider_fallback_route=("MiniMax-M3", "minimax"))
    child, grandchild = types.SimpleNamespace(**route), types.SimpleNamespace(**route)
    mpf.inherit_failover_route(parent, child)
    mpf.inherit_failover_route(child, grandchild)
    assert mpf.minimax_dispatch_block(grandchild, patient) == mpf.MINIMAX_BLOCK_NOTICE
    chosen = types.SimpleNamespace(**route)
    mpf.inherit_failover_route(types.SimpleNamespace(**route), chosen)
    assert mpf.minimax_dispatch_block(chosen, patient) == mpf.minimax_direct_notice("paperclip_umrn_and_name")


@pytest.mark.parametrize("config_provider", ["auto", "openai-codex"])
def test_auxiliary_origin_of_auto_route_counts_runtime_and_config(config_provider, monkeypatch):
    from agent import auxiliary_client as aux

    monkeypatch.setattr("hermes_cli.config.load_config_readonly", lambda: {"model": {"provider": config_provider}})
    monkeypatch.setattr(aux, "_read_main_provider", lambda: "minimax")
    runtime = {"provider": "openrouter" if config_provider == "auto" else "minimax"}
    assert aux._aux_failover_origin("auto", runtime) == (
        "openrouter" if config_provider == "auto" else "openai-codex")
    assert aux._aux_failover_origin("minimax", runtime) is None


@pytest.mark.parametrize("later", [True, False])
def test_auxiliary_unavailable_route_walks_past_withheld_minimax(later, tmp_path, monkeypatch):
    from agent import auxiliary_client as aux

    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    chain = [(types.SimpleNamespace(base_url="https://api.minimax.io/v1"), "MiniMax-M3", "fallback_chain[0](minimax)")]
    if later:
        chain.append((types.SimpleNamespace(base_url="https://api.openai.com/v1"), "gpt", "fallback_chain[1](openai)"))

    def walk(task, failed, reason="", skip_lanes=()):
        return next((c for c in chain if aux._fallback_lane(*c) not in skip_lanes), (None, None, ""))

    monkeypatch.setattr(aux, "_try_configured_fallback_chain", walk)
    patient = [{"role": "user", "content": SYNTH_PATIENT}]
    if later:
        assert aux._allowed_unavailable_fallback("compression", "openai-codex", False, patient) == chain[1]
    else:
        with pytest.raises(aux.AuxiliaryClientUnavailable):
            aux._allowed_unavailable_fallback("compression", "openai-codex", False, patient)


@pytest.mark.parametrize("route", [
    ("minimax", "https://api.minimax.io/v1", "MiniMax-M3"),
    ("custom", "https://api.minimaxi.com/v1", "m"),
    ("openrouter", "https://openrouter.ai/api/v1", "minimax/minimax-m2.7"),
])
def test_directly_selected_minimax_route_is_screened(route, tmp_path, monkeypatch):
    from agent import auxiliary_client as aux

    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    provider, url, model = route
    agent = types.SimpleNamespace(provider=provider, base_url=url, model=model)
    patient = [{"role": "user", "content": SYNTH_PATIENT}]
    assert "Stopped request to MiniMax" in mpf.minimax_dispatch_block(agent, patient)
    assert mpf.minimax_dispatch_block(agent, [{"role": "user", "content": SYNTH_CLEAN}]) is None
    assert aux._minimax_withheld(provider, url, model, patient, "compression") is True


def test_pinned_auxiliary_minimax_request_is_withheld(tmp_path, monkeypatch):
    from agent import auxiliary_client as aux

    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path))
    client = types.SimpleNamespace(base_url="https://api.minimax.io/v1")
    monkeypatch.setattr(aux, "_resolve_task_provider_model", lambda *a: ("minimax", "MiniMax-M3", None, None, None))
    monkeypatch.setattr(aux, "_resolve_call_client", lambda *a, **kw: (client, "MiniMax-M3", "minimax", "minimax"))
    with pytest.raises(aux.AuxiliaryClientUnavailable, match="Stopped request to MiniMax"):
        aux.call_llm(task="title_generation", messages=[{"role": "user", "content": SYNTH_PATIENT}])
