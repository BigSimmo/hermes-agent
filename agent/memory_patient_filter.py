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
import re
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
_IDENT_KEY_RE = re.compile(
    r"(?:umrn|mrn|urn|patient|id|identifier|number|num|medicare|tfn|dob|phone|mobile|bsb|account|card)",
    re.IGNORECASE,
)

_lock = threading.Lock()
# The shared filter keeps a small unlocked result cache, so two threads inside it at once can raise.
_filter_lock = threading.Lock()
_cache: dict[str, Any] = {}  # path -> loaded module, or the exception that stopped it loading
_MAX_SCREEN_DEPTH = 64
_MAX_SCREEN_NODES = 20_000


class PatientScreeningRefused(RuntimeError):
    """Raised when strict outbound patient screening cannot clear a complete payload."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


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
            except Exception as exc:
                _cache[path] = exc
        return _cache[path]


def is_enabled() -> bool:
    return bool(os.environ.get(ENV_VAR, "").strip())


def is_supermemory_provider(name: Any) -> bool:
    """True when a MemoryProvider writes to Supermemory (must fail closed when filter is unset)."""
    return "supermemory" in str(name or "").strip().lower()


def _mask_all_strings(obj: Any, replacement: str, _depth: int = 0, _seen: set[int] | None = None) -> Any:
    """Recursively replace strings, mapping keys, identifier leaves, and non-primitive values."""
    if _depth > _MAX_SCREEN_DEPTH:
        return replacement
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, str):
        return replacement if obj else obj
    if isinstance(obj, (int, float)):
        return obj
    if isinstance(obj, (dict, list, tuple)):
        seen = set() if _seen is None else _seen
        oid = id(obj)
        if oid in seen:
            return replacement
        seen.add(oid)
        try:
            if isinstance(obj, dict):
                masked_dict: dict[Any, Any] = {}
                for idx, (k, v) in enumerate(obj.items()):
                    safe_key = f"{replacement}:{idx}" if k != "" else k
                    masked_val = (
                        replacement
                        if (isinstance(v, (int, float)) and not isinstance(v, bool) and _IDENT_KEY_RE.search(str(k)))
                        else _mask_all_strings(v, replacement, _depth + 1, seen)
                    )
                    masked_dict[safe_key] = masked_val
                return masked_dict
            items = [_mask_all_strings(item, replacement, _depth + 1, seen) for item in obj]
            return tuple(items) if isinstance(obj, tuple) else items
        finally:
            seen.discard(oid)
    return replacement


def _collect_keys_and_validate(obj: Any) -> list[str]:
    """Validate that ``obj`` contains only plain serializable primitives/containers and collect all mapping keys."""
    keys: list[str] = []
    seen: set[int] = set()
    nodes = 0

    def walk(cur: Any, depth: int) -> None:
        nonlocal nodes
        if depth > _MAX_SCREEN_DEPTH:
            raise PatientScreeningRefused("screening_depth_exceeded")
        nodes += 1
        if nodes > _MAX_SCREEN_NODES:
            raise PatientScreeningRefused("screening_size_exceeded")
        if cur is None or type(cur) in (bool, int, float, str):
            return
        ctype = type(cur)
        if ctype not in (dict, list, tuple):
            raise PatientScreeningRefused("unscreenable_value")
        oid = id(cur)
        if oid in seen:
            raise PatientScreeningRefused("cyclic_payload")
        seen.add(oid)
        try:
            if ctype is dict:
                for k, v in cur.items():
                    ktype = type(k)
                    if k is not None and ktype not in (bool, int, float, str):
                        raise PatientScreeningRefused("unscreenable_mapping_key")
                    if k is not None and ktype is not bool:
                        keys.append(str(k))
                    walk(v, depth + 1)
            else:
                for item in cur:
                    walk(item, depth + 1)
        finally:
            seen.discard(oid)

    walk(obj, 0)
    return keys


def _verify_shape_and_keys(orig: Any, screened: Any) -> bool:
    """Return True only when ``screened`` preserves exact container types, lengths, and mapping keys."""
    if orig is None or type(orig) in (bool, int, float):
        return type(screened) is type(orig)
    if type(orig) is str:
        return type(screened) is str
    otype = type(orig)
    if otype is dict:
        if type(screened) is not dict or len(screened) != len(orig):
            return False
        for k, v in orig.items():
            if k not in screened or not _verify_shape_and_keys(v, screened[k]):
                return False
        return True
    if otype in (list, tuple):
        if type(screened) not in (list, tuple) or len(screened) != len(orig):
            return False
        return all(_verify_shape_and_keys(a, b) for a, b in zip(orig, screened))
    return False


def _restore_tuples(orig: Any, screened: Any) -> Any:
    """Convert list elements back to tuple where ``orig`` had tuple containers."""
    otype = type(orig)
    if otype is tuple and type(screened) in (list, tuple):
        return tuple(_restore_tuples(a, b) for a, b in zip(orig, screened))
    if otype is list and type(screened) in (list, tuple):
        return [_restore_tuples(a, b) for a, b in zip(orig, screened)]
    if otype is dict and type(screened) is dict:
        return {k: _restore_tuples(v, screened[k]) for k, v in orig.items()}
    return screened


def _call_check_object(check_obj: Any, target: Any, tier: str) -> dict[str, Any] | None:
    try:
        with _filter_lock:
            try:
                chk = check_obj(target, tier=tier)
            except TypeError:
                chk = check_obj(target)
    except Exception:
        return None
    if not isinstance(chk, dict) or not isinstance(chk.get("blocked"), bool):
        return None
    return chk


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
        with _filter_lock:
            result = module.redact_object_patient_data(text)
    except Exception:
        return UNAVAILABLE
    if not isinstance(result, dict) or not isinstance(result.get("blocked"), bool):
        return UNAVAILABLE
    if result["blocked"]:
        return getattr(module, "PATIENT_MASK", _DEFAULT_MASK)
    if "value" not in result or not isinstance(result["value"], str):
        return UNAVAILABLE
    return result["value"]


def screen_structured_patient_data(
    value: Any,
    *,
    require_filter: bool = False,
    raise_on_refusal: bool = False,
) -> Any:
    """Screen a whole structured payload (preserving sibling/cross-row/key relationships) before dispatch.

    When ``raise_on_refusal`` is True, raises :class:`PatientScreeningRefused` instead of returning a
    placeholder-masked payload so strict callers can skip provider dispatch completely.
    """
    if not require_filter and not is_enabled():
        return value

    def _fail(reason: str, replacement: str) -> Any:
        if raise_on_refusal:
            raise PatientScreeningRefused(reason)
        return _mask_all_strings(value, replacement)

    key_texts: list[str] = []
    if require_filter:
        try:
            key_texts = _collect_keys_and_validate(value)
        except PatientScreeningRefused as exc:
            return _fail(exc.reason, UNAVAILABLE)

    path = os.environ.get(ENV_VAR, "").strip()
    if not path:
        return _fail("patient_filter_unavailable", UNAVAILABLE)
    module = _load(path)
    if isinstance(module, Exception):
        return _fail("patient_filter_unavailable", UNAVAILABLE)
    mask = getattr(module, "PATIENT_MASK", _DEFAULT_MASK)
    wrapped = bool(key_texts)
    screen_input: Any = {"payload": value, "keys": key_texts} if wrapped else value
    try:
        with _filter_lock:
            res = module.redact_object_patient_data(screen_input)
    except Exception:
        return _fail("patient_filter_error", UNAVAILABLE)
    if not isinstance(res, dict) or not isinstance(res.get("blocked"), bool):
        return _fail("invalid_filter_result", UNAVAILABLE)
    if res["blocked"]:
        return _fail("patient_data_blocked", mask)
    if "value" not in res:
        return _fail("invalid_filter_result", UNAVAILABLE)
    raw_out = res["value"]
    if wrapped:
        if (
            type(raw_out) is not dict
            or set(raw_out.keys()) != {"payload", "keys"}
            or type(raw_out["keys"]) not in (list, tuple)
            or len(raw_out["keys"]) != len(key_texts)
            or any(type(a) is not type(b) or a != b for a, b in zip(raw_out["keys"], key_texts))
        ):
            return _fail("mapping_key_patient_data", mask)
        out = raw_out["payload"]
    else:
        out = raw_out
    if not _verify_shape_and_keys(value, out):
        return _fail("container_shape_mismatch", UNAVAILABLE)
    check_obj = getattr(module, "check_object_patient_data", None)
    tier = getattr(module, "PATIENT_WRITE_TIER", "paperclip_write")
    if wrapped and res.get("changed") is True:
        # Refuse if a mapping key caused or participated in the match (values alone would not trigger).
        if callable(check_obj):
            chk_no_keys = _call_check_object(check_obj, value, tier)
            if chk_no_keys is None or not chk_no_keys["blocked"]:
                return _fail("mapping_key_patient_data", mask)
        else:
            try:
                with _filter_lock:
                    res_no_keys = module.redact_object_patient_data(value)
            except Exception:
                return _fail("patient_filter_error", UNAVAILABLE)
            if (
                not isinstance(res_no_keys, dict)
                or not isinstance(res_no_keys.get("blocked"), bool)
                or (not res_no_keys["blocked"] and res_no_keys.get("changed") is not True)
            ):
                return _fail("mapping_key_patient_data", mask)
    if callable(check_obj):
        chk = _call_check_object(check_obj, raw_out, tier)
        if chk is None or chk["blocked"]:
            return _fail("recheck_failed", mask)
    return _restore_tuples(value, out)


def _on_minimax(agent: Any) -> bool:
    return is_minimax_target(
        str(getattr(agent, "provider", "")), str(getattr(agent, "base_url", "") or ""), str(getattr(agent, "model", "")))


def _on_minimax_failover(agent: Any) -> bool:
    """True when ``agent`` is currently on a MiniMax route it reached by failing over."""
    route = (str(getattr(agent, "model", "")), str(getattr(agent, "provider", "")))
    failover_routes = [getattr(agent, "_init_failover_route", None)]
    if getattr(agent, "_provider_fallback_active", False) is True:
        failover_routes.append(getattr(agent, "_provider_fallback_route", None))
    return route in failover_routes and _on_minimax(agent)


def inherit_failover_route(parent: Any, child: Any) -> None:
    """A subagent or fork built on its parent's failed-over MiniMax route is on a failover too."""
    if (_on_minimax_failover(parent) and _on_minimax(child)
            and str(getattr(child, "provider", "")) == str(getattr(parent, "provider", ""))):
        child._init_failover_route = (str(getattr(child, "model", "")), str(getattr(child, "provider", "")))


def minimax_dispatch_block(agent: Any, messages: Any) -> str | None:
    """Notice when ``agent`` is about to send patient data to MiniMax, however the route was chosen.

    Checked per request: a route stays bound through later tool rounds and turns.
    """
    if not _on_minimax(agent):
        return None
    blocked, reason = check_messages_for_patient_data(messages)
    if not blocked:
        return None
    if _on_minimax_failover(agent):
        return minimax_notice_for_reason(reason)
    return minimax_direct_notice(reason)


def minimax_direct_notice(reason: str) -> str:
    """Stop message for a MiniMax route the user or config selected."""
    if reason == "conversation_unavailable":
        why = "the conversation is unavailable or empty, so it could not be screened"
    elif reason in ("patient_filter_unavailable", "patient_filter_error", "invalid_filter_result"):
        why = "the patient filter is unavailable or returned an invalid verdict"
    else:
        why = "this conversation appears to contain patient details"
    return f"Stopped request to MiniMax: {why}. Patient details are not permitted on MiniMax; select another model."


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
    return any(part.startswith("minimax") for part in m.split("/"))


def _default_filter_path() -> str:
    env_path = os.environ.get(ENV_VAR, "").strip()
    if env_path:
        return env_path
    from pathlib import Path
    for cand in (
        Path.home() / "ai-rules" / "patient_filter.py",
        Path(r"C:\Users\joshs\ai-rules\patient_filter.py"),
        Path(__file__).resolve().parent / "vendor" / "ai_rules" / "patient_filter.py",
    ):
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
            with _filter_lock:
                res = check_obj(messages, tier=tier)
            if not isinstance(res, dict) or not isinstance(res.get("blocked"), bool):
                return True, "invalid_filter_result"
            if res["blocked"]:
                reasons = [str(r) for r in (res.get("reasons") or []) if r]
                return True, ",".join(reasons) or "patient_data_detected"
            return False, "ok"
        with _filter_lock:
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
    except Exception:
        return True, "patient_filter_error"
