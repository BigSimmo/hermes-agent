"""Route Hermes approval asks to the user's own Telegram chat and, for important asks, their own SMS number.

* Every ask is announced in the user's own Telegram DM (in addition to the terminal prompt or the gateway chat that
  already carries it).
* HIGH-RISK asks are also sent to the user's own SMS number. Which asks are high-risk is the small ``TIER_RULES``
  table below; anything it does not recognise is high-risk (the default tier).
* The chat ids and phone numbers come only from the user's own ``config.yaml`` (``approvals.remote_ask``, see
  ``agent.guard_attestation``) and are never stored in this repository, in logs or in test fixtures.
* SMS carries a fixed plain label and an approval id and nothing else (no command, arguments, paths, URLs, secrets
  or tokens). Telegram carries the tier, the same fixed category label and the id, and never the free-text reason.
* A reply is accepted only from an allowlisted private chat or number, only as ``approve <id>`` or ``deny <id>``, only
  for an id that was announced to that channel, and it resolves the pending gateway approval through the existing
  gate (``tools.approval``); it can only ever grant ``once``. Anything else is ignored. A timeout, a mismatch or a
  missing config leaves the gate where it was: closed.
* Asks raised at a terminal prompt are announced too, but the terminal prompt is their only way to answer; the message
  says so.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

TIER_ROUTINE = "routine"
TIER_HIGH = "high"
DEFAULT_TIER = TIER_HIGH  # anything not listed below

# ---- What counts as important ------------------------------------------------------------------------------------
# Edit this table to change it. A tier is decided from the guard's rule key and the ask's reason text:
#   * any HIGH entry that matches makes the ask high-risk;
#   * otherwise a ROUTINE entry that matches makes it routine;
#   * otherwise DEFAULT_TIER (high) applies.
# ("pin", regex, ROUTINE, label) entries are restart pins: unless a HIGH *key* rule matched, an ask whose rule key or
#   reason matches stays routine; the restart wording itself never promotes it, but other high-risk words still do.
#   Keys in PINNED_ROUTINE_KEYS (the guard's gateway-restart rule) are routine regardless of their wording.
# Email sends are tiered by their recipients (see ``mail_tier``): all recipients are the user's own addresses
#   (``approvals.remote_ask.own_emails``) -> routine; anything else, unparseable or missing -> high.
# ("key", prefix, tier, label): the rule key starts with prefix (the guard's rule keys; a leading ``plugin_rule:`` is
#   ignored). ("text", regex, tier, label): regex matches the rule key or the reason, case-insensitively.
# ``label`` is the only description SMS ever carries.
TIER_RULES: tuple[tuple[str, str, str, str], ...] = (
    # --- high: deletes
    ("key", "shared-guard:protected-delete", TIER_HIGH, "protected delete"),
    ("text", r"\b(?:delet\w*|remov\w*|rm\s+-r\w*|drop\s+(?:table|database)|destroy\w*|wipe\w*|purge\w*|truncate\w*)\b", TIER_HIGH, "delete"),
    # --- high: spending money
    ("text", r"\b(?:spen[dt]\w*|pay(?:ment|ing)?s?|purchas\w*|billing|charge\w*|invoice\w*|subscri\w+|checkout)\b", TIER_HIGH, "spending"),
    # --- high: credentials / 1Password
    ("key", "shared-guard:browser-or-1password", TIER_HIGH, "credentials"),
    ("text", r"\b(?:credential\w*|secret\w*|token\w*|passw\w*|1password|api[-_ ]?key|private[-_ ]key)\b", TIER_HIGH, "credentials"),
    # --- high: deploys, pushes to main, merges
    ("key", "shared-guard:ward-boundary", TIER_HIGH, "deploy or push"),
    ("key", "shared-guard:mcp:railway", TIER_HIGH, "deploy or push"),
    ("text", r"\b(?:deploy\w*|redeploy\w*|release\w*|push\w*|force[-_ ]push|merg\w+|publish\w*)\b", TIER_HIGH, "deploy or push"),
    # --- high: access or permission changes, and edits to the guard files themselves
    ("key", "shared-guard:guard-file", TIER_HIGH, "access change"),
    ("key", "shared-guard:mcp:supabase", TIER_HIGH, "access change"),
    ("text", r"\b(?:permission\w*|grant\w*|privilege\w*|admin\w*|sudo|chmod|chown|icacls|acl|role\w*|access\s+(?:control|level|rights?))\b", TIER_HIGH, "access change"),
    # --- routine
    ("key", "shared-guard:gateway-restart", TIER_ROUTINE, "restart"),
    ("pin", r"\b(?:re-?start\w*|reboot\w*)\b[^.]{0,40}\b(?:gateway|server|service|hermes)\b|\b(?:gateway|server|service)\b[^.]{0,40}\bre-?start\w*", TIER_ROUTINE, "restart"),
    ("key", "shared-guard:memory:", TIER_ROUTINE, "memory"),
    ("key", "shared-guard:mcp:paperclip", TIER_ROUTINE, "task update"),
)
_COMPILED_TEXT_RULES = tuple((re.compile(p, re.I), t, l) for kind, p, t, l in TIER_RULES if kind == "text")
_COMPILED_PINS = tuple((re.compile(p, re.I), t, l) for kind, p, t, l in TIER_RULES if kind == "pin")
# Rule-key prefixes of email sends. Their tier comes from the recipients, not from keywords in the reason.
# A gateway restart is routine whatever else its wording says (Josh's decision).
PINNED_ROUTINE_KEYS = ("shared-guard:gateway-restart",)
MAIL_KEY_PREFIXES = ("shared-guard:mail:", "shared-guard:cli-mail-calendar")
_KEY_RULES = tuple((p, t, l) for kind, p, t, l in TIER_RULES if kind == "key")
_FALLBACK_LABEL = "needs your approval"


def _norm_key(rule_key: str) -> str:
    key = str(rule_key or "").strip()
    return key[len("plugin_rule:"):] if key.startswith("plugin_rule:") else key


_RECIPIENT_KEYS = ("to", "cc", "bcc", "recipient", "recipients", "recipient_email", "to_email", "to_addresses")
_ADDRESS_RE = re.compile(r"^[^@\s<>,;\"']+@[^@\s<>,;\"']+\.[^@\s<>,;\"']+$")
_ENVELOPES = ("tool_input", "arguments", "args", "input", "params", "body", "message")


def _addresses(value: Any, out: list, bad: list) -> None:
    if value is None or value == "" or value == []:
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _addresses(item, out, bad)
    elif isinstance(value, dict):
        found = False
        for key in ("email", "address", "emailAddress", "email_address"):
            if key in value:
                _addresses(value[key], out, bad)
                found = True
        if not found:
            bad.append(value)
    elif isinstance(value, str):
        for part in re.split(r"[,;]", value):
            part = part.strip()
            if not part:
                continue
            angle = re.search(r"<([^<>]*)>\s*$", part)
            addr = (angle.group(1) if angle else part).strip()
            (out if _ADDRESS_RE.match(addr) else bad).append(addr.lower() if _ADDRESS_RE.match(addr) else part)
    else:
        bad.append(value)


def _collect_recipients(args: Any, out: list, bad: list, depth: int = 0) -> bool:
    """Collect to/cc/bcc style fields from the call arguments and from any nested MCP envelope. True if a ``to``-like
    field with at least one value was seen."""
    if not isinstance(args, dict) or depth > 4:
        return False
    seen_to = False
    for key, value in args.items():
        lowered = str(key).lower()
        if lowered in _RECIPIENT_KEYS:
            before = len(out) + len(bad)
            _addresses(value, out, bad)
            if lowered not in ("cc", "bcc") and len(out) + len(bad) > before:
                seen_to = True
        elif lowered in _ENVELOPES and isinstance(value, dict):
            seen_to = _collect_recipients(value, out, bad, depth + 1) or seen_to
    return seen_to


def mail_tier(tool_args: Any, own_emails) -> str:
    """Tier of an email send: routine only when there is at least one recipient, every recipient (to, cc, bcc) parses
    as an address, and every one is exactly one of ``own_emails`` (case-insensitive). Anything else is high."""
    own = {str(a).strip().lower() for a in (own_emails or ()) if str(a).strip()}
    if not own:
        return TIER_HIGH
    args = tool_args[1] if isinstance(tool_args, tuple) and len(tool_args) == 2 else tool_args
    found: list = []
    bad: list = []
    try:
        saw_to = _collect_recipients(args, found, bad)
    except Exception:
        return TIER_HIGH
    if bad or not saw_to or not found:
        return TIER_HIGH
    return TIER_ROUTINE if all(addr in own for addr in found) else TIER_HIGH


def classify(rule_key: str, reason: str, *, tool_args: Any = None, own_emails=()) -> tuple[str, str]:
    """``(tier, label)`` for an ask. ``label`` is the fixed plain-language category used in SMS."""
    key = _norm_key(rule_key)
    haystack = f"{key.replace('_', ' ')} {reason or ''}"
    routine_label = ""
    for prefix, tier, label in _KEY_RULES:
        if key.startswith(prefix):
            if tier == TIER_HIGH:
                return TIER_HIGH, label
            routine_label = routine_label or label
    if key.startswith(MAIL_KEY_PREFIXES):
        return mail_tier(tool_args, own_emails), "email"
    if key.startswith(PINNED_ROUTINE_KEYS):
        return TIER_ROUTINE, "restart"
    for pattern, tier, label in _COMPILED_PINS:
        found = pattern.search(haystack)
        if found:
            # The restart wording itself never promotes; anything else high-risk left in the text still does.
            rest = haystack[:found.start()] + " " + haystack[found.end():]
            if not any(p.search(rest) for p, t, _ in _COMPILED_TEXT_RULES if t == TIER_HIGH):
                return TIER_ROUTINE, label
            break
    for pattern, tier, label in _COMPILED_TEXT_RULES:
        if tier == TIER_HIGH and pattern.search(haystack):
            return TIER_HIGH, label
    if routine_label:
        return TIER_ROUTINE, routine_label
    for pattern, tier, label in _COMPILED_TEXT_RULES:
        if tier == TIER_ROUTINE and pattern.search(haystack):
            return TIER_ROUTINE, label
    return DEFAULT_TIER, _FALLBACK_LABEL


# ---- The arguments of the tool call being asked about (this thread only; used for tiering, never sent) -------------
_ASK_ARGS: contextvars.ContextVar = contextvars.ContextVar("hermes_ask_args", default=None)


def bind_ask_args(tool_name: str, args: Any):
    return _ASK_ARGS.set((str(tool_name or ""), args if isinstance(args, dict) else None))


def reset_ask_args(token) -> None:
    try:
        _ASK_ARGS.reset(token)
    except Exception:
        pass


def current_ask_args():
    return _ASK_ARGS.get()


# ---- Routing -------------------------------------------------------------------------------------------------------

def targets_for(tier: str, cfg, *, origin_platform: str = "", origin_chat_id: str = "") -> list[tuple[str, str]]:
    """``(platform, id)`` destinations: Telegram always; SMS only for the high tier. The chat the ask was already shown
    in is skipped. ``cfg`` is a :class:`agent.guard_attestation.RemoteAskConfig` or None (nothing is sent)."""
    if cfg is None:
        return []
    out: list[tuple[str, str]] = [("telegram", cid) for cid in cfg.telegram_chat_ids]
    if tier != TIER_ROUTINE:  # high, and any unrecognised tier value
        out += [("sms", number) for number in cfg.sms_numbers]
    return [(p, i) for p, i in out if not (p == origin_platform and i == origin_chat_id)]


# ---- Message text (redaction) --------------------------------------------------------------------------------------

def sms_text(approval_id: str, label: str, *, answerable: bool) -> str:
    tail = f"Reply APPROVE {approval_id} or DENY {approval_id}." if answerable else "Answer it at the terminal."
    return f"Hermes needs approval: {label}. ID {approval_id}. {tail}"


def telegram_text(approval_id: str, tier: str, label: str, *, answerable: bool) -> str:
    """Fixed wording only: the tier, a fixed category label and the id. The ask's free-text reason, command, arguments,
    paths and URLs are never included; the full detail is on the terminal or gateway prompt."""
    tail = f"Reply: approve {approval_id} / deny {approval_id}" if answerable else "Answer it at the terminal prompt."
    return f"Hermes approval needed ({tier}: {label}). ID {approval_id}. {tail}"


# ---- Pending announcements -----------------------------------------------------------------------------------------

_ID_RE = re.compile(r"^[0-9a-f]{10,16}$")
_REPLY_RE = re.compile(r"^\s*(approve|deny)\s+([0-9a-fA-F]{10,16})\s*[.!]?\s*$", re.I)
_TTL_S = 20 * 60


@dataclass
class _Announcement:
    approval_id: str
    session_key: str
    request_id: str
    channels: frozenset
    answerable: bool
    expires_at: float


_lock = threading.Lock()
_pending: dict[str, _Announcement] = {}


def _prune(now: float) -> None:
    for key in [k for k, v in _pending.items() if v.expires_at <= now]:
        _pending.pop(key, None)


def _make_id(request_id: str) -> str:
    base = re.sub(r"[^0-9a-f]", "", str(request_id or "").lower())
    if len(base) < 10:
        import uuid
        base = uuid.uuid4().hex
    for n in range(10, 17):
        candidate = base[:n]
        existing = _pending.get(candidate)
        if existing is None or existing.request_id == request_id:
            return candidate
    return base[:16]


def send_via_hermes(platform: str, chat_id: str, text: str) -> bool:
    """Send through the channel Hermes already has configured (no credentials are added or read here)."""
    try:
        from tools.send_message_tool import send_message_tool
        result = json.loads(send_message_tool({"action": "send", "target": f"{platform}:{chat_id}", "message": text}))
        return bool(isinstance(result, dict) and result.get("success") and not result.get("error"))
    except Exception:
        logger.warning("approval announcement to %s failed", platform)  # never log the id or the text
        return False


def announce(rule_key: str, reason: str, *, session_key: str = "", request_id: str = "",
             answerable: bool = False, origin_platform: str = "", origin_chat_id: str = "",
             tool_args: Any = None, cfg=None, sender: Optional[Callable[[str, str, str], bool]] = None, now: Optional[float] = None) -> dict[str, Any]:
    """Send the announcements for one ask and remember who may answer it. Never raises. Returns
    ``{"id", "tier", "sent": [platform, ...]}``; nothing is sent (and nothing becomes answerable) without a valid
    ``approvals.remote_ask`` config."""
    try:
        if cfg is None:
            from agent.guard_attestation import load_remote_ask_config
            cfg = load_remote_ask_config()
        tier, label = classify(rule_key, reason, tool_args=tool_args, own_emails=getattr(cfg, "own_emails", ()))
        targets = targets_for(tier, cfg, origin_platform=origin_platform, origin_chat_id=origin_chat_id)
        stamp = time.time() if now is None else now
        with _lock:
            _prune(stamp)
            approval_id = _make_id(request_id)
            if not targets:
                return {"id": approval_id, "tier": tier, "sent": []}
            channels = {p for p, _ in targets}
            # The chat the ask already appeared in can answer it too (through /approve there); registered only
            # when the ask is answerable by id.
            if answerable and origin_platform in ("telegram", "sms"):
                channels.add(origin_platform)
            if answerable and request_id and session_key:
                _pending[approval_id] = _Announcement(approval_id, session_key, request_id, frozenset(channels), True, stamp + _TTL_S)
        send = sender or send_via_hermes
        sent: list[str] = []
        for platform, destination in targets:
            text = (sms_text(approval_id, label, answerable=answerable) if platform == "sms"
                    else telegram_text(approval_id, tier, label, answerable=answerable))
            try:
                if send(platform, destination, text):
                    sent.append(platform)
            except Exception:
                logger.warning("approval announcement to %s failed", platform)
        return {"id": approval_id, "tier": tier, "sent": sent}
    except Exception:
        logger.debug("approval announcement skipped", exc_info=True)
        return {"id": "", "tier": DEFAULT_TIER, "sent": []}


def announce_in_background(*args: Any, **kwargs: Any) -> None:
    """Fire-and-forget :func:`announce` so a slow channel never delays the prompt. The worker keeps the caller's
    contextvars, so a secondary profile's ask reads that profile's ``remote_ask`` config and adapters."""
    from agent.memory_provider import spawn_context_thread
    spawn_context_thread(announce, name="approval-announce", args=args, kwargs=kwargs).start()


def forget(request_id: str) -> None:
    with _lock:
        for key in [k for k, v in _pending.items() if v.request_id == request_id]:
            _pending.pop(key, None)


def _default_resolver(session_key: str, choice: str, request_id: str) -> int:
    from tools.approval import resolve_gateway_approval_card
    return resolve_gateway_approval_card(session_key, choice, request_id)


def handle_remote_reply(text: str, *, platform: str, chat_id: str, user_id: str = "", chat_type: str = "dm",
                        cfg=None, resolver: Optional[Callable[[str, str, str], int]] = None,
                        now: Optional[float] = None) -> Optional[str]:
    """Resolve ``approve <id>`` / ``deny <id>`` from an allowlisted private chat or number.

    Returns the confirmation text when the reply was accepted, and None for everything else (not an approval reply,
    wrong sender, wrong chat type, unknown, expired or not-announced-here id): the caller then treats it as an
    ordinary message and nothing is resolved. Only ``once`` can be granted from here."""
    match = _REPLY_RE.match(text or "")
    if not match:
        return None
    try:
        if cfg is None:
            from agent.guard_attestation import load_remote_ask_config
            cfg = load_remote_ask_config()
        platform = str(platform or "").strip().lower()
        if cfg is None or platform not in ("telegram", "sms") or str(chat_type or "").strip().lower() not in ("dm", "private"):
            return None
        allowed = cfg.telegram_chat_ids if platform == "telegram" else cfg.sms_numbers
        chat_id, user_id = str(chat_id or ""), str(user_id or "")
        if chat_id not in allowed or (user_id and user_id not in allowed):
            return None
        verb, approval_id = match.group(1).lower(), match.group(2).lower()
        if not _ID_RE.match(approval_id):
            return None
        stamp = time.time() if now is None else now
        with _lock:
            _prune(stamp)
            entry = _pending.get(approval_id)
            if entry is None or not entry.answerable or platform not in entry.channels:
                return None
        resolved = (resolver or _default_resolver)(entry.session_key, "once" if verb == "approve" else "deny", entry.request_id)
        if not resolved:
            return None
        forget(entry.request_id)
        return f"Approved {approval_id} (once)." if verb == "approve" else f"Denied {approval_id}."
    except Exception:
        logger.debug("remote approval reply ignored", exc_info=True)
        return None
