"""Telegram owner-approval intake on the shared ai-rules signed record (JOSA-1126).

Builds an ai-rules ``channel_approval.ChannelEvent`` strictly from a RAW Telegram update
(never from Hermes-generated text), delegates validation and Ed25519 record signing to
``channel_approval.take_approval``, and delivers the signed record to Paperclip
(``[OWNER-APPROVAL v2] {json}``) and optionally the hub (``POST /api/approvals``).

Default off behind ``approvals.owner_intake.enabled``. No real ids, hosts, or keys live
in this module; every path and endpoint is supplied from runtime configuration.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import importlib.util
import inspect
import json
import logging
import os
import re
import shutil
import sys
import unicodedata
import uuid
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Optional

from agent.estop import is_engaged

logger = logging.getLogger(__name__)

OWNER_APPROVAL_V2_MARKER = "[OWNER-APPROVAL v2]"
_VALID_TAKEN_BY = frozenset({"hermes-local", "hermes-cloud"})
_SILENT_DECLINE_CODES = frozenset({
    "sender-not-allowlisted",
    "not-private-chat",
    "wrong-chat",
    "bot-author",
    "not-inbound",
    "unknown-channel",
    "unknown-agent",
})

HttpPostFn = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]
SinkFn = Callable[[dict[str, Any]], None]

_IMPORT_LOCK = threading.RLock()
_CONFIG_CACHE_LOCK = threading.RLock()
_RECORDS_LOCK = threading.RLock()   # a yes being signed and a "no" taking it back never overlap
_CONFIG_CACHE: dict[str, tuple[int, int, OwnerIntakeConfig]] = {}


class IntakeUnavailable(RuntimeError):
    """Configuration, ai-rules checkout, or signing key is unavailable (fail closed)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class OwnerIntakeConfig:
    """Runtime configuration for Telegram owner-approval intake (default off)."""

    enabled: bool = False
    taken_by: str = ""
    ai_rules_path: str = ""
    allowlist_path: str = ""
    signing_key_path: str = ""
    key_id: str = "k1"
    record_store_path: str = ""
    paperclip_endpoint: str = ""
    paperclip_token_env: str = ""
    hub_endpoint: str = ""
    hub_token_env: str = ""
    bot_ids: tuple[str, ...] = ()
    http_timeout_s: float = 10.0


@dataclass(frozen=True)
class PendingOwnerRequest:
    """A pending owner approval request asked in a Telegram private chat."""

    request_id: str
    channel: str
    chat_id: str
    asked_at: str
    target: str
    step: str
    question: str
    asked_by: str
    issue_id: str
    hard_line: Optional[str] = None
    ask_message_id: str = ""
    expires_at: str = ""
    action_digest: str = ""
    expected_digest: str = ""


@dataclass(frozen=True)
class IntakeOutcome:
    """Structured result of handling one Telegram update against a pending owner request."""

    status: str  # "disabled" | "accepted" | "declined" | "withdrawn" | "delivery_failed" | "unavailable"
    code: str = ""
    record: Optional[dict[str, Any]] = None
    reply_text: Optional[str] = None
    failed_sinks: dict[str, str] = field(default_factory=dict)


PENDING_TTL = dt.timedelta(hours=24)


@dataclass(frozen=True)
class PendingSelection:
    """Result of picking the pending request a message answers."""

    pending: Optional[PendingOwnerRequest] = None
    ambiguous: bool = False
    pending_count: int = 0


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class PendingRequestStore:
    """In-memory registry of pending owner requests keyed by request_id (24 h expiry)."""

    def __init__(
        self,
        *,
        clock: Optional[Callable[[], dt.datetime]] = None,
        ttl: dt.timedelta = PENDING_TTL,
    ) -> None:
        self._lock = threading.RLock()
        self._requests: dict[str, PendingOwnerRequest] = {}
        self._registered: dict[str, dt.datetime] = {}
        self._ttls: dict[str, dt.timedelta] = {}
        self._live: dict[str, Callable[[], Optional[Mapping[str, Any]]]] = {}
        self._decided: dict[str, dt.datetime] = {}
        self._approved: dict[str, PendingOwnerRequest] = {}
        self._answered: set[str] = set()   # approved requests whose waiting command was since answered in Hermes
        self._said_no: dict[str, int] = {}   # chat or request id -> id of the owner's latest "no" about it
        self._offered: dict[tuple[str, str], None] = {}
        self.fault_told = False   # he has heard that the records can't be read, and they still can't
        self._clock = clock or _utcnow
        self._ttl = ttl

    def register(
        self,
        request: PendingOwnerRequest,
        *,
        ttl: Optional[dt.timedelta] = None,
        live_action: Optional[Callable[[], Optional[Mapping[str, Any]]]] = None,
    ) -> None:
        """Register a request. ``ttl`` shortens its expiry; it never extends past the store's cap."""
        with self._lock:
            self._requests[request.request_id] = request
            self._live.pop(request.request_id, None)
            if live_action is not None:
                self._live[request.request_id] = live_action
            self._registered[request.request_id] = self._clock()
            self._ttls[request.request_id] = min(ttl, self._ttl) if ttl is not None else self._ttl

    def clear(self, request_id: str) -> Optional[PendingOwnerRequest]:
        with self._lock:
            self._registered.pop(request_id, None)
            self._ttls.pop(request_id, None)
            self._live.pop(request_id, None)
            return self._requests.pop(request_id, None)

    def decide(self, request_id: str) -> None:
        """Clear an approved request, remembering its chat for as long as its prompt could still block."""
        with self._lock:
            req = self._requests.get(request_id)
            if req is not None:
                until = self._registered[request_id] + self._ttls.get(request_id, self._ttl)
                self._decided[req.chat_id] = max(until, self._decided.get(req.chat_id, until))
                self._approved[request_id] = req
                while len(self._approved) > 200:   # records last an hour at most; keep the newest
                    self._approved.pop(next(iter(self._approved)))
            self.clear(request_id)

    def settle(self, request_id: str, *, answered: bool) -> None:
        """The wait in Hermes ended. ``answered``: by a button or a command, so what was asked may have run."""
        with self._lock:
            self.clear(request_id)
            if answered and request_id in self._approved:
                self._answered.add(request_id)

    def was_answered(self, request_id: str) -> bool:
        with self._lock:
            return request_id in self._answered

    def known_requests(self, chat_id: str) -> dict[str, PendingOwnerRequest]:
        """This chat's waiting and recently approved requests: what a "no" can be about."""
        with self._lock:
            self._prune_locked()
            return {r: q for r, q in {**self._approved, **self._requests}.items() if q.chat_id == chat_id}

    def note_no(self, message_id: str, *about: str) -> None:
        """Remember a "no" about a chat or requests, so a yes he sent before it no longer counts."""
        with self._lock:
            for key in about:
                self._said_no[key] = max(int(message_id), self._said_no.get(key, 0))

    def no_after(self, message_id: str, *about: str) -> bool:
        """True when this message is, or was sent before, a "no" about the same thing (Telegram ids only go up)."""
        with self._lock:
            return any(int(message_id or 0) <= self._said_no.get(key, -1) for key in about)

    def first_offer(self, chat_id: str, message_id: str) -> bool:
        """False when this message was already dealt with: a busy chat offers it more than once."""
        with self._lock:
            if (chat_id, message_id) in self._offered:
                return False
            self._offered[(chat_id, message_id)] = None
            while len(self._offered) > 200:
                self._offered.pop(next(iter(self._offered)))
            return True

    def recently_decided(self, chat_id: str) -> bool:
        with self._lock:
            until = self._decided.get(chat_id)
            return until is not None and self._clock() < until

    def current_action(self, request_id: str) -> Optional[Mapping[str, Any]]:
        """The action really waiting now, read from its own source; ``None`` when unknown or gone."""
        with self._lock:
            provider = self._live.get(request_id)
        return provider() if provider is not None else None

    def set_ask_message_id(self, request_id: str, ask_message_id: str) -> bool:
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                return False
            self._requests[request_id] = dataclasses.replace(req, ask_message_id=str(ask_message_id))
            return True

    def _prune_locked(self) -> None:
        now = self._clock()
        for rid in [r for r, t in self._registered.items() if t + self._ttls.get(r, self._ttl) <= now]:
            self._registered.pop(rid, None)
            self._ttls.pop(rid, None)
            self._live.pop(rid, None)
            self._requests.pop(rid, None)

    def select_for_chat(
        self,
        channel: str,
        chat_id: str,
        *,
        reply_to_message_id: str = "",
    ) -> PendingSelection:
        """Pick the request a message answers. A reply matching one request selects it; with a
        single pending request it is selected; with several and no matching reply it is ambiguous."""
        chat_str = str(chat_id or "")
        reply_str = str(reply_to_message_id or "")
        with self._lock:
            self._prune_locked()
            matches = [
                req
                for req in self._requests.values()
                if req.channel == channel and req.chat_id == chat_str
            ]
        if not matches:
            return PendingSelection()
        if reply_str:
            for req in matches:
                if (req.ask_message_id and req.ask_message_id == reply_str) or req.request_id == reply_str:
                    return PendingSelection(pending=req, pending_count=len(matches))
        if len(matches) == 1:
            return PendingSelection(pending=matches[0], pending_count=1)
        return PendingSelection(ambiguous=True, pending_count=len(matches))

    def get_for_chat(
        self,
        channel: str,
        chat_id: str,
        *,
        reply_to_message_id: str = "",
    ) -> Optional[PendingOwnerRequest]:
        """The request a message answers, or None (none pending, or ambiguous)."""
        return self.select_for_chat(
            channel, chat_id, reply_to_message_id=reply_to_message_id
        ).pending

    def list_pending(self) -> list[PendingOwnerRequest]:
        with self._lock:
            self._prune_locked()
            return list(self._requests.values())


_DEFAULT_PENDING_STORE = PendingRequestStore()


def get_default_pending_store() -> PendingRequestStore:
    return _DEFAULT_PENDING_STORE


def register_pending_request(request: PendingOwnerRequest) -> None:
    _DEFAULT_PENDING_STORE.register(request)


def clear_pending_request(request_id: str) -> Optional[PendingOwnerRequest]:
    return _DEFAULT_PENDING_STORE.clear(request_id)


def settle_pending_request(request_id: str, *, answered: bool = False) -> None:
    _DEFAULT_PENDING_STORE.settle(request_id, answered=answered)


def set_pending_ask_message_id(
    request_id: str, ask_message_id: str, *, store: Optional[PendingRequestStore] = None
) -> bool:
    """Record the Telegram message_id of the sent prompt so a reply-to can select this request."""
    return (store or _DEFAULT_PENDING_STORE).set_ask_message_id(request_id, ask_message_id)


def compute_action_digest(
    *,
    channel: str,
    chat_id: str,
    target: str,
    step: str,
    question: str,
    hard_line: Optional[str] = None,
    command: str = "",
) -> str:
    """Compute a deterministic SHA-256 digest binding a pending request to its exact action."""
    payload = {
        "channel": str(channel or ""),
        "chat_id": str(chat_id or ""),
        "command": str(command or ""),
        "hard_line": str(hard_line or ""),
        "question": str(question or ""),
        "step": str(step or ""),
        "target": str(target or ""),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def command_step(command: str) -> str:
    """The step name for one exact command: ``cmd:<sha256>``, as agent-estate's approval reader makes it."""
    return "cmd:" + hashlib.sha256(str(command or "").replace("\r\n", "\n").encode("utf-8")).hexdigest()


def register_from_approval_prompt(
    *,
    config: OwnerIntakeConfig,
    platform: str,
    chat_type: str,
    chat_id: str,
    question: str,
    target: str,
    step: str,
    risk: str = "low",
    hard_line: str = "",
    issue_id: str = "",
    asked_by: str = "",
    ask_message_id: str = "",
    ttl_s: Optional[float] = None,
    command: str = "",
    store: Optional[PendingRequestStore] = None,
    now: Optional[dt.datetime] = None,
    live_action: Optional[Callable[[], Optional[Mapping[str, Any]]]] = None,
) -> Optional[str]:
    """Register a pending owner request when Hermes asks for approval in a Telegram private chat.

    The single hook for the approval prompt send path (see ``gateway/run_turn_runner.py``
    ``_render_approval_sync``); call it only after the prompt send is confirmed. No-op unless the flag
    is on, the platform is Telegram, the chat is a private one, and ``issue_id``, ``target`` and ``step`` are set
    (a signed yes for a placeholder would match nothing). ``ttl_s`` caps
    the expiry (never beyond 24 h). Returns the new ``request_id`` or ``None``. Never raises.
    """
    try:
        if not config.enabled or str(platform).lower() != "telegram":
            return None
        if not all(str(part or "").strip() for part in (issue_id, target, step)):
            return None
        if str(chat_type).lower() not in ("dm", "private") or not str(chat_id or "").strip():
            return None
        eff_target = str(target)
        eff_step = str(step)
        eff_question = str(question or "")
        eff_hard_line = str(hard_line or "") or ("hard-line" if str(risk) == "hard_line" else None)
        digest = compute_action_digest(
            channel="telegram",
            chat_id=str(chat_id),
            target=eff_target,
            step=eff_step,
            question=eff_question,
            hard_line=eff_hard_line,
            command=command,
        )
        request = PendingOwnerRequest(
            request_id="req-" + uuid.uuid4().hex[:16],
            channel="telegram",
            chat_id=str(chat_id),
            asked_at=(now or _utcnow()).isoformat(),
            target=eff_target,
            step=eff_step,
            question=eff_question,
            asked_by=asked_by or config.taken_by or "hermes-local",
            issue_id=str(issue_id or ""),
            hard_line=eff_hard_line,
            ask_message_id=str(ask_message_id or ""),
            action_digest=digest,
            expected_digest="",
        )
        ttl = dt.timedelta(seconds=ttl_s) if ttl_s is not None and ttl_s > 0 else None
        (store or _DEFAULT_PENDING_STORE).register(request, ttl=ttl, live_action=live_action)
        return request.request_id
    except Exception as exc:
        logger.warning("Owner approval pending registration failed (err=%s)", type(exc).__name__)
        return None


_YES_NO_RE = re.compile(
    r"^\s*(?:(?:i\s+)?approve[ds]?|yes|yeah|yep|yup|y|ok|okay|sure|go ahead|do it|confirm|confirmed|"
    r"please\s+(?:merge|approve|go ahead|proceed|do)|"
    r"no|nope|nah|n|deny|denied|reject|cancel|stop|don't|dont|do not)\b",
    re.IGNORECASE,
)
_BARE_AFFIRMATIVE_RE = re.compile(r"^\s*(?:yes|yep|yeah|y|ok|okay|sure)[.!]?\s*$", re.IGNORECASE)
_PR_NUM_RE = re.compile(r"\bpr[\s#-]*(\d+)\b", re.IGNORECASE)
# Fail-closed PR reference parsing (mirrors ai-rules channel_approval.py): anything PR-, repo- or link-shaped
# is either parsed exactly and compared with req.target, or makes the reply ambiguous (refused).
_LINK_RE = re.compile(r"""(?:[a-z][a-z0-9+.-]*://|www\.|(?<![\w.-])[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}/)[^\s<>()\[\]{}"'`|,]*""", re.IGNORECASE)
_PR_URL_RE = re.compile(
    r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/(?:pull|issues)/(\d+)"
    r"(?:[/?#][A-Za-z0-9._/?#=&+-]*)?",
    re.IGNORECASE,
)
_REPO_PR_RE = re.compile(r"(?<![A-Za-z0-9._/#-])(?:([A-Za-z0-9._-]+)/)?([A-Za-z0-9._-]+)#(\d+)(?![A-Za-z0-9_])", re.IGNORECASE)
_PR_WORD = r"(?:prs?|pull[\s-]*requests?|pulls?|issues?)"
_KEYWORD_PR_RE = re.compile(
    rf"(?:\b{_PR_WORD}(?![A-Za-z])[\s#:.-]*(?:(?:number|num|no\.?)[\s#]*)?|#)\d+(?![A-Za-z0-9_])"
    r"(?:\s*(?:,|/|&|\+|\band\b|\bor\b)\s*#?\d+(?![A-Za-z0-9_]))*",
    re.IGNORECASE,
)
_SLASH_RE = re.compile(r"(?<![A-Za-z0-9._/-])[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+")
_REPO_NAME_BEFORE_RE = re.compile(rf"(?<![A-Za-z0-9._/-])([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+)[\s:]+(?=#\d|{_PR_WORD}(?![A-Za-z]))", re.IGNORECASE)
_VAGUE_PR_RE = re.compile(
    rf"\b(?:other|another|different|next|previous|second)\s+{_PR_WORD}\b|\b{_PR_WORD}\s+(?:number\s+)?"
    r"(?:zero|one\b(?!\s+(?:is|now))|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\w+teen|"
    r"twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred)\b",
    re.IGNORECASE,
)
_NAME_FILLER = frozenset(
    "please confirm confirmed this that these those want wants should would could with from your have "
    "will okay sure approve approved approval about into them then than there here what which when ahead proceed "
    "just also make need needs like right today thanks thank yes yeah agree agreed fine good great allow allowed "
    "you are were been being does done doing able going happy request requested action step".split()
)


def _match_words(text: str) -> set[str]:
    base = {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) >= 4 and w not in _NAME_FILLER}
    return base | {f"pr{m.group(1)}" for m in _PR_NUM_RE.finditer(text or "")}


def _clean_ref_text(text: str) -> str:
    """Compatibility forms folded; invisible characters and markdown escapes/emphasis removed."""
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    return re.sub(r"\\(?=[#/_*.-])|\*+|~~|`", "", t)


def _pr_refs(text: str) -> tuple[list[tuple[Optional[str], Optional[str], int]], str, bool]:
    """(references as (owner, repo, number), the text left once they are cut out, ambiguous)."""
    refs: list[tuple[Optional[str], Optional[str], int]] = []
    ambiguous = False

    def link(m: re.Match[str]) -> str:
        nonlocal ambiguous
        url = _PR_URL_RE.fullmatch(m.group(0).rstrip(".;:!?_"))
        if url:
            refs.append((url.group(1).lower(), url.group(2).lower(), int(url.group(3))))
        else:
            ambiguous = True
        return " "

    def qualified(m: re.Match[str]) -> str:
        owner, repo = m.group(1), m.group(2).lower()
        if owner is None and re.fullmatch(_PR_WORD, repo):
            return m.group(0)
        refs.append((owner.lower() if owner else None, repo, int(m.group(3))))
        return " "

    def numbered(m: re.Match[str]) -> str:
        refs.extend((None, None, int(n)) for n in re.findall(r"\d+", m.group(0)))
        return " "

    rest = _LINK_RE.sub(link, _clean_ref_text(text))
    rest = _REPO_PR_RE.sub(qualified, rest)
    ambiguous = ambiguous or bool(_VAGUE_PR_RE.search(rest))
    rest = _KEYWORD_PR_RE.sub(numbered, rest)
    ambiguous = ambiguous or bool(re.search(rf"(?:\b{_PR_WORD}(?![A-Za-z])[\s#:.-]*|#)\d", rest, re.IGNORECASE))
    return refs, rest, ambiguous


def _says_every_pr(text: str, target: str) -> bool:
    """The reply names every PR in the target. With #12 in two repositories a bare "#12" names neither."""
    refs, left, unclear = _pr_refs(target)
    if unclear or re.sub(r"\band\b|[\W_]", "", left, flags=re.IGNORECASE):
        return False   # "PRs 12-14", "PR 12 and staging-db": more than its PR numbers, so only the exact target will do
    known, covered = set(refs), set()
    for owner, repo, num in _pr_refs(text)[0]:
        hits = [k for k in known if k[2] == num and repo in (None, k[1]) and owner in (None, k[0])]
        if len(hits) == 1:
            covered.update(hits)
    return bool(known) and covered == known


def _explicit_target_conflict(text: Any, req: PendingOwnerRequest) -> bool:
    if not isinstance(text, str):
        return False
    said, rest, ambiguous = _pr_refs(text)
    if ambiguous:
        return True
    known = _pr_refs(req.target)[0]
    for s_owner, s_repo, s_num in said:
        if not any(
            s_num == k_num
            and (s_repo is None or s_repo == k_repo)
            and (s_owner is None or s_owner == k_owner)
            for k_owner, k_repo, k_num in known
        ):
            return True
    if not said and not known:
        return False
    repos = {f"{o}/{r}" for o, r, _ in known if o and r}
    if any(m.group(0).rstrip(".").lower() not in repos for m in _SLASH_RE.finditer(rest)):
        return True
    names = {r for _, r, _ in known if r}
    if any(m.group(1).lower() not in names for m in _REPO_NAME_BEFORE_RE.finditer(_clean_ref_text(text))):
        return True
    allowed = {k_num for _, _, k_num in known}
    allowed.update(int(n) for n in re.findall(r"\d+", getattr(req, "step", "") or ""))
    return bool(known) and any(int(n) not in allowed for n in re.findall(r"\d+", rest))


# Placeholders and bare verbs that any request could carry: naming one identifies nothing.
_GENERIC_NAMES = frozenset({
    "hermes-exec", "exec-approval", "exec", "approval", "action", "step", "run", "merge", "deploy",
    "send", "delete", "push", "release", "publish",
})
_GENERIC_STEP_NAMES = frozenset({"hermes-exec", "exec-approval", "exec", "approval", "action", "step", "run"})
_PLACEHOLDER_STEP_TOKENS = frozenset({"hermes", "exec", "approval", "action", "step", "run"})


def _names_operation(text: Any, req: PendingOwnerRequest) -> bool:
    """True only when typed words explicitly name the requested operation outside the target text."""
    if not isinstance(text, str):
        return False
    step_raw = (getattr(req, "step", "") or "").strip().lower()
    step_tokens = re.findall(r"[a-z0-9]+", step_raw)
    if (
        not step_tokens
        or "-".join(step_tokens) in _GENERIC_STEP_NAMES
        or all(tok in _PLACEHOLDER_STEP_TOKENS for tok in step_tokens)
    ):
        return False
    # Remove matched PR/URL refs and all occurrences of the contiguous target phrase so a target
    # name like "prod-delete-db" (even repeated) cannot satisfy step="delete" by itself.
    cleaned_text = _pr_refs(text)[1]
    said = " " + " ".join(re.findall(r"[a-z0-9]+", cleaned_text.lower())) + " "
    target_parts = re.findall(r"[a-z0-9]+", (getattr(req, "target", "") or "").lower())
    if target_parts:
        phrase = f" {' '.join(target_parts)} "
        while phrase in said:
            said = said.replace(phrase, " ")
    said_tokens = set(said.split())
    return all(tok in said_tokens for tok in step_tokens)


# Owner replies are read allow-shaped: these only ever decline more than the shared ai-rules check.
_NO_ASK_AGAIN_RE = re.compile(r"\b(?:no need to|don['\u2019]?t need to) ask(?: me)? again\b", re.IGNORECASE)
_DOUBT_RE = re.compile(
    r"\b(?:if|once|when|whenever|unless|assuming|provided|pending|after|until|before|but|instead|actually|except"
    r"|however|though|only|keep|not|no|nope|nah|dont|wont|cant|never|stop|wait|hold|cancel|later|maybe|unsure|undo)\b"
    r"|n['\u2019]t\b|\b(?:other|another|different)\s+(?:repo(?:sitory)?|branch|one|service|server)\b",
    re.IGNORECASE,
)
_QUOTED_RE = re.compile(
    r"^\s*[>'\u2018]|[\"\u201c\u201d]|\b(?:josh|he|she|they|owner|agent|user)\s+(?:said|wrote|replied|approved|quoted)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_STEPS = frozenset({"delete", "drop", "destroy", "wipe", "purge", "remove", "truncate", "erase"})
_STRICT_FILLER = frozenset(
    "yes yeah yep yup y ok okay sure i approve approved confirm confirmed go ahead do it please proceed "
    "the a an this that for to of now thanks".split()
)


def _exact_target_re(target: str) -> re.Pattern[str]:
    """The whole target as typed: never a piece of a longer name such as ``prod-db-backup``."""
    body = r"\s+".join(re.escape(part) for part in target.split())
    # Delimited only by space or ordinary punctuation, so U+2011 and other look-alike joiners never split a name.
    return re.compile(rf"""(?<![^\s(\[<`'",:;!]){body}(?![./:]\w)(?![^\s,.!?:;)\]>`'"])""", re.IGNORECASE)


def _has_doubt(text: str, target: str) -> bool:
    """A question, quote, negation, contrast or condition anywhere outside links and the target itself."""
    rest = _LINK_RE.sub(" ", text or "")
    if target.strip():
        rest = _exact_target_re(target).sub(" ", rest)
    rest = _NO_ASK_AGAIN_RE.sub(" ", rest)
    return "?" in rest or bool(_QUOTED_RE.search(rest) or _DOUBT_RE.search(rest))


# A named person: a titled name ("Dr Smith") or an email address.
_TITLES = {"dr": "dr", "doctor": "dr", "prof": "prof", "professor": "prof", "mr": "mr", "mrs": "mrs", "ms": "ms",
           "mx": "mx", "miss": "miss"}
_RECIPIENT_RE = re.compile(r"\b(doctor|professor|dr|prof|mrs|mr|ms|mx|miss)\.?\s+([a-z][a-z'-]*)", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _recipients(text: str) -> set[str]:
    t = _clean_ref_text(text).lower()
    out = {f"{_TITLES[m.group(1)]} {m.group(2)}" for m in _RECIPIENT_RE.finditer(t)}
    return out | {m.group(0).rstrip(".") for m in _EMAIL_RE.finditer(t)}


def _recipient_conflict(text: Any, req: PendingOwnerRequest) -> bool:
    """True when the reply names a person anywhere but inside the exact target ("Dr Jones letter").

    Even the name in the question doesn't count: the asker wrote it, and it may be a sender or a subject rather
    than who it goes to. The owner is asked again. A command is already held to its own words."""
    if not isinstance(text, str):
        return False
    if _is_command(req):
        return bool(_recipients(text) - _recipients(f"{req.question or ''} {req.target or ''}"))
    target = (req.target or "").strip()
    rest = _exact_target_re(target).sub(" ", text) if target else text
    return bool(_recipients(rest))


_SENDS_RE = re.compile(r"\b(?:to|for|with|cc|bcc|from|via)\b", re.IGNORECASE)


def _says_where_it_goes(rest: str, req: PendingOwnerRequest) -> bool:
    """Words around the target that make it a destination: "send letter to <target>", "send <target> the letter".
    ``rest`` is the reply with each exact target replaced by a NUL."""
    step = re.findall(r"[a-z0-9]+", (req.step or "").lower())
    # "to" belongs to the step only when the whole step is typed in one piece ("send letter to GP").
    whole = r"(?<![\w-])" + r"[\s_-]+".join(step) + r"(?![\w-])"
    if _SENDS_RE.search(re.sub(whole, " ", rest, flags=re.IGNORECASE) if step else rest):
        return True
    return bool(set(step) & set(re.findall(r"[a-z0-9]+", rest.rpartition("\0")[2]))) if "\0" in rest else False


def _is_plain_approval(text: str, req: PendingOwnerRequest, *, require_target: bool = False) -> bool:
    """Affirmation, operation and exact target, with nothing else of substance (every step)."""
    rest = re.sub(r"\bthank you\b(?=[\s,.!]*$)", " ", _NO_ASK_AGAIN_RE.sub(" ", text or "").lower())
    target = (req.target or "").strip()
    named = bool(target) and bool(_exact_target_re(target).search(rest))
    if named:
        if _says_where_it_goes(_exact_target_re(target).sub(" \0 ", rest), req):
            return False
        rest = _exact_target_re(target).sub(" ", rest)
    if _says_every_pr(rest, target):
        named, rest = True, re.sub(r"<\s*>|\(\s*\)", " ", _pr_refs(rest)[1])
    if require_target and not named:
        return False
    # The question's own words are allowed only when repeated whole and in order.
    asked = re.findall(r"[a-z0-9]+", _exact_target_re(target).sub(" ", (req.question or "").lower()))
    if len(asked) >= 2:
        rest = re.sub(r"(?<![\w-])" + r"\s+".join(asked) + r"(?![\w-])", " ", rest)
    step = re.findall(r"[a-z0-9]+", (req.step or "").lower())
    if _recipient_conflict(text, req):
        return False
    words = [w.strip(",.!:;") for w in rest.split()]
    return all(not w or w in _STRICT_FILLER or w in step or w == (req.step or "").lower() for w in words)


# Deletes that can't be undone, whether or not the asker marked them as a hard line.
# ``rm`` with a flag anywhere after it, so ``rm /srv/old -rf`` counts and the option in ``docker run --rm -it`` doesn't.
_DELETES_RE = re.compile(r"(?<![\w-])rm\s(?:[^;&|\n]*\s)?-|\b(?:shred|wipefs|mkfs|remove-item)\b", re.IGNORECASE)
# Words that add nothing to a yes to a command. Every other word he types must be the command's own.
_PLAIN_WORDS = (_STRICT_FILLER | {"thanks", "run", "command"}) - {"for", "to", "of", "now"}
_SAYS_YES_RE = re.compile(r"\W*(?:(?:i\s+)?approved?|yes|yep|yeah|y|ok|okay|sure|go ahead|do it|proceed|confirm(?:ed)?)\b", re.IGNORECASE)
# Counts as a plain yes to an ordinary command only; a hard line still needs the command's own words.
_RUN_IT_RE = re.compile(r"\W*(?:please\s+)?run\s+(?:it|this|that)\b", re.IGNORECASE)
_EDGE = ",.:;!`'\"()"
_SIMPLE_WORD_RE = re.compile(r"[\w@%+=,./:-]*[\w@%+=/-]")
_SMART = str.maketrans({"\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'", "\u2014": "--", "\u2013": "-"})


def _tidy(text: str) -> str:
    """One space between words, and the quotes and dashes a phone types put back to plain ones."""
    return " ".join(str(text or "").translate(_SMART).split())


def _tokens(text: str) -> list[str]:
    """Whole words: ``photos-old`` is one word, so it never matches ``photos-new``. Names and paths keep their capitals."""
    return [w.lower() if w.isalpha() else w for w in (raw.strip(_EDGE) for raw in _tidy(text).split()) if w]


def _is_command(req: Any) -> bool:
    return str(req.step or "").startswith("cmd:")


def _command_of(req: Any) -> str:
    return (req.question or "").partition(": ")[2]


def _names_exact_command(text: Any, req: Any) -> bool:
    """A yes that says the whole command, or every word of it after the program's name, in order, and nothing else.

    A yes to one part must never be signed for the rest. A command that is more than plain words (chained, quoted, with
    wildcards, on several lines) can't be named in passing: only the whole command, typed out, will do.
    """
    if not isinstance(text, str) or not _SAYS_YES_RE.match(text) or re.match(r"\s*[>\"'\u2018\u201c]", text):
        return False
    plain = _PLAIN_WORDS | {req.target, req.target.lower()}   # naming the task is fine, but it doesn't name the command
    said, command = _tidy(text), _tidy(_command_of(req))
    at = said.find(command) if command else -1
    while at >= 0:
        before, after = said[:at], said[at + len(command):]
        # The command has to end where he stops: ``rm -f main.go`` is not ``rm -f main`` and a full stop.
        if (_tokens(before) and re.search(r"[\s,:][`'\"(]*$", before) and re.match(r"[,.:;!`'\")]*(?:\s|$)", after)
                and all(w in plain for w in _tokens(before) + _tokens(after))):
            return True
        at = said.find(command, at + 1)
    words = _command_of(req).split()
    if "\n" in _command_of(req).strip() or not all(_SIMPLE_WORD_RE.fullmatch(w) for w in words):
        return False
    must = _tokens(" ".join(words[1:]))
    named = [w for w in _tokens(text) if w not in plain and w != "and"]
    return len(must) >= 2 and named in (must, _tokens(" ".join(words)))


def _command_problem(text: str, req: Any, hard: bool) -> Optional[tuple[str, str]]:
    """Why this reply is not a yes to this exact command, as (code, detail); ``None`` when it is."""
    if _names_exact_command(text, req):
        return None
    said = _tokens(text)
    known = _PLAIN_WORDS | {req.target, req.target.lower(), *_tokens(_command_of(req))}
    if any(re.search(r"\w[-_/.:]+\w", w) and w not in known for w in said) or _explicit_target_conflict(text, req):
        return "target-mismatch", "he names something this ask doesn't"
    if hard:
        return "hard-line-needs-explicit-words", "a hard line must name the command"
    if not (_SAYS_YES_RE.match(text) or _RUN_IT_RE.match(text)) or _has_doubt(text, req.target) or not set(said) <= _PLAIN_WORDS | {"thank", "you", req.target, req.target.lower()}:
        return "not-affirmative", "only a plain yes, or the command itself, may be said"
    return None


def _names_request(text: Any, req: PendingOwnerRequest, *, allow_step_only: bool = True) -> bool:
    """True only when the words identify this request: its PR number(s), its whole non-generic target,
    or (one request waiting, not a hard line) its specific step. Hard lines also require the requested
    operation outside the target text. Question words never identify. A command is named only by its own words."""
    if _is_command(req):
        return _names_exact_command(text, req)
    if not isinstance(text, str) or _explicit_target_conflict(text, req) or not _is_plain_approval(text, req):
        return False
    if req.hard_line and not _names_operation(text, req):
        return False
    if _says_every_pr(text, req.target or ""):
        return True
    target = (req.target or "").strip()
    if target and target.lower() not in _GENERIC_NAMES and _exact_target_re(target).search(text):
        return True
    said = " " + " ".join(re.findall(r"[a-z0-9]+", text.lower())) + " "
    wholes = []
    if allow_step_only and not req.hard_line:
        wholes.append(req.step)
    for whole in wholes:
        parts = re.findall(r"[a-z0-9]+", (whole or "").lower())
        if parts and str(whole).strip().lower() not in _GENERIC_NAMES and f" {' '.join(parts)} " in said:
            return True
    return False


def _is_bare_affirmative(text: Any) -> bool:
    return isinstance(text, str) and bool(_BARE_AFFIRMATIVE_RE.match(text))


# A yes sent without Reply (josh, 31 Dec 2026). Same words and limits as edge-platform's src/notaryRules.ts. "ok" and "sure" are left
# out: he also types them just to say he has read something.
PLAIN_YES_WINDOW = dt.timedelta(minutes=10)
_ONLY_YES_RE = re.compile(
    r"(?:please )?(?:yes|yeah|yep|yup|approved?|i approve|yes i approve|yes approved?|(?:yes )?go ahead)(?: (?:please|thanks|thank you))*")
# Asks he must answer by Reply even when they are no hard line: anything that may remove, overwrite, send or push.
_REPLY_ONLY_RE = re.compile(
    r"\b(?:delet|remov|wip(?:e|es|ed|ing)\b|eras|destroy|drop|purg|truncat|reset|overwrit|replac|uninstall|format|clear|clean|prune|kill"
    r"|discard|rm\b|send|sent|forward|repl(?:y|ies)\b|e ?mail|mail|publish|share|push|force"
    r"|(?:rmdir|rd|del|ri|unlink|shred|wipefs|dd|tee|mv|checkout|restore|branch|curl|wget|scp|sftp|rsync|ssh)\b|mkfs|revok)")


def _answers_only_ask(raw_update: Any, sel: PendingSelection) -> bool:
    """He typed nothing but a yes, right after the only waiting ask, within 10 minutes of it. Who he is, where he wrote it and whether
    the ask is a hard line are checked with every other yes."""
    msg, _ = _unwrap_raw_telegram_message(raw_update)
    text, req = _get_field(msg, "text"), sel.pending
    if req is None or sel.ambiguous or sel.pending_count != 1 or req.hard_line or _present(_get_field(msg, "reply_to_message")):
        return False
    if not isinstance(text, str) or len(text) > 60 or not re.fullmatch(r"[A-Za-z ,.!]+", text.strip()):
        return False
    if not _ONLY_YES_RE.fullmatch(" ".join(re.findall(r"[a-z]+", text.lower()))):
        return False
    # Telegram numbers a private chat's messages in order, so the next number means nothing else was said after the ask.
    ask_id, message_id = str(req.ask_message_id or ""), _id_str(_get_field(msg, "message_id"))
    if not (ask_id.isdecimal() and message_id.isdecimal() and int(message_id) == int(ask_id) + 1):
        return False
    asked, sent = (dt.datetime.fromisoformat(t) if t else None for t in (req.asked_at, _date_to_iso_with_tz(_get_field(msg, "date"))))
    # Telegram gives whole seconds, so a yes in the same second as the ask can look a moment earlier.
    if not asked or not sent or not dt.timedelta(seconds=-1) <= sent - asked <= PLAIN_YES_WINDOW:
        return False
    if _is_command(req) and ("\n" in _command_of(req).strip() or not _command_of(req).split()
                             or not all(_SIMPLE_WORD_RE.fullmatch(w) for w in _command_of(req).split())):
        return False   # quotes, chains and substitutions can hide what it does
    about = " ".join((req.target or "", req.question or "", "" if _is_command(req) else req.step or ""))
    return not _DELETES_RE.search(about) and not _REPLY_ONLY_RE.search(re.sub(r"[^a-z0-9]+", " ", about.lower()))


def looks_like_yes_no(text: Any) -> bool:
    """Cheap, conservative check that a message is an affirmative or negative answer."""
    if not isinstance(text, str):
        return False
    t = text.strip()
    return bool(t) and len(t) <= 400 and bool(_YES_NO_RE.match(t))


_BARE_YES_NO_WORDS = frozenset({
    "yes", "y", "yeah", "yep", "yup", "ok", "okay", "sure", "approve", "approved", "confirm", "confirmed",
    "no", "n", "nope", "nah", "deny", "denied", "reject", "cancel", "stop", "please", "go", "ahead",
})


def is_bare_yes_no(text: Any) -> bool:
    """A short exact yes/no reply: one or two words, all from a small yes/no vocabulary. Only these
    are declined as ambiguous when several requests are pending; longer text goes to the agent."""
    if not isinstance(text, str):
        return False
    words = re.findall(r"[a-z']+", text.lower())
    return 1 <= len(words) <= 2 and len(text.strip()) <= 40 and all(w in _BARE_YES_NO_WORDS for w in words)


# ---------------------------------------------------------------------------
# Configuration loading (strict fail-closed, default off)
# ---------------------------------------------------------------------------


def _str_opt(mapping: Mapping[str, Any], key: str, default: str = "") -> str:
    val = mapping.get(key, default)
    return val.strip() if isinstance(val, str) else default


def _parse_intake_block(doc: Any) -> OwnerIntakeConfig:
    if not isinstance(doc, Mapping):
        return OwnerIntakeConfig()
    approvals = doc.get("approvals")
    if not isinstance(approvals, Mapping):
        return OwnerIntakeConfig()
    block = approvals.get("owner_intake")
    if not isinstance(block, Mapping):
        return OwnerIntakeConfig()
    enabled = block.get("enabled") is True
    raw_bot_ids = block.get("bot_ids")
    bot_ids: tuple[str, ...] = ()
    if isinstance(raw_bot_ids, (list, tuple)):
        bot_ids = tuple(str(i).strip() for i in raw_bot_ids if str(i).strip())
    timeout_raw = block.get("http_timeout_s", 10.0)
    try:
        http_timeout_s = float(timeout_raw) if not isinstance(timeout_raw, bool) else 10.0
        if http_timeout_s <= 0:
            http_timeout_s = 10.0
    except (TypeError, ValueError):
        http_timeout_s = 10.0
    return OwnerIntakeConfig(
        enabled=enabled,
        taken_by=_str_opt(block, "taken_by"),
        ai_rules_path=_str_opt(block, "ai_rules_path"),
        allowlist_path=_str_opt(block, "allowlist_path"),
        signing_key_path=_str_opt(block, "signing_key_path"),
        key_id=_str_opt(block, "key_id", "k1") or "k1",
        record_store_path=_str_opt(block, "record_store_path"),
        paperclip_endpoint=_str_opt(block, "paperclip_endpoint"),
        paperclip_token_env=_str_opt(block, "paperclip_token_env"),
        hub_endpoint=_str_opt(block, "hub_endpoint"),
        hub_token_env=_str_opt(block, "hub_token_env"),
        bot_ids=bot_ids,
        http_timeout_s=http_timeout_s,
    )


def load_intake_config(
    config_path: Optional[Path] = None,
    *,
    raw_config: Optional[Mapping[str, Any]] = None,
) -> OwnerIntakeConfig:
    """Load ``approvals.owner_intake`` from ``config.yaml`` (fail-closed to ``enabled=False``)."""
    if raw_config is not None:
        return _parse_intake_block(raw_config)
    try:
        if config_path is None:
            from hermes_constants import get_hermes_home
            config_path = get_hermes_home() / "config.yaml"
        if not config_path.is_file():  # config-reader: ok — strict fail-closed parse of the raw local file
            return OwnerIntakeConfig()
        st = config_path.stat()  # config-reader: ok — strict fail-closed parse of the raw local file
        cache_key = str(config_path.resolve())
        with _CONFIG_CACHE_LOCK:
            cached = _CONFIG_CACHE.get(cache_key)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                return cached[2]
        if st.st_size > 512 * 1024:
            return OwnerIntakeConfig()
        text = config_path.read_text(encoding="utf-8-sig")  # config-reader: ok — strict fail-closed parse of the raw local file
        from agent.guard_attestation import _strict_yaml_load
        doc = _strict_yaml_load(text)
        parsed = _parse_intake_block(doc)
        with _CONFIG_CACHE_LOCK:
            _CONFIG_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, parsed)
        return parsed
    except Exception:
        return OwnerIntakeConfig()


# ---------------------------------------------------------------------------
# Dynamic ai-rules loader and Ed25519 signing-key loader
# ---------------------------------------------------------------------------


def _load_module_from_file(module_name: str, file_path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot build spec for {module_name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module


def _judge_commands_here(ca: ModuleType) -> ModuleType:
    """For an ask about one exact command (step ``cmd:<sha256>``), judge the owner's words here.

    The shared rules only know the step's name, and nobody types a hash. Who wrote it, where, when, and the owner-only
    switches stay with the shared rules, and the record keeps his own words. Every other ask goes straight through.
    """
    shared = ca.check_event
    if getattr(shared, "judges_commands", False):
        return ca

    def check_event(ev: Any, pending: Any, **kwargs: Any) -> str:
        if not _is_command(pending):
            return shared(ev, pending, **kwargs)
        kind = ca.hard_line_of(pending)
        if kind not in ca.ar.HARD_LINES and (kind or _DELETES_RE.search(pending.question)):
            # A hard line of no kind the shared rules know. The record says only "hard_line", never which kind.
            kind = ca.hard_line_of(dataclasses.replace(pending, hard_line=None)) or "unrecoverable-delete"
        if kind:
            pending = dataclasses.replace(pending, hard_line=kind)
        if ca.ar.ESTOP_RE.search(ev.text) or ca.ar.owner_only(ev.text):
            problem: Optional[tuple[str, str]] = ("estop-josh-only", "")
        else:
            problem = _command_problem(ev.text, pending, bool(kind))
        # His words are judged; hand the shared rules the words they look for, so they check everything else.
        words = ca.hard_line_words(pending) if hasattr(ca, "hard_line_words") else f"yes, {pending.step} {pending.target}"
        risk = shared(dataclasses.replace(ev, text=words), pending, **kwargs)
        if problem:
            raise ca.Declined(*problem)
        return risk

    check_event.judges_commands = True  # type: ignore[attr-defined]
    check_event.__signature__ = inspect.signature(shared)  # type: ignore[attr-defined]
    ca.check_event = check_event  # type: ignore[attr-defined]
    return ca


def load_channel_approval(ai_rules_path: str) -> ModuleType:
    """Import ``channel_approval`` from the configured ai-rules checkout; refuse and log one line if missing."""
    raw_dir = (ai_rules_path or "").strip()
    if not raw_dir:
        logger.warning("Owner approval intake refused: ai-rules path is not configured (code=ai-rules-missing)")
        raise IntakeUnavailable("ai-rules-missing")
    checkout = Path(raw_dir).expanduser()
    ar_file = checkout / "approval_record.py"
    ca_file = checkout / "channel_approval.py"
    if not (ar_file.is_file() and ca_file.is_file()):
        logger.warning("Owner approval intake refused: ai-rules checkout missing channel_approval.py (code=ai-rules-missing)")
        raise IntakeUnavailable("ai-rules-missing")

    resolved_ar = ar_file.resolve()
    resolved_ca = ca_file.resolve()
    with _IMPORT_LOCK:
        existing_ar = sys.modules.get("approval_record")
        existing_ca = sys.modules.get("channel_approval")
        if (
            existing_ar is not None
            and existing_ca is not None
            and getattr(existing_ar, "__file__", None)
            and getattr(existing_ca, "__file__", None)
            and Path(existing_ar.__file__).resolve() == resolved_ar
            and Path(existing_ca.__file__).resolve() == resolved_ca
        ):
            return _judge_commands_here(existing_ca)
        try:
            _load_module_from_file("approval_record", resolved_ar)
            return _judge_commands_here(_load_module_from_file("channel_approval", resolved_ca))
        except Exception as exc:
            logger.warning(
                "Owner approval intake refused: failed to import ai-rules channel_approval (code=ai-rules-import-failed, err=%s)",
                type(exc).__name__,
            )
            raise IntakeUnavailable("ai-rules-import-failed") from exc


def load_signing_key(signing_key_path: str) -> Any:
    """Load an Ed25519 private key from a configured path (PEM, raw 32 bytes, or base64 32 bytes)."""
    raw_path = (signing_key_path or "").strip()
    if not raw_path:
        logger.warning("Owner approval intake refused: signing key path not configured (code=signing-key-unavailable)")
        raise IntakeUnavailable("signing-key-unavailable")
    path = Path(raw_path).expanduser()
    try:
        data = path.read_bytes()
    except OSError as exc:
        logger.warning("Owner approval intake refused: signing key unreadable (code=signing-key-unavailable)")
        raise IntakeUnavailable("signing-key-unavailable") from exc

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        if b"-----BEGIN" in data:
            key = load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("not-ed25519")
            return key
        if len(data) == 32:
            return Ed25519PrivateKey.from_private_bytes(data)
        decoded = base64.b64decode(data.strip(), validate=True)
        if len(decoded) == 32:
            return Ed25519PrivateKey.from_private_bytes(decoded)
        raise ValueError("unsupported-key-format")
    except Exception as exc:
        logger.warning("Owner approval intake refused: invalid Ed25519 signing key (code=signing-key-unavailable)")
        raise IntakeUnavailable("signing-key-unavailable") from exc


# ---------------------------------------------------------------------------
# RAW Telegram update -> channel_approval.ChannelEvent
# ---------------------------------------------------------------------------


def _get_field(obj: Any, *names: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return None
    for name in names:
        val = getattr(obj, name, None)
        if val is not None:
            return val
    return None


def _unwrap_raw_telegram_message(raw_update: Any) -> tuple[Any, bool]:
    """Return ``(message_obj, from_edited_envelope)`` from a raw Telegram Update or Message."""
    if raw_update is None:
        return None, False
    edited = _get_field(raw_update, "edited_message", "edited_channel_post")
    if edited is not None:
        return edited, True
    message = _get_field(raw_update, "message", "channel_post")
    if message is not None:
        return message, False
    return raw_update, False


def _id_str(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    return str(value)


def _chat_type_str(raw_type: Any) -> str:
    if raw_type is None:
        return ""
    if isinstance(raw_type, Enum):
        return str(raw_type.value).lower()
    return str(raw_type).lower()


def _date_to_iso_with_tz(raw_date: Any) -> str:
    if raw_date is None or isinstance(raw_date, bool):
        return ""
    if isinstance(raw_date, (int, float)):
        return dt.datetime.fromtimestamp(raw_date, tz=dt.UTC).isoformat()
    if isinstance(raw_date, dt.datetime):
        return raw_date.isoformat()
    if isinstance(raw_date, str):
        return raw_date
    return ""


def _present(value: Any) -> bool:
    """Fail-closed presence check: treats even empty dicts/objects as present."""
    return value is not None and value is not False and value != "" and value != 0


def extract_chat_id(raw_update: Any) -> str:
    """Return the raw Telegram ``chat.id`` string from a raw update/message, else ``""``."""
    msg, _ = _unwrap_raw_telegram_message(raw_update)
    if msg is None:
        return ""
    return _id_str(_get_field(_get_field(msg, "chat"), "id"))


def extract_reply_to_message_id(raw_update: Any) -> str:
    """Return the replied-to Telegram message_id string from a raw update/message, else ``""``."""
    msg, _ = _unwrap_raw_telegram_message(raw_update)
    if msg is None:
        return ""
    reply_msg = _get_field(msg, "reply_to_message")
    return _id_str(_get_field(reply_msg, "message_id")) if reply_msg is not None else ""


def build_channel_event(
    ca_module: ModuleType,
    raw_update: Any,
    *,
    inbound: bool = True,
    ask_message_id: str = "",
    request_id: str = "",
    edited_override: bool = False,
) -> Any:
    """Build ``channel_approval.ChannelEvent`` strictly from a RAW Telegram update or message.

    ``inbound=True`` must only be used for genuine inbound updates received from Telegram,
    never for text Hermes itself produced.
    """
    msg, from_edited_envelope = _unwrap_raw_telegram_message(raw_update)
    if msg is None:
        return ca_module.ChannelEvent(
            channel="telegram",
            chat_id="",
            chat_type="",
            sender_id="",
            message_id="",
            text="",
            sent_at="",
            inbound=False,
        )

    from_obj = _get_field(msg, "from", "from_user")
    chat_obj = _get_field(msg, "chat")

    sender_id = _id_str(_get_field(from_obj, "id"))
    from_is_bot = bool(_get_field(from_obj, "is_bot"))
    chat_id = _id_str(_get_field(chat_obj, "id"))
    chat_type = _chat_type_str(_get_field(chat_obj, "type"))
    message_id = _id_str(_get_field(msg, "message_id"))

    raw_text = _get_field(msg, "text")
    text = raw_text if isinstance(raw_text, str) else ""
    sent_at = _date_to_iso_with_tz(_get_field(msg, "date"))

    forwarded = any(
        _present(_get_field(msg, name))
        for name in ("forward_origin", "forward_from", "forward_from_chat", "forward_sender_name", "forward_date")
    )
    via_bot = _present(_get_field(msg, "via_bot")) or from_is_bot

    raw_edit_date = _get_field(msg, "edit_date")
    edited = bool(edited_override or from_edited_envelope or _present(raw_edit_date))

    reply_msg = _get_field(msg, "reply_to_message")
    replied_id = _id_str(_get_field(reply_msg, "message_id")) if reply_msg is not None else ""
    if replied_id:
        if ask_message_id and replied_id == str(ask_message_id) and request_id:
            reply_to = str(request_id)
        else:
            reply_to = replied_id
    else:
        reply_to = ""

    return ca_module.ChannelEvent(
        channel="telegram",
        chat_id=chat_id,
        chat_type=chat_type,
        sender_id=sender_id,
        message_id=message_id,
        text=text,
        sent_at=sent_at,
        inbound=bool(inbound),
        forwarded=forwarded,
        via_bot=via_bot,
        edited=edited,
        reply_to=reply_to,
    )


# ---------------------------------------------------------------------------
# Sinks: Paperclip ([OWNER-APPROVAL v2] {json}) and optional Hub (/api/approvals)
# ---------------------------------------------------------------------------


def format_paperclip_comment(record: Mapping[str, Any]) -> str:
    """Format the single-line Paperclip comment carrier read by agent-estate PR 162."""
    return f"{OWNER_APPROVAL_V2_MARKER} {json.dumps(record, ensure_ascii=False, separators=(',', ':'))}"


def _default_http_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            payload = resp.read()
    except urllib.error.HTTPError as exc:
        raise OSError(f"http-{exc.code}") from exc
    if not (200 <= int(status) < 300):
        raise OSError(f"http-{status}")
    return int(status), payload


def _auth_headers(token_env: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    env_name = (token_env or "").strip()
    if env_name:
        token = os.environ.get(env_name, "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


def _paperclip_comment_url(endpoint: str, issue_id: str) -> str:
    base = endpoint.rstrip("/")
    quoted = urllib.parse.quote(issue_id.strip(), safe="")
    if base.endswith("/api"):
        return f"{base}/issues/{quoted}/comments"
    return f"{base}/api/issues/{quoted}/comments"


def _hub_approvals_url(endpoint: str) -> str:
    base = endpoint.rstrip("/")
    if base.endswith("/api/approvals"):
        return base
    if base.endswith("/api"):
        return f"{base}/approvals"
    return f"{base}/api/approvals"


def _build_sinks(
    config: OwnerIntakeConfig,
    pending: PendingOwnerRequest,
    *,
    http_post: Optional[HttpPostFn] = None,
    paperclip_sink: Optional[SinkFn] = None,
    hub_sink: Optional[SinkFn] = None,
) -> dict[str, SinkFn]:
    post = http_post or _default_http_post
    sinks: dict[str, SinkFn] = {}

    if paperclip_sink is not None:
        sinks["paperclip"] = paperclip_sink
    else:
        if not config.paperclip_endpoint:
            logger.warning("Owner approval intake refused: Paperclip endpoint not configured (code=paperclip-sink-unconfigured)")
            raise IntakeUnavailable("paperclip-sink-unconfigured")
        if not (pending.issue_id or "").strip():
            logger.warning("Owner approval intake refused: pending request missing issue_id (code=missing-issue-id)")
            raise IntakeUnavailable("missing-issue-id")
        pc_url = _paperclip_comment_url(config.paperclip_endpoint, pending.issue_id)

        def _send_paperclip(rec: dict[str, Any]) -> None:
            payload = json.dumps(
                {"body": format_paperclip_comment(rec)},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            post(pc_url, _auth_headers(config.paperclip_token_env), payload, config.http_timeout_s)

        sinks["paperclip"] = _send_paperclip

    if hub_sink is not None:
        sinks["hub"] = hub_sink
    elif config.hub_endpoint:
        hub_url = _hub_approvals_url(config.hub_endpoint)

        def _send_hub(rec: dict[str, Any]) -> None:
            payload = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            post(hub_url, _auth_headers(config.hub_token_env), payload, config.http_timeout_s)

        sinks["hub"] = _send_hub

    return sinks


# ---------------------------------------------------------------------------
# Re-ask formatting (never echoes the owner's words)
# ---------------------------------------------------------------------------


_MAX_SHOWN_WORDS = 3500   # one Telegram message holds 4096, and his reply must fit in one as well


def _words_that_work(ca: Any, pending: PendingOwnerRequest, ca_pending: Any, accepts: Callable[[str], bool]) -> str:
    """The exact words to type, or "" when none would be taken. Never shown without trying them on the real check."""
    if _is_command(pending):
        words = "yes, " + " ".join(_command_of(pending).split())
    elif hasattr(ca, "hard_line_words"):
        words = ca.hard_line_words(ca_pending)
    else:
        words = f"yes, {pending.step} {pending.target}"
    length = len(re.sub(r"([\\`])", r"\\\1", words).encode("utf-16-le")) // 2
    return next((w for w in ("yes", words) if w and length <= _MAX_SHOWN_WORDS and accepts(w)), "")


def _ask_again_text(pending: PendingOwnerRequest, code: str, words: str) -> str:
    if code == "estop-josh-only":
        return "Emergency stop and agent resume controls cannot be approved by relay."
    if code == "paused":
        return "Not approved: Hermes is paused, so nothing was signed or sent. Resume Hermes first, then reply to the request again."
    label = f" for {pending.target}" if _is_command(pending) else f" ({pending.question})"
    if code == "said-no":
        return f"Not approved{label}. Nothing is recorded."
    why = {"withdrawn": "you took this back after that yes",
           "withdrawal-check-failed": "I can't check whether you took it back"}.get(code, code)
    if not words:
        return (f"Approval not recorded ({why}). No typed reply can approve this request{label}, "
                "so don't try other words: it needs its buttons or a new request.")
    # A reply to this message is a reply to the wrong one and would be refused (reply-to-mismatch).
    # In a code block, so Telegram shows and copies every character as it is.
    return (f"Approval not recorded ({why}). To approve, reply to the approval request{label} itself, not to this message, "
            f"with exactly this:\n```\n{words}\n```")


def _should_reply_in_chat(
    ev: Any,
    pending: PendingOwnerRequest,
    allowlist: Mapping[str, set[str]],
    code: str,
) -> bool:
    """Only ask again in-chat when the message came from the allowlisted owner in the pending private chat."""
    if code in _SILENT_DECLINE_CODES:
        return False
    allowed = allowlist.get("telegram", set())
    return (
        ev.chat_type == "private"
        and ev.chat_id == pending.chat_id
        and ev.sender_id in allowed
        and ev.sender_id == ev.chat_id
    )


# ---------------------------------------------------------------------------
# Main intake entry point
# ---------------------------------------------------------------------------


def _handle_telegram_update_inner(
    raw_update: Any,
    pending: PendingOwnerRequest,
    *,
    config: OwnerIntakeConfig,
    inbound: bool = True,
    edited_override: bool = False,
    http_post: Optional[HttpPostFn] = None,
    paperclip_sink: Optional[SinkFn] = None,
    hub_sink: Optional[SinkFn] = None,
    now: Optional[dt.datetime] = None,
    pending_count: int = 1,
    expected_digest: str = "",
    current_action: Optional[Mapping[str, Any]] = None,
    said_no: bool = False,
    answers_only_ask: bool = False,
) -> IntakeOutcome:
    """Process one RAW Telegram update against a pending owner request via ``channel_approval.take_approval``."""
    if not config.enabled:
        return IntakeOutcome(status="disabled", code="flag-off")

    try:
        ca = load_channel_approval(config.ai_rules_path)
    except IntakeUnavailable as exc:
        return IntakeOutcome(status="unavailable", code=exc.code)

    if config.taken_by not in _VALID_TAKEN_BY:
        logger.warning("Owner approval intake refused: invalid taken_by config (code=invalid-taken-by)")
        return IntakeOutcome(status="unavailable", code="invalid-taken-by")

    if not config.record_store_path:
        logger.warning("Owner approval intake refused: record store path not configured (code=record-store-unconfigured)")
        return IntakeOutcome(status="unavailable", code="record-store-unconfigured")

    try:
        signer = load_signing_key(config.signing_key_path)
        sinks = _build_sinks(
            config,
            pending,
            http_post=http_post,
            paperclip_sink=paperclip_sink,
            hub_sink=hub_sink,
        )
    except IntakeUnavailable as exc:
        return IntakeOutcome(status="unavailable", code=exc.code)

    allowlist = ca.load_allowlist(config.allowlist_path)
    store = ca.RecordStore(config.record_store_path)

    ev = build_channel_event(
        ca,
        raw_update,
        inbound=inbound,
        ask_message_id=pending.ask_message_id,
        request_id=pending.request_id,
        edited_override=edited_override,
    )
    if answers_only_ask:   # as if he had pressed Reply; every other check still runs
        ev = dataclasses.replace(ev, reply_to=pending.request_id)
    pending_fields = {f.name for f in dataclasses.fields(ca.Pending)}
    ca_pending_kwargs: dict[str, Any] = dict(
        request_id=pending.request_id,
        channel=pending.channel,
        chat_id=pending.chat_id,
        asked_at=pending.asked_at,
        target=pending.target,
        step=pending.step,
        question=pending.question,
        asked_by=pending.asked_by,
        hard_line=pending.hard_line,
    )
    if "expires_at" in pending_fields:
        ca_pending_kwargs["expires_at"] = pending.expires_at
    if "action_digest" in pending_fields:
        ca_pending_kwargs["action_digest"] = pending.action_digest
    ca_pending = ca.Pending(**ca_pending_kwargs)

    take_params = inspect.signature(ca.take_approval).parameters
    if current_action is not None:
        eff_expected_digest = compute_action_digest(
            channel=str(current_action.get("channel", pending.channel)),
            chat_id=str(current_action.get("chat_id", pending.chat_id)),
            target=str(current_action.get("target", "")),
            step=str(current_action.get("step", "")),
            question=str(current_action.get("question", "")),
            hard_line=current_action.get("hard_line"),
            command=str(current_action.get("command", "")),
        )
    elif expected_digest:
        eff_expected_digest = str(expected_digest)
    else:
        # Digest-bound requests require an independent live current_action or explicit expected_digest from the caller.
        eff_expected_digest = ""
    eff_now = now or _utcnow()
    take_kwargs: dict[str, Any] = dict(
        taken_by=config.taken_by,
        allowlist=allowlist,
        signer=signer,
        store=store,
        sinks=sinks,
        key_id=config.key_id,
        bot_ids=frozenset(config.bot_ids),
        now=now,
    )
    supports_extended = (
        "pending_count" in take_params
        and "expected_digest" in take_params
        and "expires_at" in pending_fields
        and "action_digest" in pending_fields
    )
    if "pending_count" in take_params:
        take_kwargs["pending_count"] = pending_count
    if "expected_digest" in take_params:
        take_kwargs["expected_digest"] = eff_expected_digest

    def check(ev: Any) -> None:
        """Raise ``Declined`` unless this message is a yes to this request."""
        # Support current ai-rules main (without #780 fields/kwargs) while failing closed on every Item 11/12 rule.
        direct_reply = bool(ev.reply_to and ev.reply_to == pending.request_id)
        if hasattr(ca, "check_event"):
            check_params = inspect.signature(ca.check_event).parameters
            ca.check_event(
                ev, ca_pending, allowlist=allowlist, bot_ids=frozenset(config.bot_ids), now=now,
                **{k: take_kwargs[k] for k in ("pending_count", "expected_digest") if k in take_kwargs and k in check_params},
            )
        hard_line = ca.hard_line_of(ca_pending) if hasattr(ca, "hard_line_of") else pending.hard_line
        named = _names_request(ev.text, pending, allow_step_only=(pending_count == 1 and not hard_line))
        if not supports_extended:
            if pending.expires_at:
                exp = dt.datetime.fromisoformat(pending.expires_at.replace("Z", "+00:00"))  # noqa: FURB162 - the fix would change how odd stamps parse
                if eff_now > exp:
                    raise ca.Declined("request-expired", "pending request expired")
            if (pending.action_digest or eff_expected_digest) and pending.action_digest != eff_expected_digest:
                raise ca.Declined("request-changed", "action changed since request was asked")
            if not named and _explicit_target_conflict(ev.text, pending):
                raise ca.Declined("target-mismatch", "message names a different request")
            if pending_count > 1 and not direct_reply and not named:
                raise ca.Declined("ambiguous-pending", "multiple requests waiting; reply directly or name the request")
            if _is_bare_affirmative(ev.text) and not direct_reply:
                raise ca.Declined("bare-without-reply", "bare ok/yes/sure requires a direct reply link")
        # Both modes: hard lines require the exact non-generic target AND matching requested operation;
        # unlinked replies require real identification.
        if hard_line and not _is_command(pending) and (not named or not _names_operation(ev.text, pending)):
            raise ca.Declined("hard-line-needs-explicit-words", "a hard line must name the exact operation and target")
        # Both modes: a reply naming another recipient names a different request.
        if _recipient_conflict(ev.text, pending):
            raise ca.Declined("target-mismatch", "message names a person; approve with the step and target only")
        if not direct_reply and not named:
            raise ca.Declined("not-linked-to-request", "reply directly to or name the request")
        if _is_command(pending):
            return _refuse_withdrawn(ca, config.record_store_path, ev, pending, sinks, eff_now)   # check_event has judged every word
        # Both modes: finally, the reply itself must be free of doubt; and be plain.
        step_words = set(re.findall(r"[a-z]+", (pending.step or "").lower()))
        if _has_doubt(ev.text, pending.target or ""):
            raise ca.Declined("not-affirmative", "question, quote, negation, contrast or condition")
        destructive = bool(hard_line or step_words & _DESTRUCTIVE_STEPS)
        if not _is_plain_approval(ev.text, pending, require_target=destructive):
            code = "hard-line-needs-explicit-words" if destructive else "not-affirmative"
            raise ca.Declined(code, "only the affirmation, operation and exact target may be said")
        _refuse_withdrawn(ca, config.record_store_path, ev, pending, sinks, eff_now)

    def accepts(words: str) -> bool:
        """Would these words, typed as a direct reply now, be taken?"""
        reply = dataclasses.replace(ev, text=words, sent_at=eff_now.isoformat(), message_id="", forwarded=False, via_bot=False,
                                    edited=False, reply_to=pending.request_id if pending.ask_message_id else "")
        try:
            check(reply)
        except ca.Declined:
            return False
        return True

    try:
        check(ev)
        if said_no:
            raise ca.Declined("withdrawn", "he said no after this yes")
        if is_engaged():
            raise ca.Declined("paused", "nothing is signed or sent while Hermes is paused")
        first = _undelivered(ca, config.record_store_path, pending, sinks, eff_now)
        if first is not None:   # known by the message that was signed, so only the places that missed it get it
            ev = dataclasses.replace(ev, message_id=first["msg_ref"].rpartition(":")[2])
        record = ca.take_approval(ev, ca_pending, **take_kwargs)
    except ca.Declined as exc:
        # Log ONLY the refusal code — never the owner's words.
        logger.info("Owner approval intake declined (code=%s)", exc.code)
        reply_text = None
        if _should_reply_in_chat(ev, pending, allowlist, exc.code):
            code = "said-no" if said_no and exc.code != "withdrawn" else exc.code
            reply_text = _ask_again_text(pending, code, _words_that_work(ca, pending, ca_pending, accepts))
        return IntakeOutcome(status="declined", code=exc.code, record=None, reply_text=reply_text)
    except ca.DeliveryFailed as exc:
        logger.warning(
            "Owner approval record %s delivery failed (sinks=%s)",
            exc.record.get("id", ""),
            ",".join(sorted(exc.failed)),
        )
        return IntakeOutcome(
            status="delivery_failed",
            code="delivery-failed",
            record=exc.record,
            failed_sinks=dict(exc.failed),
            reply_text=(
                f"Approval signed ({exc.record.get('id', '')}), but delivery failed for: "
                f"{', '.join(sorted(exc.failed))}. It isn't sent again by itself: to retry, reply yes to the request the same way."
            ),
        )

    rec_id = record.get("id", "")
    logger.info("Owner approval recorded (record_id=%s, taken_by=%s)", rec_id, config.taken_by)
    return IntakeOutcome(
        status="accepted",
        code="ok",
        record=record,
        reply_text=f"Approval recorded ({rec_id}) for {pending.target} / {pending.step}.",
    )


def handle_telegram_update(raw_update: Any, pending: PendingOwnerRequest, **kwargs: Any) -> IntakeOutcome:
    """Fail-closed wrapper: any unexpected error (corrupt store, ``ar.Refused``, OSError) becomes
    ``unavailable``; only the error type is logged, never its text; nothing is approved."""
    try:
        return _handle_telegram_update_inner(raw_update, pending, **kwargs)
    except Exception as exc:
        logger.warning("Owner approval intake unavailable (code=unexpected-error, err=%s)", type(exc).__name__)
        return IntakeOutcome(status="unavailable", code="unexpected-error")


# ---------------------------------------------------------------------------
# Taking a recorded yes back
#
# This cancels Hermes's own copy: its signature is removed from the record file, so every reader of that file then refuses it.
# The owner is told what was cancelled, and a note is left on the task.
# ---------------------------------------------------------------------------

_STOP_WORDS = frozenset(
    "no nope nah not dont stop wait hold halt cancel cancelled canceled undo revoke withdraw revert scrap forget abort leave "
    "nevermind nvm n deny denied reject rejected decline".split())
_STOP_FILLER = _STOP_WORDS | frozenset(
    "that thats it this these those them the a an my your i ive im id we us you can could would will want to do on off of for "
    "and or please pls now yet just actually sorry oh ok okay yes yep yeah hey hang back take taken changed mind never approval "
    "approvals approved approve request requests command task action all everything every both one ones thanks thank run lets "
    "way said mate".split())
_STOP_PHRASE_RE = re.compile(r"\btak(?:e|en|ing)\b.{0,40}\bback\b|\bchanged my mind\b|\bnever mind\b|\bhang on\b|[\U0001f44e\u274c\U0001f6d1\u26d4\u270b]", re.IGNORECASE)
_STOPPISH_RE = re.compile(rf"\b(?:{'|'.join(sorted(_STOP_WORDS))})\b|n['\u2019]t\b|{_STOP_PHRASE_RE.pattern}", re.IGNORECASE)
# "No" that isn't one, and a stop that is itself negated ("don't cancel it").
_FRIENDLY_NO_RE = re.compile(
    r"\bno (?:worries|problem|probs|rush|stress|hurry)\b|\bnot a problem\b|\bdon['\u2019]?t worry\b"
    r"|\b(?:no need to|don['\u2019]?t(?: need to)?) ask(?: me)? again\b", re.IGNORECASE)
_DONT_STOP_RE = re.compile(rf"\b(?:don['\u2019]?t|do not|never|not|no need to)\s+(?:{'|'.join(sorted(_STOP_WORDS))}|take)\b", re.IGNORECASE)


# How an unlinked no starts, among what ``looks_like_yes_no`` lets in.
_NO_START_RE = re.compile(r"\s*(?:no|nope|nah|n|deny|denied|reject|cancel|stop|don['\u2019]?t|do not)\b", re.IGNORECASE)


def is_refusal(raw_update: Any, *, even_after_yes: bool = False) -> bool:
    """He says no, stop or wait. While Hermes works, such a message must always reach the job as well. "Ok, stop" counts
    only with ``even_after_yes``, for a reply that turned out not to approve anything."""
    text = _get_field(_unwrap_raw_telegram_message(raw_update)[0], "text")
    if not isinstance(text, str) or not _STOPPISH_RE.search(_FRIENDLY_NO_RE.sub(" ", text)):
        return False
    return not _SAYS_YES_RE.match(text) or even_after_yes and set(_tokens(text)) <= _STOP_FILLER


class _NotCancelled(Exception):
    """He did take an approval back, but the record could not be changed."""


def _record_id(chat_id: str, message_id: str) -> str:
    """The id ``channel_approval.take_approval`` gives the record of this message."""
    return "ch-" + hashlib.sha256(f"telegram|{chat_id}|{message_id}".encode()).hexdigest()[:20]


def _read_records(path: str) -> list[dict[str, Any]]:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()  # windows-footgun: ok — RecordStore writes no BOM; refuse one
    except FileNotFoundError:
        return []
    records = [json.loads(line) for line in lines if line.strip()]
    if not all(isinstance(rec, dict) and rec.get("id") for rec in records):
        raise ValueError("damaged record store")
    return records


def _undelivered(ca: Any, path: str, pending: PendingOwnerRequest, sinks: Any, now: dt.datetime) -> Optional[dict[str, Any]]:
    """The live signed yes to this request that some place never confirmed: another good yes sends that same record again."""
    for rec in _read_records(path):
        if (rec.get("request_id") == pending.request_id and rec.get("sig") and not rec.get("withdrawn_at")
                and rec.get("scope") == {"targets": [pending.target], "steps": [pending.step]}
                and dt.datetime.fromisoformat(rec["expires_at"]) > now
                and set(sinks) - ca.RecordStore(path).delivered(rec["id"])):
            return rec
    return None


def _refuse_withdrawn(ca: Any, path: str, ev: Any, pending: PendingOwnerRequest, sinks: Any, now: dt.datetime) -> None:
    try:
        records = _read_records(path)
    except (OSError, ValueError) as exc:
        raise ca.Declined("withdrawal-check-failed", type(exc).__name__) from exc
    this = _record_id(ev.chat_id, ev.message_id)
    if any(rec.get("withdrawn_at") and (rec["id"] == this or rec.get("request_id") == pending.request_id) for rec in records):
        raise ca.Declined("withdrawn")
    retry = _undelivered(ca, path, pending, sinks, now)
    if any((rec["id"] == this) != (rec.get("request_id") == pending.request_id) for rec in records
           if retry is None or rec["id"] != retry["id"]):
        raise ca.Declined("request-already-used", "one yes per request, one request per yes")


def _void_records(path: str, ids: set[str], when: dt.datetime) -> None:
    """Take the signature off these records, in one atomic replace. The ids stay, so the same yes can't be signed again."""
    records = _read_records(path)
    for rec in records:
        if rec["id"] in ids:
            rec.pop("sig", None)
            rec.update(kind="withdrawn", withdrawn_at=when.isoformat())
    tmp = f"{path}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with open(tmp, "x", encoding="utf-8") as fh:
            shutil.copymode(path, tmp)
            fh.writelines(json.dumps(rec, ensure_ascii=False) + "\n" for rec in records)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


@dataclass(frozen=True)
class _Subject:
    """Something a "no" can be about: a live approval, or (``record`` is None) a request still waiting."""

    request_id: str
    target: str
    step: str
    question: str
    record: Optional[dict[str, Any]] = None

    @property
    def record_id(self) -> str:
        return str((self.record or {}).get("id") or "")

    @property
    def label(self) -> str:
        what = self.question if _is_command(self) else f"{self.step} {self.target}"
        what = " ".join(what.split()).replace("```", "'''")
        return f"{self.target}: {what[:200]}{'…' if len(what) > 200 else ''}"

    def named_in(self, text: str) -> bool:
        if self.record_id and self.record_id in text:
            return True
        known, said = {n for _, _, n in _pr_refs(self.target)[0]}, {n for _, _, n in _pr_refs(text)[0]}
        if known and known <= said and not _explicit_target_conflict(text, self):   # type: ignore[arg-type]
            return True
        command = _tidy(_command_of(self)) if _is_command(self) else ""
        return bool(self.target and _exact_target_re(self.target).search(text)
                    or command and re.search(rf"(?<!\S){re.escape(command)}(?!\S)", _tidy(text)))

    def without_name(self, text: str) -> str:
        text = _tidy(text)
        for name in (self.record_id, _tidy(_command_of(self)) if _is_command(self) else ""):
            text = text.replace(name, " ") if name else text
        return _exact_target_re(self.target).sub(" ", text) if self.target else text


def _asked(requests: Any) -> list[_Subject]:
    return [_Subject(r.request_id, r.target, r.step, r.question) for r in requests]


def _read_no(text: str, subjects: list[_Subject], linked: Optional[_Subject]) -> tuple[str, list[_Subject]]:
    """("no" | "unclear" | "", the subjects it names). Only a clear no, stop or cancel counts: every word must be one, small
    talk, or the name of what it is about. In a direct reply any refusal does, unless it also agrees."""
    rest = _tidy(_FRIENDLY_NO_RE.sub(" ", text))
    if "?" in text or not (_STOPPISH_RE.search(rest)):
        return "", []
    named = [s for s in subjects if s.named_in(text)]
    for s in named:
        rest = s.without_name(rest)
    refs, cut, _ambiguous = _pr_refs(rest)
    words = [w.replace("'", "") for w in _tokens(cut) if re.search(r"\w", w)]
    stops = _STOP_WORDS & set(words)
    if _DONT_STOP_RE.search(rest):
        return ("unclear", named) if linked or named else ("", [])
    if not stops and not _STOP_PHRASE_RE.search(rest):
        return ("no", named) if linked and _DOUBT_RE.search(rest) and not _SAYS_YES_RE.match(text) else ("", [])
    # "Stop it" about "stop the service?" may just as well repeat the yes.
    about = named or ([linked] if linked else subjects)
    own = {w for s in about for w in _tokens(f"{s.step} {_command_of(s) if _is_command(s) else ''}".replace("-", " "))}
    if stops and stops <= own and not {"approval", "approvals"} & set(words) and not _STOP_PHRASE_RE.search(rest):
        return ("", []) if _SAYS_YES_RE.match(text) else ("unclear", named)
    others = [w for w in words if w not in _STOP_FILLER]
    if not named and others:   # "cancel the photos one"
        named = [s for s in subjects if set(others) <= set(_tokens(f"{s.question} {s.step} {s.target}"))]
    known = {w for s in named or ([linked] if linked else []) for w in _tokens(f"{s.question} {s.step} {s.target}")}
    others = [w for w in others if w not in known]
    if refs and not named:
        return "unclear", []
    if not others and not _QUOTED_RE.search(rest):
        return "no", named
    if linked:
        return ("unclear" if _SAYS_YES_RE.match(text) or {"fine", "good", "ahead", "yes"} & set(words) else "no"), named
    # "cancel photos-new" when no approval is about it: say so. Anything else is ordinary chat.
    return ("unclear", []) if all(re.search(r"\w[-_/.:#]\w", w) for w in others) else ("", [])


def handle_withdrawal(
    raw_update: Any,
    store: PendingRequestStore,
    *,
    config: OwnerIntakeConfig,
    inbound: bool = True,
    edited_override: bool = False,
    http_post: Optional[HttpPostFn] = None,
    now: Optional[dt.datetime] = None,
    **_: Any,
) -> Optional[IntakeOutcome]:
    """Cancel a recorded approval the owner takes back ("no", "cancel that", an edit of the yes). Offer every message of his
    here, also while the agent is busy. ``None`` when it was not about a recorded approval; a "no" to a waiting request is
    still noted, so an older yes to it can't count. Never raises, and never claims a cancellation that didn't happen."""
    if not config.enabled or not config.record_store_path:
        return None
    msg, from_edit = _unwrap_raw_telegram_message(raw_update)
    text = _get_field(msg, "text")
    edited = bool(edited_override or from_edit or _present(_get_field(msg, "edit_date")))
    if not isinstance(text, str) or not (edited or _STOPPISH_RE.search(text)):
        return None   # ordinary chat never waits for the records
    try:
        with _RECORDS_LOCK:
            outcome = _withdraw(raw_update, msg, text, store, config=config, inbound=inbound, edited=edited,
                                post=http_post or _default_http_post, now=now or _utcnow())
        store.fault_told = False
        return outcome
    except Exception as exc:
        logger.warning("Owner approval withdrawal failed (code=withdrawal-failed, err=%s)", type(exc).__name__)
        asked = _asked(store.known_requests(extract_chat_id(raw_update)).values())
        if not isinstance(exc, _NotCancelled) and (
                not _read_no(text, asked, None)[0] or _chat_type_str(_get_field(_get_field(msg, "chat"), "type")) != "private"):
            return None
        chat_id, message_id = extract_chat_id(raw_update), _id_str(_get_field(msg, "message_id"))
        offered = not isinstance(exc, _NotCancelled) and not store.first_offer(chat_id, message_id)
        # Once is enough for ordinary chat. With a yes known to be out there, he hears it every time.
        if offered or store.fault_told and not isinstance(exc, _NotCancelled) and not store.recently_decided(chat_id):
            return None
        store.fault_told = True
        return IntakeOutcome(
            status="delivery_failed", code="withdrawal-failed",
            reply_text="Nothing was cancelled: I could not read or change the approval records. "
                       "If you meant to take an approval back, treat it as still live.")


def _is_topic_root(msg: Any) -> bool:
    """In a topic, Telegram marks every plain message as a reply to the message that opened the topic."""
    root = _id_str(_get_field(_get_field(msg, "reply_to_message"), "message_id"))
    return bool(root and _get_field(msg, "is_topic_message") and root == _id_str(_get_field(msg, "message_thread_id")))


def _withdraw(
    raw_update: Any, msg: Any, text: str, store: PendingRequestStore, *,
    config: OwnerIntakeConfig, inbound: bool, edited: bool, post: HttpPostFn, now: dt.datetime,
) -> Optional[IntakeOutcome]:
    chat_id, reply_to = extract_chat_id(raw_update), extract_reply_to_message_id(raw_update)
    known = store.known_requests(chat_id)
    if not known and not os.path.lexists(config.record_store_path):
        return None
    ca = load_channel_approval(config.ai_rules_path)
    ev = build_channel_event(ca, raw_update, inbound=inbound, edited_override=edited)
    if (not ev.inbound or ev.forwarded or ev.via_bot or ev.sender_id in config.bot_ids or ev.chat_type != "private"
            or ev.sender_id != chat_id or ev.sender_id not in ca.load_allowlist(config.allowlist_path).get("telegram", set())):
        return None

    mine = [rec for rec in _read_records(config.record_store_path)
            if rec["id"] == _record_id(chat_id, str(rec.get("msg_ref") or "").rpartition(":")[2])]
    recorded = [_Subject(str(rec.get("request_id") or ""), rec["scope"]["targets"][0], rec["scope"]["steps"][0],
                         str(rec.get("question") or ""), rec) for rec in mine]

    def is_live(s: _Subject) -> bool:
        return not s.record.get("withdrawn_at") and dt.datetime.fromisoformat(s.record["expires_at"]) > now   # type: ignore[union-attr]

    live = [s for s in recorded if is_live(s)]
    taken = {s.request_id for s in recorded}
    waiting = _asked(r for r in store.list_pending() if r.request_id in known and r.request_id not in taken)

    # What he replied to: the request, his own yes, or the message that said it was recorded.
    if _is_topic_root(msg):
        reply_to = ""
    replied = str(_get_field(_get_field(msg, "reply_to_message"), "text") or "") if reply_to else ""
    quoted = [s for s in recorded if s.record_id in replied]   # a list of several says nothing about which one he means
    linked = next((s for s in recorded + waiting if reply_to and (
        reply_to == getattr(known.get(s.request_id), "ask_message_id", "")
        or s.record_id and (s.record_id == _record_id(chat_id, reply_to) or [s] == quoted))), None)
    his_yes = next((s for s in recorded if edited and s.record_id == _record_id(chat_id, ev.message_id)), None)
    if his_yes is not None:
        if (_SAYS_YES_RE.match(text) or _RUN_IT_RE.match(text)) and "?" not in text and (
                set(_tokens(text)) <= _PLAIN_WORDS | set(_tokens(his_yes.record.get("words", "")))):   # type: ignore[union-attr]
            return None   # still the same yes
        verdict, named, linked = "no", [], his_yes   # he changed his yes into something else
    else:
        verdict, named = _read_no(text, live + waiting, linked)
        if reply_to and linked is None and not quoted and not named and not re.search(r"\bapprov", text, re.IGNORECASE):
            return None   # his answer to some other message
    if not verdict or (not edited and not store.first_offer(chat_id, ev.message_id)):
        return None
    if verdict == "no":
        store.note_no(ev.message_id, *([linked.request_id] if linked else [s.request_id for s in named] or [chat_id]))
        # Said before the yes, delivered after it: his last word is still the yes.
        live = [s for s in live if s is his_yes or int(ev.message_id) > int(s.record["msg_ref"].rpartition(":")[2])]   # type: ignore[index]

    words = set(_tokens(text))
    if linked is not None:
        if linked.record is None:
            return None   # a waiting request: the normal path declines it
        if verdict == "no" and linked not in live:
            if linked.record.get("withdrawn_at"):
                return IntakeOutcome(status="declined", code="already-withdrawn",
                                     reply_text=f"That approval ({linked.record_id}) was already cancelled in Hermes.")
            if is_live(linked):
                return None
            return IntakeOutcome(
                status="declined", code="already-expired",
                reply_text=f"Nothing to cancel: that approval ({linked.record_id}) has already run out. "
                           "I can't see whether an agent acted on it before then.")
        chosen = [linked]
    elif words & {"all", "everything", "every"} or "both" in words and len(live) == 2:
        chosen = live
    elif named:
        chosen = [s for s in live if s in named]
        if not chosen:
            return None
    else:
        chosen = live + waiting
    if not live:
        return None
    if verdict == "unclear" or (len(chosen) != 1 and not words & {"all", "everything", "every", "both"}):
        listed = "\n".join(f"{s.record_id}  {s.label}" for s in live)
        return IntakeOutcome(
            status="declined", code="which-approval",
            reply_text="Nothing is cancelled yet: I can't tell which approval you mean, or whether you mean to cancel. "
                       f"These are live:\n```\n{listed[:3000]}\n```\n"
                       "Say \"cancel approval\" and the code in front of the one you mean, or \"cancel all approvals\".")
    return _cancel(ca, chosen, known, store, config=config, post=post, now=now)


def _cancel(
    ca: Any, chosen: list[_Subject], known: Mapping[str, PendingOwnerRequest], store: PendingRequestStore, *,
    config: OwnerIntakeConfig, post: HttpPostFn, now: dt.datetime,
) -> IntakeOutcome:
    try:
        _void_records(config.record_store_path, {s.record_id for s in chosen}, now)
    except Exception as exc:
        raise _NotCancelled(type(exc).__name__) from exc
    logger.info("Owner approval withdrawn (count=%d)", len(chosen))
    said = []
    for s in chosen:
        store.clear(s.request_id)
        try:
            copies = sorted(ca.RecordStore(config.record_store_path).delivered(s.record_id))
        except (OSError, ValueError):   # it is cancelled all the same; only where copies went is unknown
            copies = ["other places I can't list"]
        until = dt.datetime.fromisoformat(s.record["expires_at"]).astimezone(dt.timezone(dt.timedelta(hours=8)))   # type: ignore[index]
        line = f"Hermes's own copy of the approval for {s.target} ({s.record_id}) is cancelled and can't be used again."
        if copies:
            line += (f" But a signed copy already went to {' and '.join(copies)}, and I can't recall that: another agent may "
                     f"have acted on it, or still can until {until:%H:%M} AWST.")
        else:
            line += " No copy was confirmed as delivered, though one that failed to send may still have arrived."
        if store.was_answered(s.request_id):
            line += " The command waiting in Hermes was also answered with its button or /approve, so it may already have run."
        issue_id = getattr(known.get(s.request_id), "issue_id", "")
        try:
            if not issue_id or not config.paperclip_endpoint:
                raise LookupError("task unknown")
            note = (f"The owner took back approval {s.record_id} at {now.isoformat()}. Do not act on it. "
                    "This note is not signed and approves nothing.")
            post(_paperclip_comment_url(config.paperclip_endpoint, issue_id), _auth_headers(config.paperclip_token_env),
                 json.dumps({"body": note}).encode("utf-8"), config.http_timeout_s)
            line += " I left a note on the task saying you took it back."
        except Exception as exc:
            logger.warning("Owner approval withdrawal note not posted (err=%s)", type(exc).__name__)
            line += " I could not leave a note on the task, so tell the agent yourself if it matters."
        said.append(line)
    return IntakeOutcome(status="withdrawn", code="withdrawn", reply_text="\n\n".join(said))


def _with_live_action(store: PendingRequestStore, request_id: str, kwargs: dict[str, Any]) -> dict[str, Any]:
    if kwargs.get("current_action") is not None or kwargs.get("expected_digest"):
        return kwargs
    return {**kwargs, "current_action": store.current_action(request_id)}


def _take(raw_update: Any, store: PendingRequestStore, req: PendingOwnerRequest, **kwargs: Any) -> IntakeOutcome:
    message_id = _id_str(_get_field(_unwrap_raw_telegram_message(raw_update)[0], "message_id"))
    with _RECORDS_LOCK:
        outcome = handle_telegram_update(
            raw_update, req, said_no=store.no_after(message_id, req.chat_id, req.request_id),
            **_with_live_action(store, req.request_id, kwargs),
        )
        if outcome.status == "accepted":
            store.decide(req.request_id)
    return outcome


def handle_chat_update(
    raw_update: Any,
    store: PendingRequestStore,
    *,
    config: OwnerIntakeConfig,
    **kwargs: Any,
) -> Optional[IntakeOutcome]:
    """Pick the pending request for a raw update and process it.

    Returns ``None`` when the message is not ours to take (nothing pending, or it neither replies to
    a pending request nor looks like a yes/no); it then goes on to the agent as normal. With several
    pending requests and no matching reply-to, a yes/no is declined as ``ambiguous-pending``.
    """
    try:
        withdrawn = handle_withdrawal(raw_update, store, config=config, **kwargs)
        if withdrawn is not None:
            return withdrawn
        chat_id = extract_chat_id(raw_update)
        reply_to = extract_reply_to_message_id(raw_update)
        sel = store.select_for_chat("telegram", chat_id, reply_to_message_id=reply_to)
        if sel.pending is None and not sel.ambiguous:
            return None
        msg, _ = _unwrap_raw_telegram_message(raw_update)
        text = _get_field(msg, "text")
        replies_to_pending = bool(reply_to) and sel.pending is not None and reply_to in (
            sel.pending.ask_message_id,
            sel.pending.request_id,
        )
        if not replies_to_pending and _answers_only_ask(raw_update, sel):
            outcome = _take(raw_update, store, sel.pending, config=config, pending_count=1, answers_only_ask=True, **kwargs)
            if outcome.status in ("accepted", "delivery_failed"):
                return outcome
        if not replies_to_pending and not looks_like_yes_no(text):
            return None
        if not replies_to_pending and not sel.ambiguous and _is_bare_affirmative(text):
            # Bare ok/yes/sure without a direct reply link is normal chat (neither yes nor no).
            return None
        if not replies_to_pending and isinstance(text, str) and _NO_START_RE.match(text):
            verdict, named = _read_no(text, _asked(store.known_requests(chat_id).values()), None)
            if not verdict or reply_to and not named and not _is_topic_root(msg):
                return None   # "don't forget the milk", or his answer to some other message
        if sel.ambiguous:
            unlinked_cond_or_q = isinstance(text, str) and (
                "?" in text
                or bool(re.search(r"\b(?:but|if|once|when|not|don'?t|won'?t|can'?t|which|whether)\b", text, re.IGNORECASE))
            )
            if unlinked_cond_or_q:
                return None
            candidates = [
                req
                for req in store.list_pending()
                if req.channel == "telegram" and req.chat_id == chat_id and _names_request(text, req, allow_step_only=False)
            ]
            if len(candidates) == 1:
                chosen = candidates[0]
                return _take(raw_update, store, chosen, config=config, pending_count=1, **kwargs)
            if not is_bare_yes_no(text) and not (
                isinstance(text, str)
                and re.match(
                    r"^\s*(?:i\s+approve|yes,?\s+go\s+ahead|yes,?\s+no\s+need\s+to\s+ask(?:\s+me)?\s+again"
                    r"|please\s+(?:merge|approve|go\s+ahead|proceed))\b",
                    text.strip(),
                    re.IGNORECASE,
                )
            ):
                return None
            logger.info("Owner approval intake declined (code=ambiguous-pending)")
            return IntakeOutcome(
                status="declined",
                code="ambiguous-pending",
                reply_text=(
                    "Several approval requests are pending. Reply directly to the one you mean "
                    "so I can record the right approval."
                ),
            )
        return _take(raw_update, store, sel.pending, config=config, pending_count=max(sel.pending_count, 1), **kwargs)
    except Exception as exc:
        logger.warning("Owner approval intake unavailable (code=unexpected-error, err=%s)", type(exc).__name__)
        return IntakeOutcome(status="unavailable", code="unexpected-error")
