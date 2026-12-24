"""Shared Items 11 & 12 phrase matrix tests for agent/owner_approval_intake.py."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent import owner_approval_intake as oai

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "approval_phrase_matrix.json"
NOW = dt.datetime(2026, 12, 19, 10, 30, 0, tzinfo=dt.timezone.utc)


def _bind_owner_checks(runner):
    """Give a stand-in runner the gateway's own approval checks."""
    from gateway.run_busy import GatewayBusySessionMixin as Busy
    runner._OWNER_CHECK_WAIT_S = Busy._OWNER_CHECK_WAIT_S
    for name in ("_offer_owner_message", "_withdraw_owner_approval", "_tell_owner"):
        setattr(runner, name, getattr(Busy, name).__get__(runner))


def _find_ai_rules_dir() -> str:
    for env_key in ("AI_RULES_DIR", "AI_RULES_GUARD_DIR"):
        candidate = os.environ.get(env_key, "").strip()
        if candidate and (Path(candidate) / "channel_approval.py").is_file():
            return candidate
    return ""


AI_RULES_DIR = _find_ai_rules_dir()
requires_ai_rules = pytest.mark.skipif(not AI_RULES_DIR, reason="set AI_RULES_DIR")


def _write_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


@pytest.fixture
def env(tmp_path: Path):
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    owner = data["synthetic_owner_id"]
    key_path = tmp_path / "key.pem"
    _write_key(key_path)
    allow_path = tmp_path / "allow.json"
    allow_path.write_text(json.dumps({"telegram": [owner]}), encoding="utf-8")
    store_path = tmp_path / "records.jsonl"
    sent: list[dict[str, Any]] = []
    cfg = oai.OwnerIntakeConfig(
        enabled=True,
        taken_by="hermes-local",
        ai_rules_path=AI_RULES_DIR,
        allowlist_path=str(allow_path),
        signing_key_path=str(key_path),
        key_id="k1",
        record_store_path=str(store_path),
        paperclip_endpoint="https://paperclip.example.invalid",
        bot_ids=(data["synthetic_bot_id"],),
    )
    return SimpleNamespace(data=data, owner=owner, cfg=cfg, sent=sent, store_path=store_path)


def _tg_msg(text: str, *, owner: str, msg_id: int, date_epoch: int, reply_to_msg_id: str = "", **kw: Any) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "message_id": msg_id,
        "from": {"id": kw.get("sender_id", owner), "is_bot": False},
        "chat": {"id": kw.get("chat_id", owner), "type": "private"},
        "date": date_epoch,
        "text": text,
    }
    if reply_to_msg_id:
        msg["reply_to_message"] = {"message_id": reply_to_msg_id}
    if kw.get("forwarded"):
        msg["forward_origin"] = {"type": "user", "date": date_epoch - 10}
    if kw.get("via_bot"):
        msg["via_bot"] = {"id": int(kw.get("bot_id", "555555555")), "is_bot": True}
    if kw.get("edited"):
        msg["edit_date"] = date_epoch + 1
    return {"update_id": 1000 + msg_id, "message": msg}


def test_bare_yes_without_reply_is_normal_chat_not_approval(env):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(
        oai.PendingOwnerRequest(
            request_id="req1",
            channel="telegram",
            chat_id=env.owner,
            asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
            target="pr-12",
            step="merge",
            question="Merge PR 12?",
            asked_by="hermes-local",
            issue_id="JOSA-9999",
            ask_message_id="40",
        )
    )
    for idx, word in enumerate(("ok", "yes", "sure"), start=1):
        upd = _tg_msg(word, owner=env.owner, msg_id=idx, date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
        assert oai.handle_chat_update(upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW) is None, word
    assert len(store.list_pending()) == 1


@requires_ai_rules
@pytest.mark.parametrize("text", ["yes, send wa-health-mail reply to Dr Smith", "yes, send the WA Health reply for wa-health-mail",
                                  "yes, send reply wa-health-mail but wait"])
def test_words_beyond_the_ask_never_approve_a_hard_line(env, text):
    if not hasattr(oai.load_channel_approval(AI_RULES_DIR), "hard_line_words"):
        pytest.skip("needs the ai-rules version that accepts only the words of the ask")
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-extra", channel="telegram", chat_id=env.owner, asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
        target="wa-health-mail", step="send-reply", question="Send the WA Health reply to Dr Smith?", asked_by="hermes-local",
        issue_id="JOSA-9999", hard_line="wa-health-send", ask_message_id="77"))
    msg = _tg_msg(text, owner=env.owner, msg_id=121, date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()), reply_to_msg_id="77")
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is not None and out.status == "declined" and not env.sent


@requires_ai_rules
def test_shared_phrase_matrix_via_handle_chat_update(env):
    import inspect
    ca = oai.load_channel_approval(AI_RULES_DIR)
    if "expected_digest" not in inspect.signature(ca.take_approval).parameters:
        pytest.skip("full phrase matrix requires the ai-rules version with request digests")
    base = env.data["base_request"]
    owner = env.owner
    for idx, case in enumerate(env.data["cases"], start=1):
        store = oai.PendingRequestStore(clock=lambda: NOW)
        asked_at = (NOW - dt.timedelta(hours=2) if case.get("expired") else NOW - dt.timedelta(minutes=2)).isoformat()
        req_kwargs: dict[str, Any] = dict(
            request_id=base["request_id"],
            channel="telegram",
            chat_id=owner,
            asked_at=asked_at,
            target=case.get("target", base["target"]),
            step=case.get("step", base["step"]),
            question=case.get("question", base["question"]),
            asked_by="hermes-local",
            issue_id="JOSA-9999",
            hard_line=case.get("hard_line", base["hard_line"]),
            ask_message_id="40",
        )
        if case.get("expired"):
            req_kwargs["expires_at"] = (NOW - dt.timedelta(minutes=5)).isoformat()
        if "action_digest" in case:
            req_kwargs["action_digest"] = case["action_digest"]
        if "expected_digest" in case:
            req_kwargs["expected_digest"] = case["expected_digest"]
        store.register(oai.PendingOwnerRequest(**req_kwargs))
        if case.get("pending_count", 1) > 1:
            store.register(
                oai.PendingOwnerRequest(
                    request_id="req2",
                    channel="telegram",
                    chat_id=owner,
                    asked_at=asked_at,
                    target="other-svc",
                    step="restart",
                    question="Restart other service?",
                    asked_by="hermes-local",
                    issue_id="JOSA-9998",
                    ask_message_id="41",
                )
            )
        reply_msg_id = "40" if case.get("reply_to") == "req1" else ("99" if case.get("reply_to") else "")
        sent_epoch = int((NOW + dt.timedelta(seconds=case.get("sent_offset_s", -60))).timestamp())
        upd = _tg_msg(
            case["text"],
            owner=owner,
            msg_id=idx,
            date_epoch=sent_epoch,
            reply_to_msg_id=reply_msg_id,
            sender_id=case.get("sender_id", owner),
            chat_id=case.get("chat_id", owner),
            forwarded=case.get("forwarded", False),
            via_bot=case.get("via_bot", False),
            bot_id=env.data["synthetic_bot_id"],
            edited=case.get("edited", False),
        )
        # Fresh record store per case so matrix checks phrase/event rules independently.
        case_store = env.store_path.parent / f"records-{idx}.jsonl"
        case_cfg = oai.OwnerIntakeConfig(**{**env.cfg.__dict__, "record_store_path": str(case_store)})
        outcome = oai.handle_chat_update(
            upd,
            store,
            config=case_cfg,
            inbound=case.get("inbound", True),
            paperclip_sink=env.sent.append,
            now=NOW,
            **({"expected_digest": case["expected_digest"]} if "expected_digest" in case else {}),
        )
        if case["expect"] == "accept":
            assert outcome is not None and outcome.status == "accepted", case["id"]
            assert outcome.record["risk"] == case["risk"], case["id"]
        else:
            # Bare unlinked words return None (treated as normal chat); all other refusals return declined.
            assert outcome is None or outcome.status == "declined", f"{case['id']}: {outcome}"
            assert not case_store.exists() or case_store.read_text(encoding="utf-8").strip() == "", case["id"]


def test_two_waiting_requests_refuse_unlinked_i_approve(env):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    for rid, mid, target in (("req1", "40", "pr-12"), ("req2", "41", "other-svc")):
        store.register(
            oai.PendingOwnerRequest(
                request_id=rid,
                channel="telegram",
                chat_id=env.owner,
                asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
                target=target,
                step="merge",
                question=f"Approve {target}?",
                asked_by="hermes-local",
                issue_id="JOSA-9999",
                ask_message_id=mid,
            )
        )
    upd = _tg_msg("I approve", owner=env.owner, msg_id=10, date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
    outcome = oai.handle_chat_update(upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert outcome is not None and outcome.status == "declined" and outcome.code == "ambiguous-pending"
    assert len(store.list_pending()) == 2


def test_two_waiting_requests_conditional_naming_passes_through_to_agent(env):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    for rid, mid, target in (("req1", "40", "pr-12"), ("req2", "41", "other-svc")):
        store.register(
            oai.PendingOwnerRequest(
                request_id=rid,
                channel="telegram",
                chat_id=env.owner,
                asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
                target=target,
                step="merge",
                question=f"Approve {target}?",
                asked_by="hermes-local",
                issue_id="JOSA-9999",
                ask_message_id=mid,
            )
        )
    upd = _tg_msg(
        "yes, but first tell me whether PR 12 is ready",
        owner=env.owner,
        msg_id=11,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
    )
    assert oai.handle_chat_update(upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW) is None
    assert len(store.list_pending()) == 2


@requires_ai_rules
def test_register_from_approval_prompt_populates_and_verifies_action_digest(env):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    rid = oai.register_from_approval_prompt(
        config=env.cfg,
        platform="telegram",
        chat_type="private",
        chat_id=env.owner,
        question="Merge PR 12?",
        target="pr-12",
        step="merge",
        risk="low",
        issue_id="JOSA-9999",
        asked_by="hermes-local",
        ask_message_id="77",
        command="gh pr merge 12",
        store=store,
        now=NOW - dt.timedelta(minutes=2),
    )
    assert rid is not None
    req = next(r for r in store.list_pending() if r.request_id == rid)
    assert req.action_digest.startswith("sha256:") and req.expected_digest == ""
    upd = _tg_msg(
        "yes, go ahead",
        owner=env.owner,
        msg_id=88,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
        reply_to_msg_id="77",
    )
    # Missing live current_action/expected_digest on a digest-bound request fails closed.
    missing_live = oai.handle_chat_update(upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert missing_live is not None and missing_live.status == "declined" and missing_live.code == "request-changed"
    # Changed action supplied at intake time is refused with request-changed (even though stored prompt was untouched).
    changed_action = dict(
        channel="telegram",
        chat_id=env.owner,
        target="pr-12",
        step="merge",
        question="Merge PR 12?",
        hard_line=None,
        command="gh pr merge 99",
    )
    bad = oai.handle_chat_update(
        upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW, current_action=changed_action
    )
    assert bad is not None and bad.status == "declined" and bad.code == "request-changed"
    # Free-text PR mention inside question must NOT authorize replying for that PR when authoritative target differs.
    q_store = oai.PendingRequestStore(clock=lambda: NOW)
    q_store.register(oai.PendingOwnerRequest(
        request_id="req-qctx",
        channel="telegram",
        chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
        target="BigSimmo/ai-rules#12",
        step="merge",
        question="Merge BigSimmo/ai-rules#12 (not BigSimmo/other#99)?",
        asked_by="hermes-local",
        issue_id="JOSA-9999",
        ask_message_id="78",
    ))
    q_msg = _tg_msg(
        "yes, merge BigSimmo/other#99",
        owner=env.owner,
        msg_id=91,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
        reply_to_msg_id="78",
    )
    q_bad = oai.handle_chat_update(q_msg, q_store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert q_bad is not None and q_bad.status == "declined" and q_bad.code == "target-mismatch"
    # Direct reply naming a different PR (or wrong repo#PR) is refused with target-mismatch.
    wrong_pr = _tg_msg(
        "yes, merge PR 99",
        owner=env.owner,
        msg_id=89,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
        reply_to_msg_id="77",
    )
    wrong = oai.handle_chat_update(
        wrong_pr, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW,
        current_action={**changed_action, "command": "gh pr merge 12"},
    )
    assert wrong is not None and wrong.status == "declined" and wrong.code == "target-mismatch"
    wrong_repo = _tg_msg(
        "yes, merge BigSimmo/other-repo#12",
        owner=env.owner,
        msg_id=90,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
        reply_to_msg_id="77",
    )
    wrong_r = oai.handle_chat_update(
        wrong_repo, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW,
        current_action={**changed_action, "command": "gh pr merge 12"},
    )
    assert wrong_r is not None and wrong_r.status == "declined" and wrong_r.code == "target-mismatch"
    # Matching current_action passed at intake time is accepted cleanly (works on both ai-rules main and #780).
    matching_action = {**changed_action, "command": "gh pr merge 12"}
    ok = oai.handle_chat_update(
        upd, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW, current_action=matching_action
    )
    assert ok is not None and ok.status == "accepted"


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize(
    "wrapped",
    ["<{}>", "({})", "[{}]", "{{{}}}", "{}!", "{}:", '"{}" ok', "'{}' ok", "`{}`", "{}>"],
)
def test_delimited_pr_url_target_binding_in_both_dependency_modes(env, monkeypatch, force_compat, wrapped):
    if force_compat:
        # Present the pre-#780 signature so only the local compatibility parser can see the conflict.
        ca = oai.load_channel_approval(AI_RULES_DIR)
        real_take = ca.take_approval

        def legacy_take(ev, pending, *, taken_by, allowlist, signer, store, sinks, key_id, bot_ids, now):
            return real_take(ev, pending, taken_by=taken_by, allowlist=allowlist, signer=signer,
                             store=store, sinks=sinks, key_id=key_id, bot_ids=bot_ids, now=now)

        monkeypatch.setattr(ca, "take_approval", legacy_take)
        monkeypatch.setattr(ca, "check_event", lambda *a, **k: "low", raising=False)
        monkeypatch.setattr(oai, "load_channel_approval", lambda _p: ca)
    url = "https://github.com/BigSimmo/ai-rules/pull/{}"
    conflict = wrapped.format(url.format(99))
    assert oai._explicit_target_conflict(
        conflict, SimpleNamespace(target="BigSimmo/ai-rules#12")
    )
    assert not oai._explicit_target_conflict(
        wrapped.format(url.format(12)), SimpleNamespace(target="BigSimmo/ai-rules#12")
    )
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-url", channel="telegram", chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target="BigSimmo/ai-rules#12",
        step="merge", question="Merge BigSimmo/ai-rules#12?", asked_by="hermes-local",
        issue_id="JOSA-9999", ask_message_id="77",
    ))
    msg = _tg_msg(f"yes, merge {conflict}", owner=env.owner, msg_id=88,
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()), reply_to_msg_id="77")
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is not None and out.status == "declined"
    # Quoted words are refused as quotes before the target check by newer ai-rules; either way nothing is signed.
    if force_compat or wrapped[0] not in "\"'":
        assert out.code == "target-mismatch"
    assert env.sent == []


def test_pr_reference_table():
    """Matches ai-rules fail-closed PR reference table (including scheme-less and ambiguous links)."""
    req = SimpleNamespace(target="BigSimmo/ai-rules#12", step="merge")
    url = "https://github.com/BigSimmo/ai-rules/pull/"
    same = (
        "PR 12", "PR #12", "pr-12", "#12", "12", "ai-rules#12", "BigSimmo/ai-rules#12", "BigSimmo/ai-rules PR 12",
        "pull request 12", url + "12", "<" + url + "12>", "[PR 12](" + url + "12)", url + "12/files#diff-1",
        "github.com/BigSimmo/ai-rules/pull/12.", "**" + url + "12**", "in BigSimmo/ai-rules",
    )
    other = (
        "PR 99", "PR#99", "#99", "99", "**PR** 99", "PR\u200b99", "PR \uff19\uff19", "PR \\#99",
        "pull request number 99", "pull/99", "PRs 12 and 99", "#12, #99", "PR 12 and 99", "PR 12-99", "PR 12a",
        "PR twelve", "the other PR", "other#12", "Someone/ai-rules#12", "BigSimmo/other PR 12",
        "hermes-agent PR 12", "BigSimmo/other", "BigSimmo/other/pull/12",
        "<" + url + "99>", "<" + url.replace("ai-rules", "other") + "12>", "[PR 12](" + url + "99)",
        "[" + url + "12](" + url + "99)", "(" + url + "99)", "`" + url + "99`", url + "99|PR 12",
        "HTTPS://GitHub.com/BigSimmo/ai-rules/pull/99", "github.com/BigSimmo/ai-rules/pull/99",
        "https://api.github.com/repos/BigSimmo/ai-rules/pulls/12", url.replace("/pull/", "/pull%2F") + "12",
        "https://github.com@evil.example/BigSimmo/ai-rules/pull/12", "https://github.com/BigSimmo/ai-rules",
        "https://bit.ly/abc", "bit.ly/abc", url + "12..99", url + "12abc",
    )
    for text in same:
        assert not oai._explicit_target_conflict(f"yes, merge {text}", req), text
    for text in other:
        assert oai._explicit_target_conflict(f"yes, merge {text}", req), text


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize(
    "text,target,step,hard_line,expect_accept",
    [
        ("yes, prod-db", "prod-db", "delete", "unrecoverable-delete", False),
        ("yes, restart prod-db", "prod-db", "delete", "unrecoverable-delete", False),
        ("yes, delete-guard", "delete-guard", "delete", "unrecoverable-delete", False),
        ("yes, delete-guard delete-guard", "delete-guard", "delete", "unrecoverable-delete", False),
        ("yes, delete prod-db", "prod-db", "delete", "unrecoverable-delete", True),
        ("yes, delete delete-guard", "delete-guard", "delete", "unrecoverable-delete", True),
        ("yes, wa-health-mail", "wa-health-mail", "send-reply", "wa-health-send", False),
        ("yes, draft wa-health-mail reply", "wa-health-mail", "send-reply", "wa-health-send", False),
        ("yes, send wa-health-mail reply", "wa-health-mail", "send-reply", "wa-health-send", False),
        ("yes, draft wa-health-mail reply to Dr Smith", "wa-health-mail", "send-reply", "wa-health-send", False),
        ("yes, send reply wa-health-mail", "wa-health-mail", "send-reply", "wa-health-send", True),
        ("yes, prod-db", "prod-db", "exec-approval", "unrecoverable-delete", False),
        ("yes, exec approval prod-db", "prod-db", "exec approval", "unrecoverable-delete", False),
        ("yes, exec approval prod-db", "prod-db", "EXEC_APPROVAL", "unrecoverable-delete", False),
        ("yes, hermes exec prod-db", "prod-db", "hermes exec", "unrecoverable-delete", False),
        ("yes, run action prod-db", "prod-db", "run-action", "unrecoverable-delete", False),
        ("yes, approval step prod-db", "prod-db", "approval step", "unrecoverable-delete", False),
        ("yes, exec run prod-db", "prod-db", "exec-run", "unrecoverable-delete", False),
    ],
)
def test_hard_line_requires_matching_operation_and_exact_target_via_handle_chat_update(
    env, monkeypatch, force_compat, text, target, step, hard_line, expect_accept
):
    if force_compat:
        ca = oai.load_channel_approval(AI_RULES_DIR)
        real_take = ca.take_approval

        def legacy_take(ev, pending, *, taken_by, allowlist, signer, store, sinks, key_id, bot_ids, now):
            return real_take(ev, pending, taken_by=taken_by, allowlist=allowlist, signer=signer,
                             store=store, sinks=sinks, key_id=key_id, bot_ids=bot_ids, now=now)

        monkeypatch.setattr(ca, "take_approval", legacy_take)
        monkeypatch.setattr(ca, "check_event", lambda *a, **k: "hard_line", raising=False)
        monkeypatch.setattr(oai, "load_channel_approval", lambda _p: ca)
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-hl-op",
        channel="telegram",
        chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
        target=target,
        step=step,
        question=f"{step} {target}?",
        asked_by="hermes-local",
        issue_id="JOSA-9999",
        hard_line=hard_line,
        ask_message_id="77",
    ))
    msg = _tg_msg(
        text,
        owner=env.owner,
        msg_id=120,
        date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()),
        reply_to_msg_id="77",
    )
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is not None
    if expect_accept:
        assert out.status == "accepted"
        assert out.record is not None and out.record["risk"] == "hard_line"
        assert len(env.sent) == 1
    else:
        assert out.status == "declined"
        # A recipient the ask never named may be refused as such before the hard-line wording check.
        codes = {"hard-line-needs-explicit-words"} | ({"target-mismatch"} if "Dr Smith" in text else set())
        assert out.code in codes
        assert out.record is None
        assert env.sent == []


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize("hard_line", [None, "patient-data"], ids=["low", "hard"])
@pytest.mark.parametrize(
    "text,expect_accept",
    [
        ("yes send discharge-summary to Dr Jones", False),
        ("yes send discharge-summary to Dr Smith and Dr Jones", False),
        ("yes send discharge-summary to jones@example.invalid", False),
        ("yes send discharge-summary to Dr Smith", False),   # the name is only in the question: asked again
        ("yes, send it to Dr Smith", False),
        ("yes send discharge-summary", True),
    ],
)
def test_a_named_recipient_is_asked_again(env, monkeypatch, force_compat, hard_line, text, expect_accept):
    """Review 23 Dec 2026: "to Dr Jones" never approves "Send discharge-summary to Dr Smith?", even as a hard line."""
    if force_compat:
        ca = oai.load_channel_approval(AI_RULES_DIR)
        real_take = ca.take_approval

        def legacy_take(ev, pending, *, taken_by, allowlist, signer, store, sinks, key_id, bot_ids, now):
            return real_take(ev, pending, taken_by=taken_by, allowlist=allowlist, signer=signer,
                             store=store, sinks=sinks, key_id=key_id, bot_ids=bot_ids, now=now)

        monkeypatch.setattr(ca, "take_approval", legacy_take)
        monkeypatch.setattr(ca, "check_event", lambda *a, **k: "hard_line" if hard_line else "low", raising=False)
        monkeypatch.setattr(oai, "load_channel_approval", lambda _p: ca)
    if "jones" in text.lower():
        # Hermes's own rules refuse another recipient even when the shared check is skipped.
        req = SimpleNamespace(target="discharge-summary", step="send", question="Send discharge-summary to Dr Smith?")
        assert oai._recipient_conflict(text, req)
        assert not oai._is_plain_approval(text, req)
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-recipient",
        channel="telegram",
        chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(),
        target="discharge-summary",
        step="send",
        question="Send discharge-summary to Dr Smith?",
        asked_by="hermes-local",
        issue_id="JOSA-9999",
        hard_line=hard_line,
        ask_message_id="78",
    ))
    msg = _tg_msg(text, owner=env.owner, msg_id=121,
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()), reply_to_msg_id="78")
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is not None
    if expect_accept:
        assert out.status == "accepted"
        assert out.record is not None and out.record["risk"] == ("hard_line" if hard_line else "low")
    else:
        assert out.status == "declined"
        assert out.record is None
        assert env.sent == []


@requires_ai_rules
@pytest.mark.parametrize("hard_line", [None, "patient-data"], ids=["low", "hard"])
@pytest.mark.parametrize("question,wrong", [
    ("Send letter from Dr Jones to Dr Smith?", "yes, send letter to Dr Jones"),
    ("Send letter about Mr Brown to smith@example.invalid?", "yes, send letter to Mr Brown"),
    ("Reply to Dr Jones, send letter to Dr Smith?", "yes, send letter to Dr Jones"),
    ("Send letter from Dr Jones to Jane Smith <smith@example.invalid>?", "yes, send letter to Dr Jones"),
    ("Send letter to: Dr Smith from: Dr Jones?", "yes, send letter to Dr Jones"),
    ("Send Dr Smith the letter from Dr Jones?", "yes, send letter to Dr Jones"),
    ("Send letter from Dr Jones to Associate Professor Smith?", "yes, send letter to Dr Jones"),
    ("Send letter to Jane Smith from Dr Jones?", "yes, send letter to Dr Jones"),
    ("Reply to Dr Jones, send Jane Smith the letter?", "yes, send letter to Dr Jones"),
    ("Send Jane Smith the letter to Dr Jones?", "yes, send letter to Dr Jones"),
    ("Send letter to Dr Smith and Dr Jones?", "yes, send letter to Dr Jones"),
])
def test_someone_named_but_not_the_recipient_never_counts(env, hard_line, question, wrong):
    """Review 24 Dec 2026: the sender or subject named in the ask is not who it goes to."""
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-from", channel="telegram", chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target="letter", step="send", question=question,
        asked_by="hermes-local", issue_id="JOSA-9999", hard_line=hard_line, ask_message_id="79"))
    msg = _tg_msg(wrong, owner=env.owner, msg_id=122,
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()), reply_to_msg_id="79")
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is not None and out.status == "declined" and out.record is None and not env.sent


@requires_ai_rules
@pytest.mark.parametrize("other", ["Send letter to Dr Brown and Dr Jones?", "Send letter to Dr Jones?", "Send letter?"])
def test_a_person_named_without_a_reply_never_picks_between_waiting_requests(env, other):
    store = oai.PendingRequestStore(clock=lambda: NOW)
    for n, question in enumerate(("Send letter to Jane Smith from Dr Jones?", other)):
        store.register(oai.PendingOwnerRequest(
            request_id=f"req-{n}", channel="telegram", chat_id=env.owner,
            asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target="letter", step="send", question=question,
            asked_by="hermes-local", issue_id="JOSA-9999", ask_message_id=str(80 + n)))
    msg = _tg_msg("yes, send letter to Dr Jones", owner=env.owner, msg_id=123,
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is None or out.status == "declined"
    assert not env.sent


@pytest.mark.parametrize("target,step,question,text,conflict", [
    ("letter", "send", "Send the letter to Dr Smith?", "yes, send letter", False),
    ("letter", "send", "Send the letter to Dr Smith?", "yes, send letter to Dr Smith", True),
    ("letter", "send", "Send letter to smith@example.invalid?", "yes, send letter to smith@example.invalid", True),
    ("Dr Jones letter", "send", "Send Dr Jones letter to Dr Smith?", "yes, send Dr Jones letter", False),
    ("Dr Jones letter", "send", "Send Dr Jones letter to Dr Smith?", "yes, send Dr Jones letter to Dr Brown", True),
    ("letter to Dr Smith", "send", "Send letter to Dr Smith?", "yes, send letter to Dr Smith", False),
    ("letter to Dr Smith", "send", "Send letter to Dr Smith?", "yes, send letter to Dr Jones", True),
    ("Dr Jones", "send letter", "Send letter from Dr Jones to Dr Smith?", "yes, send letter to Dr Jones", True),
    ("Dr Jones clinic", "send letter", "Send letter from Dr Jones clinic to Dr Smith?",
     "yes, send letter to the Dr Jones clinic", True),
    ("jones@example.invalid", "forward", "Forward jones@example.invalid to smith@example.invalid?",
     "yes, forward to: jones@example.invalid", True),
    ("referral to Dr Jones", "send", "Send referral to Dr Jones to Jane Smith?", "yes, send to Dr Jones", True),
])
def test_a_person_may_be_named_only_inside_the_exact_target(target, step, question, text, conflict):
    req = SimpleNamespace(target=target, step=step, question=question)
    assert oai._is_plain_approval(text, req) is not conflict


@pytest.mark.parametrize("target,text,plain", [
    ("acme/app#12 acme/web#12", "yes, merge acme/app#12", False),
    ("acme/app#12 acme/web#12", "yes, merge PR 12", False),
    ("acme/app#12 acme/web#12", "yes, merge acme/app#12 acme/web#12", True),
    ("acme/app#12 acme/web#13", "yes, merge PR 12", False),
    ("acme/app#12", "yes, merge PR 12", True),
    ("pr-12", "yes, merge acme/app#12", False),
])
def test_part_of_a_two_part_ask_is_not_a_yes_to_both(target, text, plain):
    req = SimpleNamespace(target=target, step="merge", question="Merge both?", hard_line=None)
    assert (oai._is_plain_approval(text, req) and not oai._explicit_target_conflict(text, req)) is plain


@pytest.mark.parametrize("target,step,text,plain", [
    ("Jane Smith", "send letter", "yes, send letter to Jane Smith", False),
    ("Jones clinic", "send letter", "yes, send letter to the Jones clinic", False),
    ("Dr Jones", "send letter", "yes, send Dr Jones the letter", False),
    ("Jane Smith", "send letter", "yes, send Jane Smith the letter", False),
    ("Dr Jones", "send letter to GP", "yes, send letter to Dr Jones", False),
    ("Dr Jones", "send-letter-to-gp", "yes, send letter to Dr Jones", False),
    ("Smith", "send letter to GP", "yes, send letter to Smith", False),
    ("prod-db", "copy to staging", "yes, copy to prod-db", False),
    ("Dr Jones", "reply to letter", "yes, reply letter to Dr Jones", False),
    ("prod-db", "copy to staging", "yes, copy to staging prod-db", True),
    ("letter to Dr Smith", "send", "yes, send letter to Dr Smith", True),
    ("letter", "send", "yes, send letter please", True),
    ("PR 12 https://example.invalid/x", "merge", "yes, merge PR 12", False),
    ("PRs 12, 13, and 14", "merge", "yes, merge PRs 12 and 13", False),
    ("PRs 12-14", "merge", "yes, merge PR 12", False),
    ("PRs 12 13", "merge", "yes, merge PR 12", False),
    ("PR 12 and staging-db", "merge", "yes, merge PR 12", False),
    ("acme/app#12 and 13", "merge", "yes, merge acme/app#12", False),
    ("PRs 12 and 13", "merge", "yes, merge PRs 12 and 13", True),
])
def test_the_target_is_what_it_is_about_and_all_of_it(target, step, text, plain):
    req = SimpleNamespace(target=target, step=step, question="?", hard_line=None)
    assert (oai._is_plain_approval(text, req) and not oai._explicit_target_conflict(text, req)) is plain


def _legacy_dependency(monkeypatch):
    """Present the pre-#780 signature with no upstream checks, so only the local rules can refuse."""
    ca = oai.load_channel_approval(AI_RULES_DIR)
    real_take = ca.take_approval

    def legacy_take(ev, pending, *, taken_by, allowlist, signer, store, sinks, key_id, bot_ids, now):
        return real_take(ev, pending, taken_by=taken_by, allowlist=allowlist, signer=signer,
                         store=store, sinks=sinks, key_id=key_id, bot_ids=bot_ids, now=now)

    monkeypatch.setattr(ca, "take_approval", legacy_take)
    monkeypatch.setattr(ca, "check_event", lambda *a, **k: "low", raising=False)
    monkeypatch.setattr(oai, "load_channel_approval", lambda _p: ca)


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize("linked", [True, False], ids=["linked", "unlinked"])
@pytest.mark.parametrize(
    "text",
    [
        "approve delete prod-db-backup",
        "approve delete old-prod-db",
        "approve delete billing-prod-db",
        "approve delete staging-db instead of prod-db",
        "yes but keep prod-db, delete staging-db",
        "approve delete prod-db, actually keep it",
        "approve delete prod-db if the backup succeeded",
        "ok delete prod-db?",
        "approve delete prod-db unless it has data",
        "\"approve delete prod-db\"",
        "> approve delete prod-db",
        "Josh said: approve delete prod-db",
        "approve delete prod-db and staging-db",
        "approve delete prod-db replica",
    ],
)
def test_destructive_reply_must_be_plain(env, monkeypatch, force_compat, linked, text):
    if force_compat:
        _legacy_dependency(monkeypatch)
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-d", channel="telegram", chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target="prod-db", step="delete",
        question="Delete prod-db?", asked_by="hermes-local", issue_id="JOSA-9999",
        hard_line="unrecoverable-delete", ask_message_id="77",
    ))
    msg = _tg_msg(text, owner=env.owner, msg_id=130, reply_to_msg_id="77" if linked else "",
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is None or out.status == "declined", out
    assert env.sent == []


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize(
    "text",
    [
        "approve merge PR 12 if tests pass",
        "ok merge PR 12?",
        "yes, merge PR 12 unless CI is red",
        "\"yes, merge PR 12\"",
        "yes, merge PR 12 but not yet",
        ":approve merge PR 12 on other repo",
    ],
)
def test_doubtful_reply_is_declined_for_any_request(env, monkeypatch, force_compat, text):
    if force_compat:
        _legacy_dependency(monkeypatch)
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-m", channel="telegram", chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target="pr-12", step="merge",
        question="Merge PR 12?", asked_by="hermes-local", issue_id="JOSA-9999", ask_message_id="77",
    ))
    msg = _tg_msg(text, owner=env.owner, msg_id=131, reply_to_msg_id="77",
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is None or out.status == "declined", out
    assert env.sent == []


@requires_ai_rules
@pytest.mark.parametrize("force_compat", [False, True], ids=["installed", "compat"])
@pytest.mark.parametrize("linked", [True, False], ids=["linked", "unlinked"])
@pytest.mark.parametrize(
    "text,target,step",
    [
        ("yes deploy prod-db-backup", "prod-db", "deploy"),
        ("yes deploy prod\u2011db\u2011backup", "prod-db", "deploy"),
        ("yes deploy prod-db\u2011backup", "prod-db", "deploy"),
        ("yes merge PR 12-backup", "pr-12", "merge"),
        ("approve deploy staging and production", "staging", "deploy"),
        ("approve deploy staging tomorrow", "staging", "deploy"),
        ("approve deploy staging \U0001f6d1", "staging", "deploy"),
        ("yes skip deploy staging", "staging", "deploy"),
        ("approve merge pr-12 then delete branch", "pr-12", "merge"),
        ("yes then delete the logs", "hermes-exec", "exec-approval"),
        ("ok skip it", "hermes-exec", "exec-approval"),
        ("approve deploy prod-db and prod", "prod", "deploy"),
        ("approve deploy prod-db and prod", "prod-db", "deploy"),
    ],
)
def test_every_step_needs_a_plain_reply(env, monkeypatch, force_compat, linked, text, target, step):
    if force_compat:
        _legacy_dependency(monkeypatch)
    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="req-p", channel="telegram", chat_id=env.owner,
        asked_at=(NOW - dt.timedelta(minutes=2)).isoformat(), target=target, step=step,
        question=f"{step} {target}?", asked_by="hermes-local", issue_id="JOSA-9999", ask_message_id="77",
    ))
    msg = _tg_msg(text, owner=env.owner, msg_id=140, reply_to_msg_id="77" if linked else "",
                  date_epoch=int((NOW - dt.timedelta(minutes=1)).timestamp()))
    out = oai.handle_chat_update(msg, store, config=env.cfg, paperclip_sink=env.sent.append, now=NOW)
    assert out is None or out.status == "declined", out
    assert env.sent == []


@pytest.mark.parametrize("text", ["yes", "ok", "approve"])
def test_bare_reply_after_intake_approval_never_resolves_blocked_prompt(env, monkeypatch, text):
    import asyncio

    import tools.approval as ta
    from gateway.config import Platform
    from gateway.run_busy import GatewayBusySessionMixin as Busy

    store = oai.PendingRequestStore(clock=lambda: NOW)
    store.register(oai.PendingOwnerRequest(
        request_id="r1", channel="telegram", chat_id=env.owner, asked_at=NOW.isoformat(),
        target="pr-12", step="merge", question="Merge PR 12?", asked_by="hermes-local", issue_id="JOSA-9",
    ))
    monkeypatch.setattr(oai, "handle_telegram_update", lambda *a, **k: oai.IntakeOutcome(status="accepted"))
    msg = _tg_msg("approve merge PR 12", owner=env.owner, msg_id=150, date_epoch=int(NOW.timestamp()))
    assert oai.handle_chat_update(msg, store, config=env.cfg).status == "accepted"
    assert store.list_pending() == []
    approved: list[str] = []

    async def approve(event):
        approved.append(event.text)

    async def no_intake(event, source):
        return None

    runner = SimpleNamespace(
        _owner_approval_config=env.cfg, _owner_approval_pending_store=store,
        _plaintext_approval_words=lambda: {text: ("approve", "")}, _handle_approve_command=approve,
        _handle_deny_command=approve, _hm_owner_approval_reply=no_intake, _delivery_adapter_for=lambda s: None,
    )
    runner._owner_intake_pending = lambda source: Busy._owner_intake_pending(runner, source)
    _bind_owner_checks(runner)
    monkeypatch.setattr(ta, "has_blocking_approval", lambda key: True)
    event = SimpleNamespace(allow_gateway_control=True, text=text,
                            source=SimpleNamespace(platform=Platform.TELEGRAM, chat_id=env.owner))
    assert asyncio.run(Busy._route_plaintext_approval_while_busy(runner, event, "sk")) is False
    assert approved == []
