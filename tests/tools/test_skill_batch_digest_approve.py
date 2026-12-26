"""`/skills approve <id> <digest>` for a skill batch needs the digest shown by `/skills diff`;
bad batch file paths are refused at staging (JOSA-1165, follow-up to I72)."""
import json
from unittest.mock import patch

import pytest

SK = "---\nname: {n}\ndescription: Use when testing digests. Behavior.\n---\n# T\nStep 1.\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("HERMES_YOLO_MODE", raising=False)
    (tmp_path / "skills").mkdir()
    import tools.skill_manager_tool as smt
    importlib.reload(smt)
    import tools.write_approval as wa
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    return smt, wa, tmp_path, handle_pending_subcommand


class _Staged:
    allow = False
    blocked = False
    message = "staged"


def _ops():
    return [
        {"action": "create", "name": "demo", "content": SK.format(n="demo")},
        {"action": "write_file", "name": "demo", "file_path": "references/a.md", "file_content": "a"},
    ]


def _stage(env, ops=None):
    smt, wa, _home, _ = env
    with patch.object(wa, "evaluate_gate", return_value=_Staged()):
        r = json.loads(smt.skill_manage(action="", name="", operations=ops or _ops()))
    assert r.get("pending_id"), r
    return wa.get_pending(wa.SKILLS, r["pending_id"])


def _files(home):
    return sorted(str(p.relative_to(home)) for p in (home / "skills").rglob("*"))


def test_right_digest_applies(env):
    _smt, wa, home, handle = env
    rec = _stage(env)
    digest = rec["payload"]["manifest"]["digest"]
    out = handle(wa.SKILLS, ["approve", rec["id"], digest[:12]])
    assert "Approved 1" in out, out
    assert (home / "skills" / "demo" / "references" / "a.md").read_text() == "a"
    assert wa.get_pending(wa.SKILLS, rec["id"]) is None


def test_digest_from_diff_output_applies(env):
    _smt, wa, _home, handle = env
    rec = _stage(env)
    shown = wa.skill_pending_diff(rec).split("batch digest: ")[1][:12]
    assert "Approved 1" in handle(wa.SKILLS, ["approve", rec["id"], shown.upper()])


@pytest.mark.parametrize("extra", [[], ["deadbeefdead"], ["0" * 12], ["abc123"], ["zzzzzzzzzzzz"]])
def test_wrong_short_or_missing_digest_refused_nothing_written(env, extra):
    _smt, wa, home, handle = env
    rec = _stage(env)
    out = handle(wa.SKILLS, ["approve", rec["id"], *extra])
    assert "Approved 0" in out and "digest" in out, out
    assert _files(home) == []
    assert wa.get_pending(wa.SKILLS, rec["id"]) is not None  # still pending


def test_digest_checked_against_value_recomputed_at_apply_time(env):
    _smt, wa, home, handle = env
    d = home / "skills" / "demo"
    (d / "references").mkdir(parents=True)
    (d / "SKILL.md").write_text(SK.format(n="demo"))
    rec = _stage(env, [{"action": "write_file", "name": "demo", "file_path": "references/x.md", "file_content": "new"}])
    reviewed = rec["payload"]["manifest"]["digest"][:12]
    (d / "references" / "x.md").write_text("changed behind the reviewer")  # disk drift changes the recomputed digest
    out = handle(wa.SKILLS, ["approve", rec["id"], reviewed])
    assert "Approved 0" in out and "refused" in out, out
    assert (d / "references" / "x.md").read_text() == "changed behind the reviewer"


def test_apply_skill_pending_itself_refuses_wrong_digest(env):
    smt, _wa, home, _ = env
    rec = _stage(env)
    out = json.loads(smt.apply_skill_pending(rec["payload"], reviewed_digest="1" * 12))
    assert out["success"] is False and "refused" in out["error"]
    assert _files(home) == []


def test_approve_all_does_not_apply_batches(env):
    _smt, wa, home, handle = env
    rec = _stage(env)
    out = handle(wa.SKILLS, ["approve", "all"])
    assert "Approved 0" in out and "digest" in out, out
    assert _files(home) == []
    assert wa.get_pending(wa.SKILLS, rec["id"]) is not None


def test_non_batch_approval_unchanged(env):
    smt, wa, home, handle = env
    d = home / "skills" / "solo"
    d.mkdir()
    (d / "SKILL.md").write_text(SK.format(n="solo"))
    with patch.object(wa, "evaluate_gate", return_value=_Staged()):
        r = json.loads(smt.skill_manage(action="write_file", name="solo",
                                        file_path="references/b.md", file_content="b"))
    out = handle(wa.SKILLS, ["approve", r["pending_id"]])
    assert "Approved 1" in out, out
    assert (d / "references" / "b.md").read_text() == "b"


@pytest.mark.parametrize("bad", ["/etc/passwd", "/abs/references/a.md", "references/../../evil.md",
                                 "../x.md", "C:\\temp\\x.md", "references\\..\\x.md"])
def test_bad_batch_path_refused_at_staging(env, bad):
    smt, wa, home, _ = env
    ops = [{"action": "create", "name": "demo", "content": SK.format(n="demo")},
           {"action": "write_file", "name": "demo", "file_path": bad, "file_content": "a"}]
    with patch.object(wa, "evaluate_gate", return_value=_Staged()), \
            patch.object(wa, "batch_manifest", side_effect=AssertionError("hashed before validation")), \
            patch.object(wa, "skill_pending_diff", side_effect=AssertionError("diffed before validation")):
        out = json.loads(smt.skill_manage(action="", name="", operations=ops))
    assert out["success"] is False and "operations[1]" in out["error"], out
    assert wa.list_pending(wa.SKILLS) == []
    assert _files(home) == []
