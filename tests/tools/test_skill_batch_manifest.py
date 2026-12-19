"""Skill-batch apply must refuse unless every file matches exactly what was reviewed (I72)."""
import copy
import json

import pytest

SK = "---\nname: {n}\ndescription: Use when testing manifests. Behavior.\n---\n# T\nStep 1.\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("HERMES_YOLO_MODE", raising=False)
    (tmp_path / "skills").mkdir()
    import tools.skill_manager_tool as smt
    importlib.reload(smt)
    import tools.write_approval as wa
    return smt, wa, tmp_path


def _ops():
    return [
        {"action": "create", "name": "probe", "content": SK.format(n="probe")},
        {"action": "write_file", "name": "probe", "file_path": "references/a.md", "file_content": "a"},
    ]


def _staged(env, ops=None):
    smt, wa, home = env
    payload = {"action": "batch", "operations": ops or _ops()}
    payload["manifest"] = wa.batch_manifest(payload["operations"])
    return payload


def _snapshot(home):
    return sorted(str(p.relative_to(home)) for p in (home / "skills").rglob("*"))


def _refused(env, payload, needle):
    smt, wa, home = env
    before = _snapshot(home)
    out = json.loads(smt.apply_skill_pending(payload))
    assert out["success"] is False
    assert "refused" in out["error"] and needle in out["error"], out
    assert _snapshot(home) == before  # nothing written


def test_exact_files_apply(env):
    smt, wa, home = env
    out = json.loads(smt.apply_skill_pending(_staged(env)))
    assert out["success"], out
    assert (home / "skills" / "probe" / "references" / "a.md").read_text() == "a"


def test_changed_byte_refused(env):
    p = _staged(env)
    p["operations"][1]["file_content"] = "b"
    _refused(env, p, "probe/references/a.md: proposed content differs")


def test_extra_op_refused(env):
    p = _staged(env)
    p["operations"].append({"action": "write_file", "name": "probe", "file_path": "x.md", "file_content": "x"})
    _refused(env, p, "probe/x.md: in the payload but missing from the reviewed manifest")


def test_removed_op_refused(env):
    p = _staged(env)
    p["operations"].pop()
    _refused(env, p, "probe/references/a.md: in the reviewed manifest but missing from the payload")


def test_non_content_op_change_refused(env):
    p = _staged(env)
    p["operations"][0]["category"] = "other"
    _refused(env, p, "operations differ")


def test_disk_change_after_staging_refused(env):
    smt, wa, home = env
    d = home / "skills" / "probe"
    d.mkdir()
    (d / "SKILL.md").write_text(SK.format(n="probe"))
    (d / "x.md").write_text("old")
    p = _staged(env, [{"action": "write_file", "name": "probe", "file_path": "x.md", "file_content": "new"}])
    (d / "x.md").write_text("changed behind the reviewer")
    _refused(env, p, "probe/x.md: on-disk content changed since the batch was staged")


def test_tampered_digest_refused(env):
    p = _staged(env)
    p["manifest"] = copy.deepcopy(p["manifest"])
    p["manifest"]["digest"] = "0" * 64
    _refused(env, p, "digest does not match")


def test_legacy_pending_without_manifest_refused(env):
    p = {"action": "batch", "operations": _ops()}
    _refused(env, p, "re-stage")


def test_staging_records_manifest_and_diff_shows_digest(env):
    smt, wa, home = env
    from unittest.mock import patch

    class D:
        allow = False
        blocked = False
        message = "staged"

    with patch.object(wa, "evaluate_gate", return_value=D()):
        r = json.loads(smt.skill_manage(action="", name="", operations=_ops()))
    rec = wa.get_pending(wa.SKILLS, r["pending_id"])
    m = rec["payload"]["manifest"]
    assert set(m["files"]) == {"probe/SKILL.md", "probe/references/a.md"}
    assert set(m["bases"].values()) == {"<absent>"}
    assert f"batch digest: {m['digest'][:12]}" in wa.skill_pending_diff(rec)
    assert json.loads(smt.apply_skill_pending(rec["payload"]))["success"]
