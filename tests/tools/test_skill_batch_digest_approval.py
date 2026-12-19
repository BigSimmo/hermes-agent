"""/skills approve <id> <digest> for a batch, and staging-time file_path rejection (JOSA-1165, I72)."""
import json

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
    from hermes_cli import write_approval_commands as cmds
    return smt, wa, cmds, tmp_path


def _ops():
    return [
        {"action": "create", "name": "probe", "content": SK.format(n="probe")},
        {"action": "write_file", "name": "probe", "file_path": "references/a.md", "file_content": "a"},
    ]


def _stage(env, ops=None):
    smt, wa, cmds, home = env
    payload = {"action": "batch", "operations": ops or _ops()}
    payload["manifest"] = wa.batch_manifest(payload["operations"])
    rec = wa.stage_write(wa.SKILLS, payload, summary="batch", origin="foreground")
    return rec["id"], payload["manifest"]["digest"]


def _tree(home):
    return sorted(str(p.relative_to(home)) for p in (home / "skills").rglob("*"))


def _approve(env, *args):
    smt, wa, cmds, home = env
    return cmds.handle_pending_subcommand(wa.SKILLS, ["approve", *args])


def test_right_digest_prefix_applies(env):
    smt, wa, cmds, home = env
    pid, digest = _stage(env)
    out = _approve(env, pid, digest[:12])
    assert "Approved 1" in out, out
    assert (home / "skills" / "probe" / "references" / "a.md").read_text() == "a"
    assert wa.get_pending(wa.SKILLS, pid) is None


def test_full_digest_applies(env):
    smt, wa, cmds, home = env
    pid, digest = _stage(env)
    assert "Approved 1" in _approve(env, pid, digest.upper())


@pytest.mark.parametrize("make", [
    lambda d: "0" * 12,                  # wrong digest
    lambda d: d[:11],                    # too short
    lambda d: d[:11] + "z",              # not hex
    lambda d: None,                      # missing
])
def test_wrong_or_missing_digest_refused_nothing_written(env, make):
    smt, wa, cmds, home = env
    pid, digest = _stage(env)
    before = _tree(home)
    arg = make(digest)
    out = _approve(env, pid, *([arg] if arg else []))
    assert "Approved 0" in out and "digest" in out, out
    assert _tree(home) == before
    assert wa.get_pending(wa.SKILLS, pid) is not None  # still pending


def test_stale_digest_refused_when_disk_changed_after_review(env):
    smt, wa, cmds, home = env
    d = home / "skills" / "probe"
    d.mkdir()
    (d / "SKILL.md").write_text(SK.format(n="probe"))
    (d / "x.md").write_text("old")
    pid, digest = _stage(env, [{"action": "write_file", "name": "probe", "file_path": "x.md",
                                "file_content": "new"}])
    (d / "x.md").write_text("changed behind the reviewer")
    out = _approve(env, pid, digest[:12])
    assert "Approved 0" in out
    assert (d / "x.md").read_text() == "changed behind the reviewer"


def test_approve_all_does_not_apply_batches(env):
    smt, wa, cmds, home = env
    pid, _ = _stage(env)
    before = _tree(home)
    out = _approve(env, "all")
    assert "Approved 0" in out and "digest" in out
    assert _tree(home) == before


def test_non_batch_approval_unchanged(env):
    smt, wa, cmds, home = env
    rec = wa.stage_write(wa.SKILLS, {"action": "create", "name": "solo", "content": SK.format(n="solo")},
                         summary="create solo", origin="foreground")
    out = _approve(env, rec["id"])
    assert "Approved 1" in out, out
    assert (home / "skills" / "solo" / "SKILL.md").exists()


def test_diff_shows_prefix_of_at_least_12(env):
    smt, wa, cmds, home = env
    pid, digest = _stage(env)
    assert digest[:12] in cmds.handle_pending_subcommand(wa.SKILLS, ["diff", pid])


def test_apply_skill_pending_digest_kwarg(env):
    smt, wa, cmds, home = env
    payload = {"action": "batch", "operations": _ops()}
    payload["manifest"] = wa.batch_manifest(payload["operations"])
    before = _tree(home)
    out = json.loads(smt.apply_skill_pending(payload, confirm_digest="f" * 12))
    assert out["success"] is False and "digest" in out["error"]
    assert _tree(home) == before


# ---- staging rejects absolute / traversal file_path before hashing or diffing ----

@pytest.mark.parametrize("bad", ["/etc/passwd", "/SKILL.md", "../x.md", "references/../../x.md",
                                 "references/..", "C:\\x\\y.md"])
@pytest.mark.parametrize("action", ["write_file", "remove_file", "patch"])
def test_bad_file_path_refused_at_staging(env, bad, action, monkeypatch):
    smt, wa, cmds, home = env
    monkeypatch.setattr(wa, "write_approval_enabled", lambda subsystem: True)  # staging path
    op = {"action": action, "name": "probe", "file_path": bad, "file_content": "x",
          "old_string": "a", "new_string": "b"}
    called = []
    orig = wa.batch_manifest
    wa.batch_manifest = lambda *a, **k: called.append(1) or orig(*a, **k)
    try:
        out = json.loads(smt.skill_manage(action="", name="", operations=[op]))
    finally:
        wa.batch_manifest = orig
    assert out["success"] is False and "operations[0]" in out["error"], out
    assert not called  # rejected before any hashing
    assert wa.list_pending(wa.SKILLS) == []
