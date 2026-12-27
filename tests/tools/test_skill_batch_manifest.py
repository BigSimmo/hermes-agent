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
    _smt, wa, _home = env
    payload = {"action": "batch", "operations": ops or _ops()}
    payload["manifest"] = wa.batch_manifest(payload["operations"])
    return payload


def _snapshot(home):
    return sorted(str(p.relative_to(home)) for p in (home / "skills").rglob("*"))


def _refused(env, payload, needle):
    smt, _wa, home = env
    before = _snapshot(home)
    out = json.loads(smt.apply_skill_pending(payload))
    assert out["success"] is False
    assert "refused" in out["error"] and needle in out["error"], out
    assert _snapshot(home) == before  # nothing written


def test_exact_files_apply(env):
    smt, _wa, home = env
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
    _smt, _wa, home = env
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
    smt, wa, _home = env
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


# ---- review round: patch+content, normalised keys, lock re-verify, recomputed digest ----

def _installed(home, name="probe", extra=None):
    d = home / "skills" / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(SK.format(n=name))
    for rel, txt in (extra or {}).items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(txt)
    return d


NEW_MD = SK.format(n="probe").replace("Step 1.", "Step 2 rewritten.")


@pytest.mark.parametrize("fp", [None, "references/ignored.md"])
def test_patch_content_maps_to_skill_md_and_folds_content(env, fp):
    _smt, wa, home = env
    _installed(home)
    op = {"action": "patch", "name": "probe", "content": NEW_MD}
    if fp:
        op["file_path"] = fp
    m = wa.batch_manifest([op])
    assert set(m["files"]) == {"probe/SKILL.md"}
    assert m["files"]["probe/SKILL.md"] == wa._sha(NEW_MD.encode())


@pytest.mark.parametrize("fp", [None, "references/ignored.md"])
def test_patch_content_skill_md_drift_after_staging_refused(env, fp):
    _smt, _wa, home = env
    d = _installed(home)
    op = {"action": "patch", "name": "probe", "content": NEW_MD}
    if fp:
        op["file_path"] = fp
    p = _staged(env, [op])
    (d / "SKILL.md").write_text("edited behind the reviewer")
    _refused(env, p, "probe/SKILL.md: on-disk content changed since the batch was staged")
    assert (d / "SKILL.md").read_text() == "edited behind the reviewer"


def test_patch_content_applies_when_unchanged(env):
    smt, _wa, home = env
    d = _installed(home)
    p = _staged(env, [{"action": "patch", "name": "probe", "content": NEW_MD, "file_path": "references/x.md"}])
    assert json.loads(smt.apply_skill_pending(p))["success"]
    assert (d / "SKILL.md").read_text() == NEW_MD
    assert not (d / "references" / "x.md").exists()


def test_two_spellings_of_one_file_give_one_entry(env):
    _smt, wa, home = env
    _installed(home)
    ops = [{"action": "write_file", "name": "probe", "file_path": "references/./a.md", "file_content": "a"},
           {"action": "write_file", "name": "probe", "file_path": "references/sub/../a.md", "file_content": "a"}]
    m = wa.batch_manifest(ops)
    assert set(m["files"]) == {"probe/references/a.md"}
    assert wa.batch_manifest([{**ops[0], "file_path": "references/a.md"}])["files"] == m["files"]
    assert set(wa.batch_manifest([ops[0]])["files"]) == set(wa.batch_manifest([ops[1]])["files"])


def test_default_name_resolved_like_apply(env):
    _smt, wa, _home = env
    m = wa.batch_manifest([{"action": "write_file", "file_path": "references/a.md", "file_content": "a"}], "probe")
    assert set(m["files"]) == {"probe/references/a.md"}


@pytest.mark.parametrize("op,expected", [
    ({"action": "create", "name": "probe", "content": SK.format(n="probe")}, {"probe/SKILL.md"}),
    ({"action": "patch", "name": "probe", "old_string": "Step 1.", "new_string": "Step 9."}, {"probe/SKILL.md"}),
    ({"action": "patch", "name": "probe", "file_path": "references/r.md", "old_string": "old", "new_string": "new"},
     {"probe/references/r.md"}),
    ({"action": "patch", "name": "probe", "content": NEW_MD}, {"probe/SKILL.md"}),
    ({"action": "patch", "name": "probe", "content": NEW_MD, "file_path": "references/r.md"}, {"probe/SKILL.md"}),
    ({"action": "write_file", "name": "probe", "file_path": "./references/r.md", "file_content": "z"},
     {"probe/references/r.md"}),
    ({"action": "remove_file", "name": "probe", "file_path": "references/r.md"}, {"probe/references/r.md"}),
])
def test_manifest_names_exactly_the_file_apply_touches(env, op, expected):
    """For every batchable op: the manifest entries == the files the apply really changes."""
    smt, _wa, home = env
    if op["action"] != "create":
        _installed(home, extra={"references/r.md": "old"})
    root = home / "skills"
    before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    p = _staged(env, [op])
    assert set(p["manifest"]["files"]) == expected
    out = json.loads(smt.apply_skill_pending(p))
    assert out["success"], out
    after = {str(q.relative_to(root)): q.read_bytes() for q in root.rglob("*") if q.is_file()}
    changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
    assert {k for k in changed if k.startswith("probe/")} == expected
    if op["action"] == "remove_file":
        assert set(p["manifest"]["files"].values()) == {"<removed>"}


def test_delete_is_sole_op_and_not_batched(env):
    """delete never goes through the batch manifest (sole-op path)."""
    smt, _wa, home = env
    _installed(home)
    out = json.loads(smt.skill_manage(action="", name="", operations=[
        {"action": "delete", "name": "probe"}, {"action": "write_file", "name": "probe",
                                               "file_path": "references/a.md", "file_content": "a"}]))
    assert out["success"] is False


def test_drift_between_early_check_and_write_refused_under_lock(env, monkeypatch):
    smt, _wa, home = env
    d = _installed(home, extra={"references/x.md": "old"})
    p = _staged(env, [{"action": "write_file", "name": "probe", "file_path": "references/x.md",
                       "file_content": "new"}])
    real = smt._skill_mutation_locks
    calls = []

    def racing(names):
        stack = real(names)
        if not calls:  # a concurrent writer lands after the early check, before the locked one
            calls.append(1)
            (d / "references" / "x.md").write_text("raced in")
        return stack

    monkeypatch.setattr(smt, "_skill_mutation_locks", racing)
    out = json.loads(smt.apply_skill_pending(p))
    assert out["success"] is False and "on-disk content changed" in out["error"], out
    assert (d / "references" / "x.md").read_text() == "raced in"


def test_diff_shows_recomputed_digest_and_flags_mismatch(env):
    _smt, wa, home = env
    d = _installed(home, extra={"x.md": "old"})
    p = _staged(env, [{"action": "write_file", "name": "probe", "file_path": "references/x.md",
                       "file_content": "new"}])
    ok = wa.skill_pending_diff({"payload": p})
    assert f"batch digest: {p['manifest']['digest'][:12]}" in ok and "MISMATCH" not in ok
    # stored digest forged: diff must show the recomputed one and shout
    forged = copy.deepcopy(p)
    forged["manifest"]["digest"] = "f" * 64
    out = wa.skill_pending_diff({"payload": forged})
    assert "DIGEST MISMATCH" in out and "ffffffffffff" in out
    assert p["manifest"]["digest"][:12] in out
    # disk drift after staging is flagged too
    (d / "SKILL.md").write_text("changed")
    p2 = _staged(env, [{"action": "patch", "name": "probe", "content": NEW_MD}])
    (d / "SKILL.md").write_text("changed again")
    assert "DIGEST MISMATCH" in wa.skill_pending_diff({"payload": p2})
