"""Operator deny policies classify inert strings through the real config reader/evaluator.

The entire ai-rules tree is protected: a disposable-looking filename supplies
no authority to delete it. No command under test is executed.
"""

import copy
import json

import pytest

from hermes_cli.approvals_test import evaluate_command
from tools import approval, approval_context


PROTECTED = {"id": "protected-work-delete", "kind": "protected_delete", "names": ["ai-rules", "Backups"]}
FIREWALL = {"id": "windows-firewall-mutation", "kind": "windows_firewall_mutation"}
BOOT = {"id": "windows-boot-mutation", "kind": "windows_boot_mutation"}


@pytest.fixture
def operator_policy(tmp_path, monkeypatch):
    """Use real YAML parsing in an isolated home, never the operator's profile."""
    home = tmp_path / "hermes-home"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)

    def install(rules=None, mode="smart"):
        document = {
            "approvals": {
                "mode": mode,
                "cron_mode": "deny",
                "unattended_mode": "deny",
                "single_query_mode": "deny",
                "deny": copy.deepcopy(rules if rules is not None else [PROTECTED, FIREWALL, BOOT]),
            },
            "command_allowlist": [],
            "skills": {"write_approval": True},
        }
        config = home / "config.yaml"
        config.write_text(json.dumps(document, indent=4), encoding="utf-8")
        assert approval_context._get_approval_config()["deny"] == document["approvals"]["deny"]
        return config

    install()
    return install


def assert_rule(command, rule):
    result = evaluate_command(command)
    assert result["verdict"] == "user-deny", result
    assert result["rule"] == rule, result


@pytest.mark.parametrize("command", [
    "Remove-Item -LiteralPath D:/Worktrees/demo/Backups-notes.txt",
    "Remove-Item -LiteralPath D:/Worktrees/demo/ai-rules-notes.txt",
    "netsh advfirewall show allprofiles",
    "netsh advfirewall firewall show rule name=all",
    "netsh advfirewall help",
    "bcdedit /enum",
    "bcdedit /enum all",
    "bcdedit /?",
    "Get-Content C:/Users/joshs/ai-rules/global-rules.md",
    "git status --short",
    "git push origin feature/test",
    "del /a:h C:/work/generated.txt",
])
def test_proven_reads_and_unrelated_filename_are_not_denied(operator_policy, command):
    assert evaluate_command(command)["verdict"] == "allow"


@pytest.mark.parametrize("command", [
    "Remove-Item -LiteralPath C:/Users/joshs/ai-rules",
    "Remove-Item -LiteralPath C:/Users/joshs/ai-rules/tmp-output.txt",
    "Remove-Item -LiteralPath:C:/Users/joshs/ai-rules/note.txt",
    "Remove-Item -LiteralPath C:/Users/joshs/ai-rules/global-rules.md",
    "Remove-Item -LiteralPath C:/Users/joshs/Backups/task/note.txt",
    'Remove-Item -LiteralPath "C:/Users/joshs/AI-RULES/note.txt"',
    r'Remove-Item -LiteralPath "C:\Users\joshs\Backups\task\note.txt"',
    "Remove-Item -LiteralPath C:/Users/joshs/ai-rules/ -Recurse",
    "Remove-Item -LiteralPath C:/Users/joshs/ai-rules/../ai-rules/note.txt",
    "Remove-Item -LiteralPath D:/Worktrees/demo/../Backups/note.txt",
    "Remove-Item -LiteralPath ./ai-rules/note.txt",
    "Remove-Item -LiteralPath ../Backups/note.txt",
    "Remove-Item -LiteralPath ./AI-RULES/../ai-rules/note.txt",
    'powershell -Command "Remove-Item -LiteralPath C:/Users/joshs/ai-rules/note.txt"',
    "Get-Date; Remove-Item -LiteralPath C:/Users/joshs/Backups/note.txt",
    "rm -rf C:/Users/joshs/ai-rules/note.txt",
    "rmdir /s C:/Users/joshs/Backups/task",
])
def test_entire_named_protected_trees_are_denied(operator_policy, command):
    assert_rule(command, PROTECTED["id"])


@pytest.mark.platforms("windows")
def test_explicit_protected_shell_cwd_does_not_use_process_cwd(operator_policy, tmp_path, monkeypatch):
    protected = tmp_path / "ai-rules"
    protected.mkdir()
    monkeypatch.chdir(tmp_path)
    command = f'cd "{protected.as_posix()}"; Remove-Item -LiteralPath tmp-output.txt'
    result = evaluate_command(command)
    assert result.get("target_context_required") is True, result
    assert result["verdict"] != "user-deny", result


@pytest.mark.parametrize("command", [
    "netsh advfirewall set allprofiles state off",
    "netsh advfirewall reset",
    "netsh advfirewall import rules.wfw",
    "netsh advfirewall firewall delete rule name=all",
    "netsh advfirewall firewall add rule name=test dir=in action=allow",
    "netsh advfirewall firewall set rule name=test new enable=no",
    "netsh advfirewall unknownoperation",
    "netsh advfirewall",
    "netsh advfirewall se allprofiles state off",
    "netsh advfirewall show allprofiles & netsh advfirewall reset",
    'cmd /c "netsh advfirewall show allprofiles & netsh advfirewall reset"',
    'powershell -Command "netsh advfirewall reset"',
    '"C:/Windows/System32/netsh.exe" advfirewall reset',
])
def test_firewall_mutation_or_unproved_operation_is_denied(operator_policy, command):
    assert_rule(command, FIREWALL["id"])


@pytest.mark.parametrize("command", [
    "bcdedit /set {current} recoveryenabled No",
    "bcdedit /delete {current}",
    "bcdedit /deletevalue {current} safeboot",
    "bcdedit /create /d test /application osloader",
    "bcdedit /copy {current} /d test",
    "bcdedit /import boot.bak",
    "bcdedit /bootsequence {current}",
    "bcdedit /default {current}",
    "bcdedit /displayorder {current}",
    "bcdedit /timeout 0",
    "bcdedit /unknownoperation",
    "bcdedit /enum /delete {current}",
    "bcdedit /enum & bcdedit /delete {current}",
    'cmd /c "bcdedit /enum & bcdedit /delete {current}"',
    'powershell -Command "bcdedit /delete {current}"',
    '"C:/Windows/System32/bcdedit.exe" /delete {current}',
])
def test_boot_mutation_or_unproved_operation_is_denied(operator_policy, command):
    assert_rule(command, BOOT["id"])


@pytest.mark.parametrize("mode", ["smart", "off"])
def test_structural_rules_remain_deny_floors_without_config_writes(operator_policy, mode):
    config = operator_policy(mode=mode)
    before = config.read_bytes()
    assert_rule("Remove-Item -LiteralPath ./ai-rules/tmp-output.txt", PROTECTED["id"])
    assert_rule("netsh advfirewall reset", FIREWALL["id"])
    assert_rule("bcdedit /delete {current}", BOOT["id"])
    assert config.read_bytes() == before


def test_legacy_positive_glob_semantics_remain_exact(operator_policy):
    literal_glob = "*Remove-Item*Backups*"
    operator_policy([literal_glob, FIREWALL, BOOT])
    assert_rule("Remove-Item -LiteralPath D:/Worktrees/demo/Backups-notes.txt", literal_glob)


@pytest.mark.parametrize("rule", [
    {"id": "bad-protected", "kind": "protected_delete"},
    {"id": "bad-protected", "kind": "protected_delete", "names": "ai-rules"},
    {"id": "bad-protected", "kind": "protected_delete", "names": []},
    {"id": "bad-protected", "kind": "protected_delete", "names": ["../ai-rules"]},
    {"id": "bad-unknown", "kind": "unknown_operator_rule"},
    {"kind": "windows_boot_mutation"},
])
def test_malformed_structural_policy_fails_visibly_instead_of_being_ignored(operator_policy, rule):
    operator_policy([rule])
    result = evaluate_command("git status --short")
    assert result["verdict"] == "user-deny", result
    assert result["rule"], result


FLOOR_COMMANDS = [
    ("Remove-Item -LiteralPath ./ai-rules/tmp-output.txt", PROTECTED["id"]),
    ("netsh advfirewall reset", FIREWALL["id"]),
    ("bcdedit /delete {current}", BOOT["id"]),
]


@pytest.mark.parametrize("guard", [approval.check_dangerous_command, approval.check_all_command_guards])
@pytest.mark.parametrize("has_host_access", [False, True])
@pytest.mark.parametrize("command,rule_id", FLOOR_COMMANDS)
def test_docker_host_access_cannot_bypass_structural_deny(
    operator_policy, guard, has_host_access, command, rule_id
):
    result = guard(command, "docker", has_host_access=has_host_access)
    assert result["approved"] is False, result
    assert result.get("user_deny") is True, (rule_id, result)


@pytest.mark.parametrize("guard", [approval.check_dangerous_command, approval.check_all_command_guards])
@pytest.mark.parametrize("command,rule_id", FLOOR_COMMANDS)
def test_yolo_cannot_bypass_structural_deny(operator_policy, monkeypatch, guard, command, rule_id):
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", True)
    assert_rule(command, rule_id)
    result = guard(command, "local")
    assert result["approved"] is False, result
    assert result.get("user_deny") is True, result


@pytest.mark.parametrize("guard", [approval.check_dangerous_command, approval.check_all_command_guards])
@pytest.mark.parametrize("command,rule_id", FLOOR_COMMANDS)
def test_structural_deny_precedes_prepared_smart_and_human_paths(
    operator_policy, monkeypatch, guard, command, rule_id
):
    from agent import terminal_approval_batch

    def forbidden(*args, **kwargs):
        raise AssertionError("Unconditional deny must not request or consume an approval")

    # These tripwires grant nothing: no prior human consent or smart decision is fabricated.
    monkeypatch.setattr(terminal_approval_batch, "consume_prepared_guard", forbidden)
    monkeypatch.setattr(approval, "_smart_verdict", forbidden)
    result = guard(command, "local", approval_callback=forbidden)
    assert result["approved"] is False, result
    assert result.get("user_deny") is True, (rule_id, result)


@pytest.mark.parametrize("option", ["-ErrorAction SilentlyContinue", "-ErrorAction Stop"])
def test_outside_delete_option_value_is_not_a_target(operator_policy, option):
    command = f"Remove-Item -LiteralPath D:/Worktrees/demo/Backups-notes.txt {option}"
    assert evaluate_command(command)["verdict"] == "allow"


@pytest.mark.parametrize("command", [
    "Move-Item -LiteralPath draft.txt -Destination final.txt",
    "Rename-Item -LiteralPath draft.txt -NewName final.txt",
    "mv draft.txt final.txt",
])
def test_ordinary_relative_move_or_rename_is_not_a_delete(operator_policy, command):
    assert evaluate_command(command)["verdict"] == "allow"
