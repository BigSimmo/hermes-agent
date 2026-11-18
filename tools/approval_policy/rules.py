"""Operator command policies composed by the existing terminal approval guard.

These are bounded shell heuristics, not an isolation boundary.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
import fnmatch
import ntpath
import re
import shlex

from tools.approval_detection import (
    _deobfuscate_shell_word_for_detection, _execution_flag_findings,
    _iter_shell_command_word_spans, _shell_command_segment, SMART_MANUAL_ONLY_DESCRIPTIONS,
)


_deletion_cwd: ContextVar[str | None] = ContextVar("operator_deletion_cwd", default=None)


class TargetContextRequired(ValueError):
    """A format/context correction, never an operator's refusal."""

    def block(self):
        return {"approved": False, "target_context_required": True, "message": str(self)}


@contextmanager
def deletion_cwd_scope(cwd: str | None):
    token = _deletion_cwd.set(cwd)
    try:
        yield
    finally:
        _deletion_cwd.reset(token)


@dataclass(frozen=True)
class DenyRule:
    id: str
    kind: str
    names: tuple[str, ...] = ()


def parse_deny_rule(value: dict) -> DenyRule:
    """Reject malformed structural policy instead of silently losing a floor."""
    name, kind = value.get("id"), value.get("kind")
    kinds = {"protected_delete", "windows_firewall_mutation", "windows_boot_mutation"}
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name) or not isinstance(kind, str) or kind not in kinds:
        raise ValueError("approvals.deny: invalid structural rule id/kind")
    allowed = {"id", "kind", "names"} if kind == "protected_delete" else {"id", "kind"}
    if set(value) - allowed:
        raise ValueError("approvals.deny: unknown structural rule field")
    names = value.get("names", [])
    if kind == "protected_delete" and (
        not isinstance(names, list) or not names or any(
            not isinstance(n, str) or not re.fullmatch(r"[^./\\*?\[\]:]+", n) or not n.isprintable() or n != n.strip() or not n
            for n in names
        )
    ):
        raise ValueError("approvals.deny: protected_delete needs directory component names")
    return DenyRule(name.strip(), kind, tuple(n.lower() for n in names))


def executable_commands(command: str):
    """Project executable positions, retaining arguments as data (including Windows paths)."""
    pending, seen = [command], set()
    while pending:
        source = pending.pop()
        if source in seen:
            continue
        seen.add(source)
        for start, end, word in _iter_shell_command_word_spans(source):
            segment = _shell_command_segment(source, start)
            try:
                args = shlex.split(segment[end - start:], posix=False)
            except ValueError:
                args = [segment[end - start:]]
            executable = _deobfuscate_shell_word_for_detection(word).replace("\\", "/")
            name = executable.rsplit("/", 1)[-1].lower()
            name = name.removesuffix(".exe")
            args = tuple(a.strip("\"'") for a in args)
            yield name, args
            if name == "cmd" and len(seen) < 64:
                for index, argument in enumerate(args):
                    if argument.lower() in {"/c", "/k"}:
                        pending.append(" ".join(args[index + 1:]))
                        break
        for _, payload in _execution_flag_findings(source):
            if payload and len(seen) < 64:
                pending.append(payload)


def _deletion_targets(name: str, args: tuple[str, ...]):
    """Separate known PowerShell option data from actual path operands."""
    value_options = {
        "-erroraction", "-ea", "-warningaction", "-wa", "-informationaction", "-infa",
        "-progressaction", "-errorvariable", "-ev", "-warningvariable", "-wv",
        "-informationvariable", "-iv", "-outvariable", "-ov", "-outbuffer", "-ob",
        "-pipelinevariable", "-pv", "-filter", "-include", "-exclude", "-credential",
    }
    skip_value = False
    for argument in args:
        if skip_value:
            skip_value = False
            continue
        if name in {"del", "erase"} and re.fullmatch(r"/a(?::?[rshailo-]+)?", argument, re.IGNORECASE):
            continue
        option, colon, value = argument.partition(":")
        if option.lower() in value_options:
            skip_value = not colon
            continue
        if colon and option.lower() in {"-path", "-literalpath", "-lp"}:
            yield value
        elif not argument.startswith("-") and argument.lower() not in {"/s", "/q", "/f", "/p"}:
            yield argument


def plain_relative_delete(command: str) -> bool:
    """Only one literal invocation; wrappers and shell state changes stay unresolved."""
    calls = list(executable_commands(command))
    if len(calls) != 1 or any(c in command for c in "$`;&|<>*?[%{}~"):
        return False
    name, args = calls[0]
    return name in {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri"} and any(
        not ntpath.isabs(p.replace("\\", "/")) for p in _deletion_targets(name, args)
    )


def _protected_delete(rule: DenyRule, name: str, args: tuple[str, ...]) -> bool:
    if name not in {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri"}:
        return False
    unresolved = False
    for argument in _deletion_targets(name, args):
        path = argument.replace("\\", "/")
        components = ntpath.normpath(path).replace("\\", "/").lower().split("/")
        if any(n in components for n in rule.names):
            return True
        if any(c in path for c in "$`*?[%{}~") or re.match(r"^[a-zA-Z]:[^/]", path):
            unresolved = True
            continue
        if not ntpath.isabs(path):
            cwd = _deletion_cwd.get()
            if cwd is None:
                unresolved = True
                continue
            path = ntpath.join(cwd, path)
        components = ntpath.normpath(path).replace("\\", "/").lower().split("/")
        if any(n in components for n in rule.names):
            return True
    if unresolved:
        raise TargetContextRequired("Deletion needs a literal target and actual local execution context. Use a simple foreground call or a verified absolute literal target.")
    return False


def _firewall_mutation(rule: DenyRule, name: str, args: tuple[str, ...]) -> bool:
    if name != "netsh" or not args or args[0].lower() != "advfirewall":
        return False
    words = tuple(a.lower() for a in args[1:])
    if words in {("help",), ("?",), ("/?",)}:
        return False
    if len(words) == 2 and words[0] == "show" and words[1] in {
        "allprofiles", "currentprofile", "domainprofile", "privateprofile", "publicprofile", "global"
    }:
        return False
    if len(words) == 4 and words[:3] == ("firewall", "show", "rule") and words[3].startswith("name="):
        return False
    return True


def _boot_mutation(rule: DenyRule, name: str, args: tuple[str, ...]) -> bool:
    if name != "bcdedit":
        return False
    words = tuple(a.lower() for a in args)
    if words == ("/?",):
        return False
    if words and words[0] == "/enum" and len(words) <= 2:
        return len(words) == 2 and not (words[1] in {
            "all", "active", "firmware", "bootapp", "bootmgr", "osloader", "resume", "inherit", "/v"
        } or re.fullmatch(r"\{[a-z0-9-]+\}", words[1]))
    return True


_MATCHERS = {
    "protected_delete": _protected_delete,
    "windows_firewall_mutation": _firewall_mutation,
    "windows_boot_mutation": _boot_mutation,
}


def match_structural_rules(command: str, rules: tuple[DenyRule, ...]) -> str | None:
    for name, args in executable_commands(command):
        for rule in rules:
            if _MATCHERS[rule.kind](rule, name, args):
                return rule.id
    return None


def human_only_match(command: str, config: dict) -> str | None:
    """Match configured command globs only at executable positions, never quoted prose."""
    patterns = config.get("human_only", [])
    if not isinstance(patterns, list) or any(not isinstance(p, str) or not p.strip() for p in patterns):
        return "invalid approvals.human_only policy"
    if not patterns:
        return None
    for name, args in executable_commands(command):
        candidate = " ".join((name, *args)).lower()
        if any(fnmatch.fnmatchcase(candidate, p.lower()) for p in patterns):
            return "operator requires human approval"
    return None


def requires_manual_answer(pattern_keys: list[str], human_only: bool) -> bool:
    """Both operator policy and the built-in manual classes exclude a guardian answer."""
    return human_only or not SMART_MANUAL_ONLY_DESCRIPTIONS.isdisjoint(pattern_keys)
