"""Launcher side of the shared-guard ask binding.

The shared guard (``shared-guard-adapter.mjs``, run as a ``pre_tool_call`` shell hook) lets Hermes escalate a call to
the human-approval gate only when it can prove the session is one a person is actually answering. This module is
what the Hermes process itself does to make that provable:

* ``attest_interactive_cli`` -- at interactive CLI start, when stdin and stdout are a terminal and no unattended
  marker is set. Generates a per-process nonce, exports it as ``HERMES_GUARD_INTERACTIVE_ASK`` (inherited by hook
  subprocesses) and records ``{pid, nonce, expires_at}`` in ``<HERMES_HOME>/run/interactive-session.json``. The guard
  accepts it only when ``pid`` is the process that spawned the hook and the nonce matches.
* ``attest_gateway_process`` -- at gateway start, only when ``approvals.remote_ask`` names an allowed Telegram chat
  or SMS number. Does the same, and writes ``<HERMES_HOME>/run/ask-allowlist.json`` for the guard. Which session may
  ask is decided per tool call by the guard from the origin of the inbound message that Hermes itself records
  (``extra.session_origin`` in the hook payload, see ``agent.shell_hooks``), never from environment or tool args.

Both files are guard state: the guard refuses agent writes to them (file tools and shell). Nothing here contains a
real chat id or phone number; those live only in the user's own ``config.yaml``:

    approvals:
      mode: manual
      remote_ask:                      # optional; omit it and only the terminal can be asked
        telegram_chat_ids: ["<your private chat id>"]
        sms_numbers: ["<your number, E.164>"]
        own_emails: ["<your own address>"]   # optional; emails to only these are "routine", any other recipient is high-risk

A missing, malformed, duplicate-key or unknown-key ``remote_ask`` block is treated as "no remote asks" (fail closed).
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import secrets
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

logger = logging.getLogger(__name__)

NONCE_ENV = "HERMES_GUARD_INTERACTIVE_ASK"
ATTESTATION_FILE = "interactive-session.json"
ALLOWLIST_FILE = "ask-allowlist.json"
ATTESTATION_TTL_S = 12 * 3600
# Set when nobody is there to answer; any of them keeps the terminal attestation from being written.
_UNATTENDED_ENV = ("HERMES_GATEWAY_SESSION", "HERMES_CRON_SESSION", "HERMES_SINGLE_QUERY_SESSION",
                   "HERMES_EXEC_ASK", "HERMES_YOLO_MODE", "HERMES_HEADLESS_NO_ASK")


@dataclass(frozen=True)
class RemoteAskConfig:
    telegram_chat_ids: tuple[str, ...] = ()
    sms_numbers: tuple[str, ...] = ()
    # The user's own email addresses (lowercased). Used only to tier email-send asks: all recipients own -> routine.
    # Empty or unusable means every email ask is high-risk. Never written to the guard's allowlist file.
    own_emails: tuple[str, ...] = ()

    @property
    def enabled(self) -> bool:
        return bool(self.telegram_chat_ids or self.sms_numbers)


def run_dir() -> Path:
    from hermes_constants import get_hermes_home
    return get_hermes_home() / "run"


def _truthy(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() not in ("", "0", "false", "no", "off")


def _strict_yaml_load(text: str) -> Any:
    """Parse with Hermes' own YAML library (ruamel, which already refuses duplicate keys) and additionally refuse
    anchors/aliases and anything but a single document. Raises on anything else that is odd."""
    from ruamel.yaml import YAML
    from ruamel.yaml.events import AliasEvent

    def parser() -> "YAML":
        y = YAML(typ="safe", pure=True)
        y.version = (1, 1)
        return y

    for event in parser().parse(text):
        if isinstance(event, AliasEvent) or getattr(event, "anchor", None):
            raise ValueError("anchors and aliases are not allowed")
    docs = list(parser().load_all(text))
    if len(docs) != 1:
        raise ValueError("expected exactly one YAML document")
    return docs[0]


def _id_list(value: Any, *, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{label} must be a non-empty list")
    out = []
    for item in value:
        if not isinstance(item, str) or not item or item != item.strip() or len(item) > 64:
            raise ValueError(f"{label} entries must be plain strings")
        if item in out:
            raise ValueError(f"{label} has a repeated entry")
        out.append(item)
    return tuple(out)


def _own_emails(value: Any) -> tuple[str, ...]:
    """Lowercased exact addresses; anything malformed means "none" (every email ask then counts as high-risk)."""
    try:
        return tuple(sorted({item.lower() for item in _id_list(value, label="own_emails")
                             if "@" in item and not any(c in item for c in " <>,;")}))
    except Exception:
        return ()


def load_remote_ask_config(config_path: Optional[Path] = None) -> Optional[RemoteAskConfig]:
    """The ``approvals.remote_ask`` block of the user's ``config.yaml``, or None for anything not exactly right."""
    try:
        if config_path is None:
            from hermes_constants import get_hermes_home
            config_path = get_hermes_home() / "config.yaml"
        text = config_path.read_text(encoding="utf-8-sig")
        if len(text) > 512 * 1024:
            return None
        doc = _strict_yaml_load(text)
        approvals = doc.get("approvals") if isinstance(doc, dict) else None
        block = approvals.get("remote_ask") if isinstance(approvals, dict) else None
        if block is None:
            return None
        if not isinstance(block, dict) or set(block) - {"telegram_chat_ids", "sms_numbers", "own_emails"}:
            return None
        cfg = RemoteAskConfig(
            telegram_chat_ids=_id_list(block["telegram_chat_ids"], label="telegram_chat_ids") if "telegram_chat_ids" in block else (),
            sms_numbers=_id_list(block["sms_numbers"], label="sms_numbers") if "sms_numbers" in block else (),
            own_emails=_own_emails(block.get("own_emails")),
        )
        return cfg if cfg.enabled else None
    except Exception:
        logger.debug("approvals.remote_ask not usable; remote asks stay off", exc_info=True)
        return None


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_ask_allowlist(cfg: RemoteAskConfig, directory: Optional[Path] = None) -> Path:
    doc: dict[str, Any] = {"version": 1}
    if cfg.telegram_chat_ids:
        doc["telegram"] = {"chat_ids": list(cfg.telegram_chat_ids)}
    if cfg.sms_numbers:
        doc["sms"] = {"numbers": list(cfg.sms_numbers)}
    path = (directory or run_dir()) / ALLOWLIST_FILE
    _atomic_write(path, json.dumps(doc, indent=2) + "\n")
    return path


def remove_ask_allowlist(directory: Optional[Path] = None) -> None:
    try:
        (directory or run_dir()).joinpath(ALLOWLIST_FILE).unlink()
    except OSError:
        pass


def _read_sessions(path: Path) -> list[dict]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    records = doc.get("sessions") if isinstance(doc, dict) and isinstance(doc.get("sessions"), list) else [doc]
    return [r for r in records if isinstance(r, dict)]


_sessions_lock_holder = threading.local()


@contextmanager
def _sessions_lock(path: Path) -> Iterator[None]:
    """Cross-process lock around the attestation file's read-modify-write. Atomic replacement only prevents torn
    JSON; without this, two launchers starting together (or a start racing an exit) drop each other's record."""
    from hermes_cli.auth import _file_lock

    lock_path = path.with_name(path.name + ".lock")
    # The lock helper truncates and stamps the lock file; never let a planted link aim that at another file.
    if lock_path.is_symlink() or (lock_path.exists() and not lock_path.is_file()):
        raise OSError(f"refusing a non-regular attestation lock file ({lock_path})")
    with _file_lock(lock_path, _sessions_lock_holder, 10.0, f"Timed out waiting for attestation lock ({lock_path})"):
        yield


def _expired(record: dict, now: float) -> bool:
    stamp = record.get("expires_at")
    if not isinstance(stamp, str):
        return False
    try:
        from datetime import datetime
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() <= now
    except ValueError:
        return True


def write_attestation(nonce: str, *, pid: Optional[int] = None, directory: Optional[Path] = None,
                      now: Optional[float] = None) -> Path:
    """Add this process to the attestation file (other live launchers' records are kept, expired ones dropped)."""
    from datetime import datetime, timezone
    path = (directory or run_dir()) / ATTESTATION_FILE
    stamp = time.time() if now is None else now
    pid = os.getpid() if pid is None else pid
    with _sessions_lock(path):
        kept = [r for r in _read_sessions(path) if r.get("pid") != pid and not _expired(r, stamp)]
        kept.append({"pid": pid, "nonce": nonce,
                     "expires_at": datetime.fromtimestamp(stamp + ATTESTATION_TTL_S, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
        _atomic_write(path, json.dumps({"version": 1, "sessions": kept}, indent=2) + "\n")
    return path


def remove_attestation(*, pid: Optional[int] = None, directory: Optional[Path] = None) -> None:
    path = (directory or run_dir()) / ATTESTATION_FILE
    pid = os.getpid() if pid is None else pid
    try:
        with _sessions_lock(path):
            kept = [r for r in _read_sessions(path) if r.get("pid") != pid]
            if kept:
                _atomic_write(path, json.dumps({"version": 1, "sessions": kept}, indent=2) + "\n")
            else:
                path.unlink()
    except OSError:  # includes the lock timeout
        pass


def _bind(directory: Optional[Path]) -> str:
    nonce = secrets.token_urlsafe(24)
    write_attestation(nonce, directory=directory)
    os.environ[NONCE_ENV] = nonce
    atexit.register(remove_attestation, pid=os.getpid(), directory=directory)
    return nonce


def attest_interactive_cli(*, env: Optional[dict] = None, directory: Optional[Path] = None,
                           stdin_tty: Optional[bool] = None, stdout_tty: Optional[bool] = None) -> bool:
    """Bind this process as an interactive terminal session. False (and nothing written) unless a person is at a
    terminal and no unattended marker is set. Never raises."""
    env = os.environ if env is None else env
    try:
        if stdin_tty is None:
            stdin_tty = bool(sys.stdin and sys.stdin.isatty())
        if stdout_tty is None:
            stdout_tty = bool(sys.stdout and sys.stdout.isatty())
        if not (stdin_tty and stdout_tty):
            return False
        if any(_truthy(env.get(name)) for name in _UNATTENDED_ENV) or str(env.get("HERMES_SESSION_PLATFORM", "")).strip():
            return False
        _bind(directory)
        return True
    except Exception:
        logger.debug("interactive attestation not written", exc_info=True)
        return False


def attest_gateway_process(*, config_path: Optional[Path] = None, directory: Optional[Path] = None) -> bool:
    """Bind the gateway process for remote asks. Writes the allowlist and attestation only when
    ``approvals.remote_ask`` is valid; otherwise removes a stale allowlist so the guard keeps denying. Never raises."""
    try:
        cfg = load_remote_ask_config(config_path)
        if cfg is None:
            remove_ask_allowlist(directory)
            return False
        write_ask_allowlist(cfg, directory)
        _bind(directory)
        return True
    except Exception:
        logger.debug("gateway attestation not written", exc_info=True)
        return False
