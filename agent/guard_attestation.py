"""Launcher side of the shared-guard ask binding.

The shared guard (``shared-guard-adapter.mjs``, run as a ``pre_tool_call`` shell hook) lets Hermes escalate a call to
the human-approval gate only when it can prove the session is one a person is actually answering. This module is
what the Hermes process itself does to make that provable:

* ``attest_interactive_cli`` -- at interactive CLI start, when stdin and stdout are a terminal and no unattended
  marker is set. Generates a per-process nonce, exports it as ``HERMES_GUARD_INTERACTIVE_ASK`` (inherited by hook
  subprocesses) and records ``{pid, nonce, expires_at}`` in ``<HERMES_HOME>/run/interactive-session.json``. The guard
  accepts it only when ``pid`` is the process that spawned the hook and the nonce matches.
* ``attest_gateway_process`` -- retired for tool-hook remote asks (leftover ``approvals.remote_ask`` in
  ``config.yaml`` is ignored with a one-line warning and stale ``<HERMES_HOME>/run/ask-allowlist.json`` is removed at
  gateway start). Verified Telegram owner approvals instead go through ``agent/owner_approval_intake.py`` and
  ``ai-rules`` ``channel_approval.py`` (numeric ID allowlist, JOSA-993, 19 Dec 2026).

The attestation file is guard state: the guard refuses agent writes to it (file tools and shell).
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
from datetime import UTC

logger = logging.getLogger(__name__)

NONCE_ENV = "HERMES_GUARD_INTERACTIVE_ASK"
ATTESTATION_FILE = "interactive-session.json"
ALLOWLIST_FILE = "ask-allowlist.json"
ATTESTATION_TTL_S = 12 * 3600
# Set when nobody is there to answer; any of them keeps the terminal attestation from being written.
_UNATTENDED_ENV = ("HERMES_GATEWAY_SESSION", "HERMES_CRON_SESSION", "HERMES_SINGLE_QUERY_SESSION",
                   "HERMES_EXEC_ASK", "HERMES_YOLO_MODE", "HERMES_HEADLESS_NO_ASK")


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

    def parser() -> YAML:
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


def remote_ask_configured(config_path: Optional[Path] = None) -> bool:
    """True when the user's ``config.yaml`` still carries an ``approvals.remote_ask`` key (now unsupported and inert)."""
    try:
        if config_path is None:
            from hermes_constants import get_hermes_home
            config_path = get_hermes_home() / "config.yaml"
        text = config_path.read_text(encoding="utf-8-sig")  # config-reader: ok — raw text needed to warn about a leftover key
        if len(text) > 512 * 1024:
            return False
        doc = _strict_yaml_load(text)
        approvals = doc.get("approvals") if isinstance(doc, dict) else None
        return isinstance(approvals, dict) and "remote_ask" in approvals
    except Exception:
        # Unparseable config: fall back to a plain text check so a leftover key still gets its warning.
        try:
            return "remote_ask" in config_path.read_text(encoding="utf-8-sig")  # config-reader: ok — raw text needed to warn about a leftover key
        except Exception:
            return False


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
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() <= now  # noqa: FURB162 - the fix would change how odd stamps parse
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
                     "expires_at": datetime.fromtimestamp(stamp + ATTESTATION_TTL_S, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})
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
    """Gateway processes are never attested for tool-hook remote asks: verified Telegram owner approvals use
    ``agent/owner_approval_intake.py`` + ``channel_approval.py`` (JOSA-993, 19 Dec 2026), not ``approvals.remote_ask``.
    Warns once if a leftover ``approvals.remote_ask`` config is present (it is ignored) and removes a stale allowlist
    so the guard keeps denying hook-level asks. Always returns False. Never raises."""
    try:
        if remote_ask_configured(config_path):
            logger.warning("approvals.remote_ask is no longer supported and is ignored; remove it from config.yaml "
                           "(use approvals.owner_intake / channel_approval.py for verified Telegram owner approvals)")
        remove_ask_allowlist(directory)
    except Exception:
        logger.debug("gateway attestation cleanup skipped", exc_info=True)
    return False
