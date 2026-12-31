"""Tests for vendored ai-rules patient_filter.py sync and MiniMax vendored fallback.

Covers:
1. ``_default_filter_path()`` falls back to ``agent/vendor/ai_rules/patient_filter.py`` when
   ``HERMES_PATIENT_FILTER`` is unset and neither external ai-rules checkout exists, while
   preserving precedence for explicit env var and ``~/ai-rules/patient_filter.py``.
2. Explicit invalid/nonexistent ``HERMES_PATIENT_FILTER`` still fails closed everywhere.
3. Vendored ``patient_filter.py`` exposes ``_is_filter_enabled`` and ``_EitherBoundary`` and
   blocks runtime-assembled synthetic vendor tokens and patient PHI cleanly.
4. Supermemory ``require_filter=True`` and default ``require_filter=False`` semantics remain
   unchanged when ``HERMES_PATIENT_FILTER`` is unset or blank.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from pathlib import Path

import pytest

from agent import memory_patient_filter as mpf
from agent import outbound_guard

VENDOR_DIR = Path(mpf.__file__).resolve().parent / "vendor" / "ai_rules"
VENDOR_FILTER = VENDOR_DIR / "patient_filter.py"
VENDOR_SPEC = VENDOR_DIR / "sensitive-patterns.json"
PIN_COMMIT = "1301e31f3aa0b9c4a476dd7518c0315757a5698d"
PIN_FILTER_SHA256 = "b54081c2d64cb945c452f41b34dc4da27c1ab9e0484a5a91b2086ea1c08cd540"
PIN_SPEC_SHA256 = "239560081fa3505e54b12ed05b603ee0d8e4618177e355d00f5fcd8538ecb6aa"

SYNTH_NAME = "Ja" + "ne Ci" + "tizen"
SYNTH_UMRN = "G" + "1234" + "567"
SYNTH_PHI = f"Reviewed {SYNTH_NAME}, UMRN {SYNTH_UMRN} on morning round."
SYNTH_CLEAN = "Deploy checklist complete; no patient identifiers present."


@pytest.fixture(autouse=True)
def _clean_filter_state(monkeypatch):
    mpf._reset_cache_for_tests()
    outbound_guard._cache.clear()
    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
    yield
    mpf._reset_cache_for_tests()
    outbound_guard._cache.clear()


def test_default_filter_path_falls_back_to_vendored_when_external_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    orig_is_file = Path.is_file

    def _only_vendor(self: Path) -> bool:
        if self == VENDOR_FILTER:
            return orig_is_file(self)
        return False

    monkeypatch.setattr(Path, "is_file", _only_vendor)

    resolved = mpf._default_filter_path()
    assert Path(resolved).resolve() == VENDOR_FILTER.resolve()

    blocked_clean, reason_clean = mpf.check_messages_for_patient_data(
        [{"role": "user", "content": SYNTH_CLEAN}]
    )
    assert (blocked_clean, reason_clean) == (False, "ok")

    blocked_phi, reason_phi = mpf.check_messages_for_patient_data(
        [{"role": "user", "content": SYNTH_PHI}]
    )
    assert blocked_phi is True
    assert reason_phi != "patient_filter_unavailable"


def test_default_filter_path_prefers_home_ai_rules_over_vendored(tmp_path, monkeypatch):
    home_filter = tmp_path / "ai-rules" / "patient_filter.py"
    home_filter.parent.mkdir(parents=True, exist_ok=True)
    home_filter.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    assert Path(mpf._default_filter_path()) == home_filter


def test_explicit_invalid_env_var_still_fails_closed(tmp_path, monkeypatch):
    missing = str(tmp_path / "does_not_exist_patient_filter.py")
    monkeypatch.setenv(mpf.ENV_VAR, missing)

    assert mpf._default_filter_path() == missing
    assert mpf.check_messages_for_patient_data([{"role": "user", "content": SYNTH_CLEAN}]) == (
        True,
        "patient_filter_unavailable",
    )
    assert mpf.mask_patient_details(SYNTH_CLEAN) == mpf.UNAVAILABLE
    with pytest.raises(mpf.PatientScreeningRefused) as excinfo:
        mpf.screen_structured_patient_data(
            {"note": SYNTH_CLEAN},
            require_filter=True,
            raise_on_refusal=True,
        )
    assert excinfo.value.reason == "patient_filter_unavailable"


def test_vendored_filter_exposes_updated_helpers_and_blocks_vendor_tokens_and_phi():
    assert hashlib.sha256(VENDOR_FILTER.read_bytes()).hexdigest() == PIN_FILTER_SHA256
    assert hashlib.sha256(VENDOR_SPEC.read_bytes()).hexdigest() == PIN_SPEC_SHA256
    assert PIN_COMMIT in (VENDOR_DIR / "PROVENANCE.md").read_text(encoding="utf-8-sig")

    mod = mpf._load(str(VENDOR_FILTER))
    assert not isinstance(mod, Exception)
    assert callable(getattr(mod, "_is_filter_enabled", None))
    assert getattr(mod, "_EitherBoundary", None) is not None

    # Synthetic runtime-assembled vendor tokens added in ai-rules since f33002d3.
    synth_google_oauth = "ya29." + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    synth_tg_bot_token = "123456789" + ":AA" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
    synth_cf_header = "CF-Access-Client-Secret: " + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
    for sample in (synth_google_oauth, synth_tg_bot_token, synth_cf_header):
        res = mod.redact_object_patient_data(f"debug {sample}")
        assert res["blocked"] is True
        assert outbound_guard.guard_text(f"debug {sample}") == f"debug {outbound_guard.HIDDEN}"

    masked = outbound_guard.guard_text(SYNTH_PHI)
    assert SYNTH_NAME not in masked
    assert SYNTH_UMRN not in masked
    assert "[patient details removed]" in masked


@pytest.mark.parametrize("env_val", [None, "", "   "])
def test_supermemory_require_filter_and_default_mask_unchanged_when_env_unset(env_val, monkeypatch):
    if env_val is None:
        monkeypatch.delenv(mpf.ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(mpf.ENV_VAR, env_val)

    # Default optional mask remains off-by-default when HERMES_PATIENT_FILTER is unset/blank.
    assert mpf.is_enabled() is False
    assert mpf.mask_patient_details(SYNTH_PHI) == SYNTH_PHI

    # Strict Supermemory screening still refuses dispatch when HERMES_PATIENT_FILTER is unset/blank.
    assert mpf.mask_patient_details(SYNTH_CLEAN, require_filter=True) == mpf.UNAVAILABLE
    with pytest.raises(mpf.PatientScreeningRefused) as excinfo:
        mpf.screen_structured_patient_data(
            {"note": SYNTH_CLEAN},
            require_filter=True,
            raise_on_refusal=True,
        )
    assert excinfo.value.reason == "patient_filter_unavailable"


def _overlap_probe():
    """A stand-in filter module that raises, as the real one can, when two threads are inside it at once."""
    busy = threading.Lock()

    class Probe:
        @staticmethod
        def _enter(value):
            if not busy.acquire(blocking=False):
                raise KeyError(("names", str(value)))
            try:
                time.sleep(0.005)  # health: allow HX013 -- deliberate brief hold inside lock to detect unsynchronised concurrent entry without deadlocking serialised callers
            finally:
                busy.release()

        @classmethod
        def redact_object_patient_data(cls, value):
            cls._enter(value)
            return {"blocked": False, "changed": False, "value": value}

        @classmethod
        def check_object_patient_data(cls, value, tier=None):
            cls._enter(value)
            return {"blocked": False, "reasons": []}

    return Probe


@pytest.mark.parametrize("surface", ["outbound", "memory", "structured", "minimax"])
def test_filter_calls_never_overlap_between_threads(surface, monkeypatch):
    probe = _overlap_probe()
    monkeypatch.setattr(outbound_guard, "_load", lambda path: probe)
    monkeypatch.setattr(mpf, "_load", lambda path: probe)
    monkeypatch.setenv(mpf.ENV_VAR, "probe")
    call, expected = {
        "outbound": (lambda: outbound_guard.guard_text(SYNTH_CLEAN), SYNTH_CLEAN),
        "memory": (lambda: mpf.mask_patient_details(SYNTH_CLEAN), SYNTH_CLEAN),
        "structured": (
            lambda: mpf.screen_structured_patient_data({"note": SYNTH_CLEAN}, require_filter=True),
            {"note": SYNTH_CLEAN},
        ),
        "minimax": (
            lambda: mpf.check_messages_for_patient_data([{"role": "user", "content": SYNTH_CLEAN}]),
            (False, "ok"),
        ),
    }[surface]
    results = []
    start = threading.Barrier(6)

    def worker():
        start.wait(timeout=10)
        results.extend(call() for _ in range(5))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert results == [expected] * 30


def test_filter_error_never_puts_the_text_in_the_log(monkeypatch, caplog):
    class Raises:
        @staticmethod
        def redact_object_patient_data(value):
            raise KeyError(("names", value))

    monkeypatch.setattr(outbound_guard, "_load", lambda path: Raises)
    with caplog.at_level(logging.DEBUG, logger=outbound_guard.logger.name):
        assert outbound_guard.guard_text(SYNTH_PHI) == outbound_guard.WITHHELD_NOTICE
    assert "KeyError" in caplog.text
    assert SYNTH_NAME not in caplog.text
    assert SYNTH_UMRN not in caplog.text
