"""The optional patient-detail mask on memory-provider egress (agent.memory_patient_filter)."""

from __future__ import annotations

import textwrap

import pytest

from agent import memory_patient_filter as mpf


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    mpf._reset_cache_for_tests()
    monkeypatch.delenv(mpf.ENV_VAR, raising=False)
    yield
    mpf._reset_cache_for_tests()


def _fake_filter(tmp_path, body):
    path = tmp_path / "patient_filter.py"
    path.write_text(textwrap.dedent(body))
    return str(path)


FAKE = """
PATIENT_MASK = '[patient details removed]'
def _mask_val(value):
    if isinstance(value, str):
        if 'UMRN 1234567' in value and 'Jane Citizen' in value:
            return value.replace('Jane Citizen', PATIENT_MASK).replace('UMRN 1234567', PATIENT_MASK), True, False
        if 'UNMASKABLE' in value:
            return value, False, True
        return value, False, False
    if isinstance(value, list):
        out, ch, bl = [], False, False
        for item in value:
            nv, nc, nb = _mask_val(item)
            out.append(nv); ch = ch or nc; bl = bl or nb
        return out, ch, bl
    if isinstance(value, tuple):
        out, ch, bl = _mask_val(list(value))
        return tuple(out), ch, bl
    if isinstance(value, dict):
        out, ch, bl = {}, False, False
        for k, v in value.items():
            nv, nc, nb = _mask_val(v)
            out[k] = nv; ch = ch or nc; bl = bl or nb
        return out, ch, bl
    return value, False, False

def redact_object_patient_data(value):
    out, changed, blocked = _mask_val(value)
    if blocked:
        return {'value': value, 'changed': False, 'blocked': True, 'reasons': ['x']}
    return {'value': out, 'changed': changed, 'blocked': False, 'reasons': ['umrn_and_name'] if changed else []}
"""


def test_off_by_default_leaves_text_alone():
    assert mpf.mask_patient_details("Saw Jane Citizen UMRN 1234567") == "Saw Jane Citizen UMRN 1234567"


def test_masks_patient_details_when_configured(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path, FAKE))
    out = mpf.mask_patient_details("Saw Jane Citizen UMRN 1234567 today")
    assert "Jane Citizen" not in out and "1234567" not in out
    assert mpf.mask_patient_details("plain notes") == "plain notes"


def test_unmaskable_text_is_withheld(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path, FAKE))
    assert mpf.mask_patient_details("UNMASKABLE text") == "[patient details removed]"


def test_missing_filter_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, str(tmp_path / "nope.py"))
    assert mpf.mask_patient_details("anything") == mpf.UNAVAILABLE


def test_raising_filter_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path, "def redact_object_patient_data(v):\n    raise RuntimeError('x')\n"))
    assert mpf.mask_patient_details("anything") == mpf.UNAVAILABLE


def test_memory_manager_egress_uses_the_mask(tmp_path, monkeypatch):
    from agent import memory_manager

    monkeypatch.setenv(mpf.ENV_VAR, _fake_filter(tmp_path, FAKE))
    user, msgs = memory_manager._redact_for_provider(
        "Saw Jane Citizen UMRN 1234567", [{"role": "user", "content": "Jane Citizen UMRN 1234567 reviewed"}]
    )
    assert "1234567" not in user and "Jane Citizen" not in user
    assert "1234567" not in msgs[0]["content"]
