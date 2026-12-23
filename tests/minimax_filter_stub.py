"""Synthetic always-clean patient filter for tests that exercise unrelated MiniMax behaviour.

MiniMax requests are withheld unless a filter is configured, so such tests must supply one.
"""

from pathlib import Path

SOURCE = """PATIENT_WRITE_TIER = 'paperclip_write'
def check_object_patient_data(value, tier='paperclip_write'):
    return {'blocked': False, 'reasons': []}
def redact_object_patient_data(value):
    return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}
"""


def write_clean_filter(directory) -> str:
    path = Path(directory) / "patient_filter.py"
    path.write_text(SOURCE, encoding="utf-8")
    return str(path)
