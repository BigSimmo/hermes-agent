# Vendored from BigSimmo/ai-rules

Byte-identical copies (do not edit; refresh by re-vendoring a newer ai-rules `main` commit and updating the pins in `tests/agent/test_outbound_guard.py`):

| File | Source | sha256 |
| --- | --- | --- |
| `patient_filter.py` | `BigSimmo/ai-rules` @ `9b3b24a980ff4c4d774d541660ae68159caa992e` (`main`, 28 Dec 2026; last modified in `4902e805`, 24 Dec 2026) | `076fee0d7f8e8137cf6b73aefdfec9b641838fe7963cafbad9f59830aa6fca85` |
| `sensitive-patterns.json` | same commit (last modified in `3e0bde73`, 27 Dec 2026) | `239560081fa3505e54b12ed05b603ee0d8e4618177e355d00f5fcd8538ecb6aa` |

Used by `agent/outbound_guard.py` and as the final fallback in `agent/memory_patient_filter.py::_default_filter_path()`. The Python twin is canonical-equivalent to `patient-filter.mjs`.
