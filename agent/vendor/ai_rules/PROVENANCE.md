# Vendored from BigSimmo/ai-rules

Byte-identical copies (do not edit; refresh by re-vendoring a newer ai-rules `main` commit and updating the pins in `tests/agent/test_outbound_guard.py`):

| File | Source | sha256 |
| --- | --- | --- |
| `patient_filter.py` | `BigSimmo/ai-rules` @ `10889f384dc888f1e24d83959c20b150e17a8e88` (`main`, 27 Dec 2026; last modified in `4902e805`, 24 Dec 2026) | `076fee0d7f8e8137cf6b73aefdfec9b641838fe7963cafbad9f59830aa6fca85` |
| `sensitive-patterns.json` | same commit | `db7ba99793bfde18262912d8cc696caca51942668217fa1961c85de26f44f2d5` |

Used by `agent/outbound_guard.py` and as the final fallback in `agent/memory_patient_filter.py::_default_filter_path()`. The Python twin is canonical-equivalent to `patient-filter.mjs`.
