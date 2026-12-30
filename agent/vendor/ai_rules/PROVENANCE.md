# Vendored from BigSimmo/ai-rules

Byte-identical copies (do not edit; refresh by re-vendoring a newer ai-rules `main` commit and updating the pins in `tests/agent/test_outbound_guard.py`):

| File | Source | sha256 |
| --- | --- | --- |
| `patient_filter.py` | `BigSimmo/ai-rules` PR #991 head `b68aae73cdf6228d535e9f3b1b2a8f42b5764958` (draft, 30 Dec 2026) | `b54081c2d64cb945c452f41b34dc4da27c1ab9e0484a5a91b2086ea1c08cd540` |
| `sensitive-patterns.json` | same commit | `239560081fa3505e54b12ed05b603ee0d8e4618177e355d00f5fcd8538ecb6aa` |

Used by `agent/outbound_guard.py`, and by `agent/memory_patient_filter.py` as its last fallback when `HERMES_PATIENT_FILTER` is unset. The Python twin is canonical-equivalent to `patient-filter.mjs`.
