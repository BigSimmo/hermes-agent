# Vendored from BigSimmo/ai-rules

Byte-identical copies (do not edit; refresh by re-vendoring a newer ai-rules `main` commit and updating the pins in `tests/agent/test_outbound_guard.py`):

| File | Source | sha256 |
| --- | --- | --- |
| `patient_filter.py` | `BigSimmo/ai-rules` @ `6dc4092c04e2c3c8aec73655b76fed8ec9ea394d` (`main`, includes slow-regex fixes PR 666 and PR 678) | `3a0eece8a45b9b5821a97fd98324ccdaac7b1e2ba798981a7942f1f2627d3b72` |
| `sensitive-patterns.json` | same commit | `31f6458dc04bc45da55423ab412369f030a77b85d386749b37b94364c8f6ab27` |

Used only by `agent/outbound_guard.py`. The Python twin is canonical-equivalent to `patient-filter.mjs`.
