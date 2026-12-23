"""Shared zero-dependency two-tier patient data filter (Phase A4, S1a-calibrated).

Canonical spec: ./sensitive-patterns.json (v2.0.0). Fails closed to embedded v2 spec
if the JSON file is missing or corrupt. Semantics match ./patient-filter.mjs.
"""
from __future__ import annotations

import bisect
import copy
import json
import pathlib
import re
from typing import Any

DEFAULT_SPEC_PATH = pathlib.Path(__file__).resolve().with_name('sensitive-patterns.json')

_EMBEDDED_FALLBACK_WA_ROUTING: dict[str, Any] = {
    'wa_health_email_regex': r'@(?:[\w-]+\.)*health\.wa\.gov\.au\b',
    'wa_health_domain_regex': r'(?:^|[^\w.-])(?:[\w-]+\.)*health\.wa\.gov\.au\b',
    'wa_health_exchange_dn_regex': r'/o=(?:HealthWA|[A-Za-z0-9_-]+)\b',
    'blocked_send_domains': ['agentmail.to'],
    'wa_health_prohibited_recipients_regex': (
        r'(?:^|[\s<,;"\'])([a-z0-9._%+-]*(?:servicedesk|helpdesk|it\.support|ict|hss|privacy|'
        r'foi|infogov|governance|postmaster|mailadmin|exchange|cybersecurity|security|'
        r'records\.management)[a-z0-9._%+-]*@(?:[\w-]+\.)*(?:health\.wa|wa)\.gov\.au)\b'
    ),
}

_EMBEDDED_FALLBACK_SPEC: dict[str, Any] = {
    'schema_version': '2.0.0',
    's1a_umrn_slot': {
        's1a_calibrated': True,
        'umrn_regex': r'\b(?:UMRN\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?)?(?:[G-Z]\d{7}\b|[A-F]\d{7}\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b)|(?<![0-9A-Za-z]-)(?!S-1-\d{1,2}-)[A-Z](?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]{1,3}(?!\d[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]\d{3}[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]\d{3}\b)\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]?\d){6}|\d{3}[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]\d{4})\b(?![ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]?\d|-[0-9A-Fa-f]{4}))',
        'umrn_flags': 'i',
        'labelled_umrn_regex': r'\b(?:UMRN|MRN|URN|hospital[\s_]{0,3}(?:number|num|no|id)\b(?!\D{0,8}(?:0\d\)?[ -]?)?\d{4}[ -]\d{4}\b))(?:\\?["\x27])?\s*(?:(?:no\.?|number|#)\s*)?(?:\.\s*)?(?:is\s+)?(?:[:#-]\s*(?:\\?["\x27])?)?(?:[A-Z][ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]{0,3})?(?!\d{4}[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]{1,3}\d{2}[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]{1,3}\d{2}\b)\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]{0,3}\d){5,7}\b',
        'labelled_umrn_flags': 'i',
        'patient_name_regex': (
            r"(?:\b(?:[Pp]atient|PATIENT|[Pp]t|PT)\s+[A-Z][a-z'’-]{1,24}(?:\s+[A-Z][a-z'’-]{1,24}){1,2}\b|\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Ss]urname|SURNAME|"
            r"[Gg]iven\s+[Nn]ame|GIVEN\s+NAME|[Rr]e|RE)\s*[:#-]\s*[A-Z][a-z'’-]{1,24}"
            r"(?:\s+[A-Z][a-z'’-]{1,24}){1,2}\b|\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\s*,\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\b)[A-Z]{2,20},\s*[A-Z][a-z'’-]{1,20}\b)"
        ),
        'patient_name_flags': '',
        'proximity_chars': 240,
        'require_both_in_read_tier': True,
    },
    'read_tier': {
        'mode': 'umrn_and_name_only',
        'blanket_wa_health_block': False,
        'uses_s1a_slot': True,
    },
    'store_send_tier': {
        'inherits_read_tier': True,
        'blanket_wa_health_block': False,
        'patterns': [
            {
                'id': 'labelled_umrn_mrn',
                'regex': r'\b(?:UMRN|MRN|URN)\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?(?:[A-Z][\s-]?)?(?:\d[\s-]?){4,9}\d\b',
                'flags': 'i',
            },
            {
                'id': 'medicare_number',
                'regex': (
                    r'\b(?:medicare(?:\s*(?:no\.?|num|number|#|id|card))?\s*(?:[:#-]\s*)?)?'
                    r'[2-6]\d{3}[\s-]?\d{5}[\s-]?\d(?:[\s/-]?\d)?\b'
                ),
                'flags': 'i',
                'require_keyword_context': r'\bmedicare\b',
            },
            {
                'id': 'ihi_number',
                'regex': r'\b(?:IHI\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?)?800360(?:[\s-]?\d{4}){2}[\s-]?\d{2}\b',
                'flags': 'i',
            },
            {
                'id': 'ndis_id',
                'regex': r'\bNDIS\s*(?:participant\s*)?(?:(?:no\.?|number|id|#)\s*)?(?:[:#-]\s*)?\d{9}\b',
                'flags': 'i',
            },
            {
                'id': 'dva_id',
                'regex': r'\bDVA\s*(?:(?:file|card)\s*)?(?:(?:no\.?|number|id|#)\s*)?(?:[:#-]\s*)?[A-Z]{1,2}\d{5,8}[A-Z]?\b',
                'flags': 'i',
            },
            {
                'id': 'mha_patient_id',
                'regex': (
                    r'\b(?:MHA\s*(?:order\s+ref|order\s+no\.?|order\s+number|id|no\.?|number|order|ref)'
                    r'\s*(?:[:#-]\s*)?[A-Z0-9-]{4,14}|Form\s+(?:1[A-D]|2|3[A-D]|4[A-B]|5[A-B]|6[A-D]|'
                    r'7[A-D]|8[A-B]|9|10[A-B]|11[A-B])\b[^\n]{0,80}\b(?:UMRN|DOB|patient\s*name|surname)\b)'
                ),
                'flags': 'i',
            },
        ],
        'cooccurrence_rules': [
            {
                'id': 'name_plus_dob',
                'a_regex': (
                    r"(?:\b(?:[Pp]atient\s+[Nn]ame|PATIENT\s+NAME|[Pp]t\s+[Nn]ame|PT\s+NAME|"
                    r"[Cc]lient\s+[Nn]ame|CLIENT\s+NAME|[Ss]urname|SURNAME|[Gg]iven\s+[Nn]ame|GIVEN\s+NAME)"
                    r"\s*[:#-]\s*[A-Z][a-z'’-]{1,24}(?:\s+[A-Z][a-z'’-]{1,24}){0,2}\b|"
                    r"\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Rr]e|RE)"
                    r"\s*[:#-]\s*[A-Z][a-z'’-]{1,24}(?:\s+[A-Z][a-z'’-]{1,24}){1,2}\b|"
                    r"\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\s*,\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\b)[A-Z]{2,20},\s*[A-Z][a-z'’-]{1,20}\b)"
                ),
                'a_flags': '',
                'b_regex': (
                    r'\b(?:DOB|D\.O\.B\.?|date\s+of\s+birth)\s*(?:[:#-]\s*)?'
                    r'(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2}|'
                    r'\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4})\b'
                ),
                'b_flags': 'i',
                'proximity_chars': 240,
            },
            {
                'id': 'name_plus_clinical_detail',
                'a_regex': (
                    r"(?:\b(?:[Pp]atient\s+[Nn]ame|PATIENT\s+NAME|[Pp]t\s+[Nn]ame|PT\s+NAME|"
                    r"[Cc]lient\s+[Nn]ame|CLIENT\s+NAME|[Ss]urname|SURNAME|[Gg]iven\s+[Nn]ame|GIVEN\s+NAME)"
                    r"\s*[:#-]\s*[A-Z][a-z'’-]{1,24}(?:\s+[A-Z][a-z'’-]{1,24}){0,2}\b|"
                    r"\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Rr]e|RE)"
                    r"\s*[:#-]\s*[A-Z][a-z'’-]{1,24}(?:\s+[A-Z][a-z'’-]{1,24}){1,2}\b|"
                    r"\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\s*,\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\b)[A-Z]{2,20},\s*[A-Z][a-z'’-]{1,20}\b)"
                ),
                'a_flags': '',
                'b_regex': (
                    r'\b(?:diagnos(?:is|ed)|schizophrenia|bipolar|psychosis|suicid(?:al|e)|involuntary|'
                    r'inpatient|admitted|discharged|prescribed|clozapine|lithium|olanzapine|risperidone|'
                    r'depot|MSE|mental\s+state\s+exam|risk\s+assessment|triage\s+note|'
                    r'discharge\s+summary|referral\s+letter|ward\b|chart\b)\b'
                ),
                'b_flags': 'i',
                'proximity_chars': 240,
            },
            {
                'id': 'dob_plus_clinical_detail',
                'a_regex': (
                    r'\b(?:DOB|D\.O\.B\.?|date\s+of\s+birth)\s*(?:[:#-]\s*)?'
                    r'(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2}|'
                    r'\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4})\b'
                ),
                'a_flags': 'i',
                'b_regex': (
                    r'\b(?:diagnos(?:is|ed)|schizophrenia|bipolar|psychosis|suicid(?:al|e)|involuntary|'
                    r'inpatient|admitted|discharged|prescribed|clozapine|lithium|olanzapine|risperidone|'
                    r'depot|MSE|mental\s+state\s+exam|risk\s+assessment|triage\s+note|'
                    r'discharge\s+summary|referral\s+letter|ward\b|chart\b)\b'
                ),
                'b_flags': 'i',
                'proximity_chars': 240,
            },
            {
                'id': 'lowercase_name_plus_umrn',
                'a_regex': (
                    r"\b(?:[Pp]atient(?:\s*[Nn]ame)?|PATIENT(?:\s*NAME)?|[Pp]t|PT|name|[Ss]urname|SURNAME|[Gg]iven\s+[Nn]ame|GIVEN\s+NAME)\s*[:#]+\s*"
                    "[a-z\u00c0-\u024f][a-z\u00c0-\u024f'’-]{1,24}\\s+[A-Za-z\u00c0-\u024f][a-z\u00c0-\u024f'’-]{1,24}(?:\\s+[A-Za-z\u00c0-\u024f][a-z\u00c0-\u024f'’-]{1,24})?\\b"
                ),
                'a_flags': '',
                'b_regex': (
                    r'\b(?:UMRN|MRN|URN)?\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?(?:[G-Z]\d{7}\b|[A-F]\d{7}\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b))'
                    r'|\b(?:UMRN|MRN|URN)\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?[A-Z]?\d{6,8}\b'
                ),
                'b_flags': 'i',
                'proximity_chars': 240,
            },
        ],
    },
}

_EXPLICIT_CLINICAL_KEY_RE = re.compile(
    r'^(?:patient(?:[_. ]?(?:name|dob|id|umrn|mrn))?|surname|given[_. ]?name|'
    r'(?:client|pt)[_. ]?(?:name|dob|id|umrn|mrn)|umrn|mrn|urn|dob|date_?of_?birth|'
    r'medicare(?:_?number)?|ihi|ndis|dva|mha(?:_?(?:ref|order|id|no|number))?)$',
    re.IGNORECASE,
)
# Number fields the core filter reads by label ({'tfn': '...'}); medicare and medicare_number are labelled above.
_TFN_KEY_RE = re.compile(r'tax[ _-]?file[ _-]?(?:number|num|no)|tfn', re.I)
_MEDICARE_CARD_KEY_RE = re.compile(r'medicare(?:[ _-]?card(?:[ _-]?(?:number|num|no|id))?|[ _-]?(?:number|num|no|id))', re.I)
_PATIENT_SCOPED_NAME_RE = re.compile(r'^(?:full[_. ]?)?name$', re.I)
_SYNTHETIC_FIXTURE_PATH = r'(?:\.test\.[^/.\s]+$|(?:^|/)(?:tests|fixtures)/[^/].*)'


def _format_clinical_leaf(key_path: list[str], key: str, value: str) -> str:
    # A secret held under a secret-named key ({"password": "..."}) is read as an assignment so the core filter sees it.
    if isinstance(key, str) and _SECRET_KEY_RE.fullmatch(key):
        # The raw value follows on its own line so the other checks (tokens, cards, IDs) still see it unescaped.
        return f'{key}={json.dumps(str(value), ensure_ascii=False)}\n{value}'
    patient_scope = any(part.lower() in ('patient', 'patients', 'client', 'pt') for part in key_path[:-1])
    if patient_scope and _PATIENT_SCOPED_NAME_RE.fullmatch(key):
        return f'patient name: {value}'
    if _TFN_KEY_RE.fullmatch(key):
        return f'TFN: {value.strip()}'
    if _MEDICARE_CARD_KEY_RE.fullmatch(key):
        return f'medicare: {value.strip()}'
    if not _EXPLICIT_CLINICAL_KEY_RE.fullmatch(key):
        return value
    label = re.sub(r'([a-z])([A-Z])', r'\1 \2', key).replace('_', ' ').replace('.', ' ')
    return f'{label}: {value}'


# Only callers scanning a local synthetic file supply source_path. An outbound
# payload's own path fields never establish an exemption.
def _is_synthetic_fixture_path(source_path: str | None, spec: dict[str, Any]) -> bool:
    if not isinstance(source_path, str) or not source_path.strip():
        return False
    normalized = source_path.replace('\\', '/')
    if re.search(r'[\x00-\x1f]', normalized) or any(re.fullmatch(r'\.\.[. ]*', part) for part in normalized.split('/')):
        return False
    pattern = spec.get('synthetic_fixture_path_regex', _SYNTHETIC_FIXTURE_PATH)
    if not isinstance(pattern, str) or not pattern:
        return False
    try:
        return bool(re.search(pattern, normalized, re.I))
    except re.error:
        return False


_CHUNK_SIZE = 65536
_CHUNK_OVERLAP = 512

_default_spec_cache: dict[str, Any] | None = None
_compiled_cache: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}


def _clone_fallback_spec() -> dict[str, Any]:
    spec = copy.deepcopy(_EMBEDDED_FALLBACK_SPEC)
    spec['degraded'] = True
    return spec


def _is_valid_patient_spec(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get('s1a_umrn_slot'), dict)
        and isinstance(obj.get('read_tier'), dict)
        and isinstance(obj.get('store_send_tier'), dict)
    )


def load_patient_spec(spec_path: pathlib.Path | str | None = None) -> dict[str, Any]:
    global _default_spec_cache
    is_default = spec_path is None
    if is_default and _default_spec_cache is not None:
        return _default_spec_cache
    target = DEFAULT_SPEC_PATH if spec_path is None else pathlib.Path(spec_path)
    try:
        raw = target.read_text(encoding='utf-8-sig')
        parsed = json.loads(raw)
        pf = parsed.get('patient_filter') if isinstance(parsed, dict) else None
        if not _is_valid_patient_spec(pf):
            fb = _clone_fallback_spec()
            if is_default:
                _default_spec_cache = fb
            return fb
        spec = dict(pf)
        spec['degraded'] = False
        if is_default:
            _default_spec_cache = spec
        return spec
    except Exception:
        fb = _clone_fallback_spec()
        if is_default:
            _default_spec_cache = fb
        return fb


def load_wa_health_routing_spec(spec_path: pathlib.Path | str | None = None) -> dict[str, Any]:
    target = DEFAULT_SPEC_PATH if spec_path is None else pathlib.Path(spec_path)
    try:
        raw = target.read_text(encoding='utf-8-sig')
        parsed = json.loads(raw)
        routing = parsed.get('wa_health_routing_and_send') if isinstance(parsed, dict) else None
        if isinstance(routing, dict) and isinstance(routing.get('wa_health_prohibited_recipients_regex'), str):
            out = dict(routing)
            out['degraded'] = False
            return out
    except Exception:
        pass
    out = copy.deepcopy(_EMBEDDED_FALLBACK_WA_ROUTING)
    out['degraded'] = True
    return out


def _compile_regex(pattern: str, flags_str: str = '') -> re.Pattern[str]:
    flags = 0
    if 'i' in (flags_str or '').lower():
        flags |= re.IGNORECASE
    if 'm' in (flags_str or '').lower():
        flags |= re.MULTILINE
    if 's' in (flags_str or '').lower():
        flags |= re.DOTALL
    return re.compile(pattern, flags)


def _compile_spec(spec: dict[str, Any]) -> dict[str, Any]:
    key = id(spec)
    cached = _compiled_cache.get(key)
    if cached is not None and cached[0] is spec:
        return cached[1]
    slot = spec.get('s1a_umrn_slot') or _EMBEDDED_FALLBACK_SPEC['s1a_umrn_slot']
    store = spec.get('store_send_tier') or _EMBEDDED_FALLBACK_SPEC['store_send_tier']
    prox = slot.get('proximity_chars', 240)
    compiled = {
        's1a_calibrated': bool(slot.get('s1a_calibrated')),
        'proximity_chars': int(prox) if isinstance(prox, (int, float)) else 240,
        'require_both_in_read_tier': slot.get('require_both_in_read_tier', True) is not False,
        'umrn_re': _compile_regex(slot['umrn_regex'], slot.get('umrn_flags', 'i')),
        'labelled_umrn_re': (
            _compile_regex(slot['labelled_umrn_regex'], slot.get('labelled_umrn_flags', 'i'))
            if slot.get('labelled_umrn_regex')
            else None
        ),
        'patient_name_re': _compile_regex(slot['patient_name_regex'], slot.get('patient_name_flags', '')),
        'inherits_read_tier': store.get('inherits_read_tier', True) is not False,
        'patterns': [
            {
                'id': str(p.get('id') or 'pattern'),
                're': _compile_regex(p['regex'], p.get('flags', 'i')),
                'keyword_re': (
                    re.compile(p['require_keyword_context'], re.IGNORECASE)
                    if p.get('require_keyword_context')
                    else None
                ),
            }
            for p in (store.get('patterns') or [])
            if isinstance(p, dict) and p.get('regex')
        ],
        'cooccurrence_rules': [
            {
                'id': str(r.get('id') or 'cooccurrence'),
                'a_re': _compile_regex(r['a_regex'], r.get('a_flags', '')),
                'b_re': _compile_regex(r['b_regex'], r.get('b_flags', 'i')),
                'proximity_chars': (
                    int(r['proximity_chars'])
                    if isinstance(r.get('proximity_chars'), (int, float))
                    else 240
                ),
            }
            for r in (store.get('cooccurrence_rules') or [])
            if isinstance(r, dict) and r.get('a_regex') and r.get('b_regex')
        ],
    }
    if len(_compiled_cache) > 32:
        _compiled_cache.clear()
    _compiled_cache[key] = (spec, compiled)
    return compiled


def _find_spans(regex: re.Pattern[str] | None, text: str) -> list[tuple[int, int]]:
    if regex is None or not text:
        return []
    return [(m.start(), m.end()) for m in regex.finditer(text) if m.end() > m.start()]


def _span_distance(a: tuple[int, int], b: tuple[int, int]) -> int:
    return max(0, max(a[0] - b[1], b[0] - a[1]))


def _find_proximity_spans(
    spans_a: list[tuple[int, int]],
    spans_b: list[tuple[int, int]],
    max_dist: int,
) -> list[tuple[int, int]]:
    # Every span of A or B that has a partner in the other list within max_dist, each listed once. Callers only test for
    # any span and merge the spans for redaction, so listing a span once per partner added nothing. Sorting the partners
    # and keeping a running maximum of their ends answers each span in log time (B3 ReDoS fix, JOSA-1166: the old
    # pair-by-pair loop was quadratic in the number of spans).
    if not spans_a or not spans_b or not max_dist >= 0:
        return []
    return _spans_with_partner(spans_a, spans_b, max_dist) + _spans_with_partner(spans_b, spans_a, max_dist)


def _spans_with_partner(
    spans: list[tuple[int, int]],
    others: list[tuple[int, int]],
    max_dist: int,
) -> list[tuple[int, int]]:
    ordered = sorted(others, key=lambda o: o[0])
    starts = [o[0] for o in ordered]
    max_end: list[int] = []
    mx = None
    for o in ordered:
        if mx is None or o[1] > mx:
            mx = o[1]
        max_end.append(mx)
    out: list[tuple[int, int]] = []
    for a in spans:
        # The gap between a and b is at most max_dist exactly when b starts by a[1] + max_dist and ends at or after
        # a[0] - max_dist.
        hi = bisect.bisect_right(starts, a[1] + max_dist)
        if hi > 0 and max_end[hi - 1] >= a[0] - max_dist:
            out.append(a)
    return out


# --- Core content filter (Josh, 19 Dec 2026 13:51 AWST, "Keep mask and mail rule") ---------------------------
# One content filter, the same on every route that screens content. It flags only: (a) secrets (passwords, private
# keys, bearer/provider tokens, JWTs, URL passwords); (b) bank account and card numbers; (c) tax file, Medicare and
# passport numbers; (d) a UMRN/MRN next to a likely patient name (the paperclip_write name rule). 'store_send' is this
# same filter unless HARDSTOPS_STRICT=1 (the older store_send patterns come back). Mirrors CORE_* in ./patient-filter.mjs.
CORE_REASONS = {
    'secret': 'secret',
    'card': 'card_number',
    'bank': 'bank_account',
    'tfn': 'tax_file_number',
    'medicare': 'medicare_number',
    'passport': 'passport_number',
}
_CORE_NON_PATIENT_REASONS = frozenset(CORE_REASONS.values())


def core_filter_strict(env: Any = None) -> bool:
    import os
    e = os.environ if env is None else env
    return str(e.get('HARDSTOPS_STRICT', '') or '').strip() == '1'


_A = re.ASCII
_CORE_PLACEHOLDER_RE = re.compile(
    r'(?:\[REDACTED(?::[^\]]+)?\]|\[[^\]]*removed\]|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%'
    r'|(?:your|example|placeholder|replace|insert|changeme|redacted|dummy|sample|fake|test)(?:[-_ ].*)?|password|passphrase|passwd|passcode|pin|token|api[-_]?key|secret|xxx+|\*+|\.+|•+)',
    re.I,
)
_CORE_REFERENCE_VALUE_RE = re.compile(
    r'^(?:(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|env|secrets|vars|config|settings|self|this|ctx|context|req|request|args|options|opts|params)\b[.\[(]|[A-Za-z_$][\w$.]*\()'
    r'|^(?:loaded|stored|read|fetched|managed|configured|resolved|sourced|injected|retrieved|pulled|kept|held|saved|defined|set|provided)_(?:from|in|by|via|at|into|on)_',
    re.I | _A,
)
# A private key block. _pem_spans below gives the same matches as
# r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?', but finds the next
# END line once instead of searching to the end of the text again after every BEGIN line (B3 ReDoS fix, JOSA-1166).
_CORE_PEM_BEGIN_RE = re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', _A)
_CORE_PEM_END_RE = re.compile(r'-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----', _A)
_CORE_PROVIDER_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9_])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|sm_[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}'
    r'|xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|ops_[A-Za-z0-9_+/=-]{40,}'
    r'|sb_secret_[A-Za-z0-9_-]{16,}|(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}'
    r'|pypi-[A-Za-z0-9_-]{30,}|ntn_[A-Za-z0-9_-]{20,}|pcp_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])',
    _A,
)
_CORE_JWT_RE = re.compile(r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])', _A)
_CORE_BEARER_RE = re.compile(r'\bBearer\s+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9._~+/=-])', re.I | _A)
# A password inside a URL ("scheme://user:password@host"). The scheme is found by looking back from "://" (B3 ReDoS fix:
# the old single pattern re-read a long run of scheme characters from every start). _url_password_matches below gives
# the same matches as r'\b[a-z][a-z0-9+.-]*://[^\s/@:<>"\'`]*:([^\s/@<>"\'`]+)@' with re.I | re.A.
_CORE_URL_PASSWORD_TAIL_RE = re.compile(r'://[^\s/@:<>"\'`]*:([^\s/@<>"\'`]+)@', re.I | _A)
# "name = value" where the name ends in a secret word (api_key, password, token...). The name is read as one run of name
# characters and checked once (B3 ReDoS fix: the old single pattern re-read long "a-b-c-..." runs from every start).
# _assign_matches below gives the same matches as the old pattern:
# r'\b((?:[A-Za-z][A-Za-z0-9]*[_-])*(?:<secret word>))["\']?\s*[:=]\s*(<value>)' with re.I | re.A.
_CORE_ASSIGN_WORD_RE = re.compile(
    r'(?:api[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token'
    r'|token|password|pass[_-]?phrase|passwd|pwd|secret|client[_-]?secret|private[_-]?key)',
    re.I | _A,
)
_CORE_ASSIGN_WORD_MAX = 17  # the longest secret word ("secret_access_key")
_CORE_ASSIGN_NAME_RUN_RE = re.compile(r'[A-Za-z0-9_-]+', _A)
_CORE_ASSIGN_TAIL_RE = re.compile(
    r'(?:\\?["\'])?[\s\u00a0\u2000-\u200a\u202f\u3000]*[:=][\s\u00a0\u2000-\u200a\u202f\u3000]*(\\"[^"\\\n]*\\"|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"\'`<>]|\Z))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"\'`<>]+)', re.I | _A,
)
_CORE_AUTH_BEARER_RE = re.compile(r'\bAuthorization["\']?[ \t]*[:=][ \t]*["\']?Bearer[ \t]+["\']?([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])["\']?', re.I | _A)
_CORE_PROSE_PASSWORD_RE = re.compile(
    r'\b(?:password|pass[ _-]?phrase|passwd|pwd)[ \t]+is\b(?:[ \t]*([:=])[ \t]*|[ \t]+)'
    r'("(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"\'`<>]|\Z))|(?!password\b|pass[ _-]?phrase\b|passwd\b|pwd\b)[^\s\u00a0\u2000-\u200a\u202f\u3000,;"\'`<>]+)',
    re.I | _A,
)
_CORE_PASSCODE_PIN_RE = re.compile(
    r'(?<![A-Za-z0-9])(passcode|pin(?:[ \t]+(?:code|number|no\.?))?)(?:[ \t]+is\b(?:[ \t]*([:=])[ \t]*|[ \t]+)|(?:\\?["\'])?[ \t]*([:=])[ \t]*|[ \t]*#[ \t]*(?:([:=])[ \t]*)?)'
    r'(\\"[^"\\\n]*\\"|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"\'`<>]|\Z))|(?!passcode\b|pin\b)(?:\d+(?=[ \t]*\}(?:[\s,;}\]"\'`<>]|\Z))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"\'`<>]+))',
    re.I | _A,
)
_CORE_PASSCODE_PIN_PREFIX_RE = re.compile(r'\b(?:[A-Za-z][A-Za-z0-9]{0,31}[_-]){1,4}\Z', _A)
_CORE_CLI_SECRET_RE = re.compile(
    r'--(?:password|pass[-_]?phrase|passwd|token|api[-_]?key|access[-_]?token|auth[-_]?token|secret|client[-_]?secret|private[-_]?key)(?:[\s\u00a0\u2000-\u200a\u202f\u3000]*=[\s\u00a0\u2000-\u200a\u202f\u3000]*|[\s\u00a0\u2000-\u200a\u202f\u3000]+)'
    r'("(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"\'`<>]|\Z))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"\'`<>]+)',
    re.I | _A,
)
_CORE_PROSE_NOT_SECRET_RE = re.compile(
    r'(?:required|optional|mandatory|incorrect|correct|invalid|valid|expired|expiring|missing|empty|blank|hidden|masked|redacted|encrypted|decrypted|hashed|salted|stored|saved|cached|loaded|changed|unchanged|updated|rotated|reset|deleted|removed|cleared|created|checked|verified|validated|accepted|rejected|blocked|allowed|disabled|enabled|locked|unlocked|active|inactive|forgotten|compromised|deprecated|supported|unsupported|configured|unconfigured|generated|protected|unprotected|provided|supplied|specified|expected|received|returned|selected|attached|included|excluded|replaced|restored|remembered|recognized|recognised|documented|restricted|recommended|established|maintained|accessible|acceptable|available|unavailable|different|identical|forbidden|permitted|submitted|confirmed|completed|cancelled|canceled|processed|displayed|preserved|overridden|inherited|associated|registered|provisioned|authorized|authorised|authenticated|automatically|currently|previously|temporary|permanent|sensitive|confidential|plaintext|cleartext|something|everything|anything|nothing|neither|another|already|default|present|visible|readable|writable|undefined|unknown|hardcoded|working|failing|running|waiting|loading|pending|passing|testing|checking|matching|blocking|masking|sending|storing|reading|writing|leaking|sharing|keeping|holding|setting|getting|broken|failed|leaked|copied|pasted|public|private|static|manual|normal|simple|unique|custom|global|remote|secure|unsafe|strong|medium|always|before|behind|within|inside|without|through|between|against|because|instead|needed|wanted|shared|synced|logged|passed|1password|case-sensitive|read-only|one-time|non-empty|auto-generated|user-defined|pre-shared|hard-coded|two-factor|multi-factor|client-side|server-side|short-lived|long-lived|single-use|self-service|well-formed|\d+-(?:bit|char|character|digit|word|byte|day|hour|min|minute|month|year)s?)',
    re.I | _A,
)
# Hyphenated descriptions ("user-supplied", "bcrypt-hashed", "operator-only"): a known describing word on each side.
# Read only in an unquoted "password is ..." sentence, never after ":" or "=". Any other hyphenated value is a secret.
_CORE_PROSE_COMPOUND_RE = re.compile(
    r'(?:user|client|server|system|admin|operator|owner|developer|vendor|customer|tenant|staff|team|host|app|application|service|platform|machine|browser|device|account|environment|session|project|site|vault|keychain|auto|automatically|randomly|pre|well|self|securely|externally|internally|centrally|manually|previously|properly|poorly|non|bcrypt|scrypt|argon2(?:id|i|d)?|pbkdf2|sha-?\d{1,3}|md5)-(?:hashed|salted|encrypted|protected|generated|supplied|provided|defined|specified|configured|managed|controlled|stored|rotated|issued|assigned|chosen|created|derived|dependent|specific|only)',
    _A,
)
_CORE_NOT_SECRET_NAME_RE = re.compile(r'(?:^|[_-])(?:page|next|prev|previous|cursor|continuation|sync|resume|csrf|xsrf|max|min|num|count)[_-]?token$', re.I | _A)
_CORE_CARD_RE = re.compile(
    r'(?<![\w.-])(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})(?![\w-]|\.\d)', _A)
_CORE_BSB_RE = re.compile(r'\bBSB\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?\d{3}[- ]?\d{3}\b', re.I | _A)
_CORE_ACCOUNT_RE = re.compile(r'\b(?:bank\s+)?(?:account|acct|a/c)\s*(?:no\.?|num(?:ber)?|#)\s*(?:[:#-]\s*)?\d(?:[ -]?\d){5,11}\b', re.I | _A)
_CORE_IBAN_RE = re.compile(r'\bIBAN\s*(?:[:#-]\s*)?[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b', re.I | _A)
_CORE_TFN_RE = re.compile(r'\b(?:TFN|tax\s+file\s+(?:no\.?|num(?:ber)?|#))\s*(?:is\s+)?(?:[:#-]\s*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}\b', re.I | _A)
_CORE_MEDICARE_RE = re.compile(r'\bmedicare(?:\s*(?:card|no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?(?:[:#-]\s*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?\b', re.I | _A)
# The same two numbers as a JSON key and value (`"tfn":"..."`, `"medicareNumber": 2...`), plain or escaped. Whole keys
# only, so ids, counts and item codes under other names (`medicare_item`, `tfn_valid`) pass. The key's two quotes must
# be the same kind, and both plain or both escaped: in `"note \"tfn":` the first belongs to another key's text. A list is taken whole
# when any item is such a number, so masking it leaves nothing behind.
_CORE_TFN_JSON_RE = re.compile(r"""(?:(?<=")(?<!\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))"|(?<=')(?<!\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))'|(?<=\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\"|(?<=\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\')[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*:[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*(?:\\?["'][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}(?![\dA-Za-z.-])""", re.I | _A)
_CORE_MEDICARE_JSON_RE = re.compile(r"""(?:(?<=")(?<!\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?"|(?<=')(?<!\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?'|(?<=\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\"|(?<=\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\')[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*:[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*(?:\\?["'][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?(?![\dA-Za-z.-])""", re.I | _A)
_CORE_TFN_JSON_LIST_RE = re.compile(r"""(?:(?<=")(?<!\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))"|(?<=')(?<!\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))'|(?<=\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\"|(?<=\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\')[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*:[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*\[""", re.I | _A)
_CORE_MEDICARE_JSON_LIST_RE = re.compile(r"""(?:(?<=")(?<!\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?"|(?<=')(?<!\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?'|(?<=\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\"|(?<=\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\')[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*:[\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*\[""", re.I | _A)
_CORE_TFN_ITEM_RE = re.compile(r"""[\[,][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*(?:\\?["'][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}(?![\dA-Za-z.-])""", re.I | _A)
_CORE_MEDICARE_ITEM_RE = re.compile(r"""[\[,][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*(?:\\?["'][\s\u00a0\u2000-\u200a\u202f\u205f\u3000\ufeff]*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?(?![\dA-Za-z.-])""", re.I | _A)
_CORE_PASSPORT_RE = re.compile(r'\bpassport(?:\s*(?:no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?(?:[:#-]\s*)?[A-Z]{1,2}\d{6,8}\b', re.I | _A)
_SECRET_KEY_RE = re.compile(
    r'(?:[A-Za-z0-9]+[_-])*(?:password|pass[_-]?phrase|passcode|pin|passwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|bearer|authorization)',
    re.I | _A,
)


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and ((raw[0] == raw[-1] == '"') or (raw[0] == raw[-1] == "'")):
        return raw[1:-1]
    return raw


# A secret-store reference ("op://Vault/Item/field", "HermesSecrets/EDGE_HUB_KEY": a path ending in an UPPER_SNAKE
# name) says where a secret lives; it is not the secret.
_CORE_STORE_REF_RE = re.compile(r'op://.+|[A-Za-z][\w.-]*(?:/[A-Za-z][\w.-]*)*/[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+', _A)


def _is_secret_value(val: str, min_len: int) -> bool:
    return (
        len(val) >= min_len
        and not _CORE_PLACEHOLDER_RE.fullmatch(val)
        and not _CORE_REFERENCE_VALUE_RE.search(val)
        and not _CORE_STORE_REF_RE.fullmatch(val)
    )


def _strip_trailing_prose_punct(val: str, quoted: bool) -> str:
    if quoted or _CORE_PLACEHOLDER_RE.fullmatch(val):
        return val
    clean = re.sub(r'[.,;:?]+$', '', val)
    if clean.startswith('(') and clean.endswith(')'):
        clean = clean[1:-1]
    elif '(' not in clean:
        clean = re.sub(r'\)+$', '', clean)
    return clean


def _is_prose_password_value(has_delim: bool, raw_val: str) -> bool:
    quoted = len(raw_val) >= 2 and ((raw_val[0] == raw_val[-1] == '"') or (raw_val[0] == raw_val[-1] == "'"))
    clean = _strip_trailing_prose_punct(_unquote(raw_val), quoted)
    if not _is_secret_value(clean, 6) or _CORE_PROSE_NOT_SECRET_RE.fullmatch(clean):
        return False
    if has_delim or quoted:
        return True
    if _CORE_PROSE_COMPOUND_RE.fullmatch(clean):
        return False
    return bool(re.search(r'[^A-Za-z]', clean) or re.search(r'[a-z][A-Z]', clean))


def _is_passcode_pin_value(label: str, has_delim: bool, raw_val: str) -> bool:
    quoted = len(raw_val) >= 2 and ((raw_val[0] == raw_val[-1] == '"') or (raw_val[0] == raw_val[-1] == "'"))
    clean = _strip_trailing_prose_punct(_unquote(raw_val), quoted)
    if not _is_secret_value(clean, 4):
        return False
    if re.fullmatch(r'(?:\d{4,}|\d{3,4}-\d{3,4})', clean, _A):
        return True
    if label.lower() == 'passcode':
        return _is_prose_password_value(has_delim, raw_val)
    return False


def _luhn_ok(digits: str) -> bool:
    total = 0
    dbl = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if dbl:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        dbl = not dbl
    return len(digits) >= 13 and total % 10 == 0


# Where a JSON list ends: at its own closing bracket, past any nested list or object, reading only outside a quoted string. A string closes at the same kind of
# quote at the same level of escaping. One with no end (a stray apostrophe in prose), or a very long one, is not
# treated as a string, so the list then ends at the first bracket or brace of any kind.
_CORE_LIST_TOKEN_RE = re.compile(r"""(\\*)(["'])|[\[\]{}]""")
_CORE_LIST_STRING_MAX = 10000


def _json_list_end(text: str, start: int) -> int:
    quote = ''
    level = opened = depth = 0
    first_bracket = -1
    for m in _CORE_LIST_TOKEN_RE.finditer(text, start):
        if quote and m.start() - opened > _CORE_LIST_STRING_MAX:
            break
        if not m.group(2):
            if not quote:
                if m.group(0) in '[{':
                    depth += 1
                elif depth:
                    depth -= 1
                else:
                    return m.start()
            elif first_bracket < 0:
                first_bracket = m.start()
        elif not quote:
            quote, level, opened, first_bracket = m.group(2), len(m.group(1)), m.start(), -1
        elif m.group(2) == quote and len(m.group(1)) % (2 * (level + 1)) == level:
            quote = ''
    return first_bracket if quote and first_bracket >= 0 else len(text)


def _json_list_spans(key_re: re.Pattern[str], item_re: re.Pattern[str], text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    m = key_re.search(text)
    while m:
        end = _json_list_end(text, m.end())
        if item_re.search(text[m.end() - 1:end]):
            out.append((m.start(), end))
        m = key_re.search(text, end)
    return out


def _match_spans(regex: re.Pattern[str], text: str, keep=lambda m: True) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in regex.finditer(text) if m.end() > m.start() and keep(m)]


class _Hit:
    """A match found by code instead of one regex: start, end, and the groups the callers read."""

    __slots__ = ('_start', '_end', '_groups')

    def __init__(self, start: int, end: int, *groups: str) -> None:
        self._start, self._end, self._groups = start, end, groups

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self, n: int = 0) -> str:
        return self._groups[n - 1] if n else ''


def _is_ascii_letter(ch: str) -> bool:
    return 'A' <= ch <= 'Z' or 'a' <= ch <= 'z'


def _is_ascii_word(ch: str) -> bool:
    # \w under re.ASCII.
    return _is_ascii_letter(ch) or '0' <= ch <= '9' or ch == '_'


def _ascii_boundary_before(text: str, i: int) -> bool:
    # \b before a letter at i under re.ASCII.
    return i == 0 or not _is_ascii_word(text[i - 1])


def _pem_spans(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    pos = 0
    searched_from = -1
    next_end: tuple[int, int] | None = None  # (index, length) of the first END line at or after searched_from
    while True:
        m = _CORE_PEM_BEGIN_RE.search(text, pos)
        if m is None:
            return out
        body_start = m.end()
        if searched_from < 0 or body_start < searched_from or (next_end is not None and next_end[0] < body_start):
            e = _CORE_PEM_END_RE.search(text, body_start)
            next_end = (e.start(), e.end() - e.start()) if e else None
            searched_from = body_start
        end = next_end[0] + next_end[1] if next_end else body_start
        out.append((m.start(), end))
        pos = end


def _url_password_matches(text: str) -> list[_Hit]:
    # For each "://user:password@" tail, the scheme starts at the first letter of the scheme-character run before "://"
    # that has a word boundary before it.
    out: list[_Hit] = []
    floor = 0
    pos = 0
    while True:
        m = _CORE_URL_PASSWORD_TAIL_RE.search(text, pos)
        if m is None:
            return out
        k = m.start()
        r = k
        while r > floor and (_is_ascii_letter(text[r - 1]) or '0' <= text[r - 1] <= '9' or text[r - 1] in '+.-'):
            r -= 1
        p = -1
        for i in range(r, k):
            if _is_ascii_letter(text[i]) and _ascii_boundary_before(text, i):
                p = i
                break
        if p < 0:
            pos = k + 1
            continue
        end = m.end()
        out.append(_Hit(p, end, m.group(1)))
        floor = end
        pos = end


def _assign_matches(text: str) -> list[_Hit]:
    # The name must end at the end of its run of name characters (only a quote, space, ":" or "=" may follow it), so each
    # run is checked once: the secret word must end the run, and the name starts at the first letter with a word boundary
    # before it from which "letter, letters-or-digits, _ or -" segments lead up to the secret word.
    out: list[_Hit] = []
    pos = 0
    while True:
        run = _CORE_ASSIGN_NAME_RUN_RE.search(text, pos)
        if run is None:
            return out
        r, e = run.start(), run.end()
        pos = e
        word_starts = [
            q for q in range(max(r, e - _CORE_ASSIGN_WORD_MAX), e)
            if _CORE_ASSIGN_WORD_RE.fullmatch(text, q, e)
        ]
        if not word_starts:
            continue
        tail = _CORE_ASSIGN_TAIL_RE.match(text, e)
        if tail is None:
            continue
        # For each word start q, segments can run back to just after the last "_" or "-" (before q - 1) that is not
        # followed by a letter.
        reach = []
        for q in word_starts:
            sep_before = q > r and text[q - 1] in '_-'
            last_bad = r - 1
            if sep_before:
                for i in range(q - 2, r - 1, -1):
                    if text[i] in '_-' and not _is_ascii_letter(text[i + 1]):
                        last_bad = i
                        break
            reach.append((q, sep_before, last_bad))
        p = -1
        for i in range(r, e):
            if not _is_ascii_letter(text[i]) or not _ascii_boundary_before(text, i):
                continue
            if any(i == q or (i < q and sep_before and i > last_bad) for q, sep_before, last_bad in reach):
                p = i
                break
        if p < 0:
            continue
        end = e + tail.end() - tail.start()
        out.append(_Hit(p, end, text[p:e], tail.group(1)))
        pos = end


def _hit_spans(hits: list[_Hit], keep=lambda m: True) -> list[tuple[int, int]]:
    return [(h.start(), h.end()) for h in hits if h.end() > h.start() and keep(h)]


def _unescape_json_quoted(val: str) -> str:
    # A value inside escaped JSON text (\"4821\") is read as the plain quoted value ("4821").
    return '"' + val[2:-2] + '"' if val.startswith('\\"') else val


def _passcode_pin_spans(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _CORE_PASSCODE_PIN_RE.finditer(text):
        if m.end() <= m.start() or not _is_passcode_pin_value(m.group(1), bool(m.group(2) or m.group(3) or m.group(4)), _unescape_json_quoted(m.group(5))):
            continue
        start = m.start()
        if start > 0 and text[start - 1] in ('_', '-'):
            window_start = max(0, start - 132)
            pm = _CORE_PASSCODE_PIN_PREFIX_RE.search(text[window_start:start])
            if pm:
                start = window_start + pm.start()
        out.append((start, m.end()))
    return out


def find_core_spans(text: str) -> dict[str, list[tuple[int, int]]]:
    """Spans of core (non-patient) content by reason. Patient names and numbers are handled by the tiers."""
    out: dict[str, list[tuple[int, int]]] = {}
    if not isinstance(text, str) or not text:
        return out

    def add(reason: str, spans: list[tuple[int, int]]) -> None:
        if spans:
            out.setdefault(reason, []).extend(spans)

    add(CORE_REASONS['secret'], (
        _pem_spans(text)
        + _match_spans(_CORE_PROVIDER_TOKEN_RE, text)
        + _match_spans(_CORE_JWT_RE, text)
        + _match_spans(_CORE_BEARER_RE, text, lambda m: _is_secret_value(m.group(1), 16))
        + _hit_spans(_url_password_matches(text), lambda m: _is_secret_value(m.group(1), 3))
        + _hit_spans(_assign_matches(text), lambda m: not _CORE_NOT_SECRET_NAME_RE.search(m.group(1)) and _is_secret_value(_unquote(_unescape_json_quoted(m.group(2))), 8))
        + _match_spans(_CORE_AUTH_BEARER_RE, text, lambda m: _is_secret_value(m.group(1), 8))
        + _match_spans(_CORE_PROSE_PASSWORD_RE, text, lambda m: _is_prose_password_value(bool(m.group(1)), m.group(2)))
        + _passcode_pin_spans(text)
        + _match_spans(_CORE_CLI_SECRET_RE, text, lambda m: not _unquote(m.group(1)).startswith('-') and _is_secret_value(_unquote(m.group(1)), 6))
    ))
    add(CORE_REASONS['card'], _match_spans(_CORE_CARD_RE, text, lambda m: _luhn_ok(re.sub(r'\D', '', m.group(0)))))
    add(CORE_REASONS['bank'], _match_spans(_CORE_BSB_RE, text) + _match_spans(_CORE_ACCOUNT_RE, text) + _match_spans(_CORE_IBAN_RE, text))
    add(CORE_REASONS['tfn'], _match_spans(_CORE_TFN_RE, text) + _match_spans(_CORE_TFN_JSON_RE, text)
        + _json_list_spans(_CORE_TFN_JSON_LIST_RE, _CORE_TFN_ITEM_RE, text))
    add(CORE_REASONS['medicare'], _match_spans(_CORE_MEDICARE_RE, text) + _match_spans(_CORE_MEDICARE_JSON_RE, text)
        + _json_list_spans(_CORE_MEDICARE_JSON_LIST_RE, _CORE_MEDICARE_ITEM_RE, text))
    add(CORE_REASONS['passport'], _match_spans(_CORE_PASSPORT_RE, text))
    return out


def describe_filter_reasons(reasons: list[str] | tuple[str, ...] = ()) -> str:
    """Plain words for a list of filter reasons, for refusal messages (mirrors describeFilterReasons)."""
    words = {
        'secret': 'a secret (password, key or token)',
        'card_number': 'a card number',
        'bank_account': 'a bank account number',
        'tax_file_number': 'a tax file number',
        'medicare_number': 'a Medicare number',
        'passport_number': 'a passport number',
    }
    parts: list[str] = []
    patient = False
    for r in reasons:
        if r in words:
            parts.append(words[r])
        else:
            patient = True
    if patient:
        parts.insert(0, 'a UMRN/MRN number next to a likely patient name')
    return ', '.join(dict.fromkeys(parts)) or 'protected details'


def has_core_non_patient_reason(reasons: list[str] | tuple[str, ...] = ()) -> bool:
    return any(r in _CORE_NON_PATIENT_REASONS for r in reasons)


# --- paperclip_write tier ---------------------------------------------------------------------------------
# Owner's decision (10 Dec 2026): a UMRN/MRN number on its own may be written to the Paperclip task ledger,
# but a UMRN/MRN number near a likely person name may not. Name detection here is deliberately broad (it only
# guards writes). Mirrors PAPERCLIP_* in ./patient-filter.mjs.
PAPERCLIP_WRITE_TIER = 'paperclip_write'
_PAPERCLIP_REASON = 'paperclip_umrn_and_name'
_PAPERCLIP_PROXIMITY_CHARS = 200


def _ci(word: str) -> str:
    """Case-insensitive literal as character classes, so the capitalised word after it stays case-sensitive."""
    return ''.join(f'[{c.upper()}{c.lower()}]' if c.isalpha() else re.escape(c) for c in word)


def _ci_phrase(phrase: str) -> str:
    return r'\s+'.join(_ci(w) for w in phrase.split())


# A capitalised word that is not itself an identifier or DOB label ("Re: UMRN 1234567" is not a name).
_PP_NOT_ID = r'(?!(?:' + '|'.join(_ci(w) for w in ('UMRN', 'MRN', 'URN', 'DOB')) + r')\b)'
_PP_CAP_WORD = _PP_NOT_ID + r"[A-Z][a-zA-Z'’-]+"
_PP_TITLES = ('Mr', 'Mrs', 'Ms', 'Miss', 'Mx', 'Master', 'Patient', 'Pt', 'Client', 'Consumer', 'Re')
_PP_LABELS = (
    'Surname', 'Given name', 'Given', 'First name', 'Last name', 'Family name', 'Full name', 'Patient name',
    'Name',
)
_PP_WORD = r"(?<![A-Za-z'’-])[A-Z][a-z'’-]{1,24}(?:[A-Z][a-z'’-]{1,24})?(?![A-Za-z])"

_PAPERCLIP_NAME_PATTERNS = [
    # b. title or role word, then a capitalised word
    re.compile(r'\b(?:' + '|'.join(_ci(t) for t in _PP_TITLES) + r')\b(?:\s*[.:]\s*|\s+)' + _PP_CAP_WORD),
    # c. SURNAME, Given
    re.compile(r"\b" + _PP_NOT_ID + r"[A-Z]{2,}\s*,\s*[A-Z][a-z'’-]+"),
    # d. name labels followed by a capitalised or ALL-CAPS word
    re.compile(
        r'\b(?:' + '|'.join(_ci_phrase(l) for l in _PP_LABELS) + r')\b(?:\s*[:#-]+\s*|\s+)' + _PP_CAP_WORD
    ),
    # d (DOB-adjacent). a capitalised word directly before DOB: see _cap_word_before_dob_spans below.
]
# d (DOB-adjacent), read without re-scanning (B3 ReDoS fix, JOSA-1166). Same matches as the old pattern
# r'\b' + _PP_CAP_WORD + r'(?:\s*[,(]\s*|\s+)(?:DOB|D\.O\.B\.?)(?![A-Za-z])', which re-read a long run such as
# "Ab'Ab'Ab'..." from every capital. The word must run to the end of its run of word characters (only a space, comma or
# bracket may follow it), so the DOB after the run is checked once and the word starts at the first capital in the run
# that has a word boundary before it and is not an identifier label.
_PP_WORD_CHAR_RUN_RE = re.compile(r"[a-zA-Z'\u2019-]+")
_PP_NOT_ID_RE = re.compile(_PP_NOT_ID)
_PP_DOB_TAIL_RE = re.compile(r'(?:\s*[,(]\s*|\s+)(?:' + _ci('DOB') + r'|D\.O\.B\.?)(?![A-Za-z])')
_UNICODE_WORD_RE = re.compile(r'\w')


def _cap_word_before_dob_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        run = _PP_WORD_CHAR_RUN_RE.search(text, pos)
        if run is None:
            return spans
        r, e = run.start(), run.end()
        pos = e
        if e - r < 2:
            continue
        tail = _PP_DOB_TAIL_RE.match(text, e)
        if tail is None:
            continue
        p = -1
        for i in range(r, e - 1):
            if not ('A' <= text[i] <= 'Z'):
                continue
            if i > 0 and _UNICODE_WORD_RE.match(text, i - 1):  # no \b before it
                continue
            if _PP_NOT_ID_RE.match(text, i) is None:
                continue
            p = i
            break
        if p < 0:
            continue
        spans.append((p, tail.end()))
        pos = tail.end()
_PAPERCLIP_CAP_RUN_RE = re.compile(
    _PP_WORD + r'(?:(?:[ \t ]+|[ \t ]*,[ \t ]+)' + _PP_WORD + r')+'
)
_PAPERCLIP_WORD_RE = re.compile(_PP_WORD)
# f. two or more consecutive ALL-CAPS words (hospital labels such as "JANE CITIZEN MRN 123456"); identifier words
# (UMRN, MRN, URN, DOB) never belong to the run.
_PP_CAPS_WORD = r"(?<![A-Za-z'’-])" + _PP_NOT_ID + r"[A-Z][A-Z'’-]{1,23}(?![A-Za-z])"
_PAPERCLIP_CAPS_RUN_RE = re.compile(
    _PP_CAPS_WORD + r'(?:(?:[ \t\u00a0]+|[ \t\u00a0]*,[ \t\u00a0]+)' + _PP_CAPS_WORD + r')+'
)
_PAPERCLIP_CAPS_WORD_RE = re.compile(_PP_CAPS_WORD)

_PAPERCLIP_NAME_STOPLIST = frozenset(
    w.lower()
    for w in (
        # hospital / health-system words
        'Royal Perth Hospital Number ID Fiona Stanley Charles Gairdner Sir Graylands Bentley Armadale Rockingham Joondalup '
        'Fremantle Midland Health Service Services Mental Emergency Department Ward Clinic Unit Team Community '
        'East North South West Metropolitan Western Australia Australian WA Kalamunda Peel Osborne Park Swan '
        'Kimberley Pilbara Goldfields Wheatbelt Bunbury Albany Geraldton Kalgoorlie Broome Hospitals Centre '
        'Center Program Programme Inpatient Outpatient Acute Adult Older Child Adolescent Youth Forensic '
        'Rehabilitation Consultation Liaison Triage Crisis Intake Access Care Medical Nursing Allied Pharmacy '
        # months and weekdays
        'January February March April May June July August September October November December '
        'Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec '
        'Monday Tuesday Wednesday Thursday Friday Saturday Sunday Mon Tue Tues Wed Thu Thur Thurs Fri Sat Sun '
        # document words
        'Discharge Summary Referral Letter Review Plan Assessment Report Admission Medication Chart Form Note '
        'Notes Subject Dear Regards Kind Thanks Thank Hello Hi Email Mail Attachment Appointment Follow Up '
        'Handover Audit Import Script Roster Meeting Minutes Agenda Update Request Query Status Result Results '
        'Policy Procedure Guideline Guidelines Protocol Template Draft Final Version Page Section Table Figure '
        'Voluntary Involuntary Locum Shift Weekday Weekend Bed Flow Newsletter Forum Session Academic '
        # sentence starters and roles
        'The This That These Those There Here Please Patient Patients Doctor Dr Nurse Consultant Registrar '
        'Psychiatrist Clinician Staff Manager Admin Reception See Check Ask Add Fix Run Send Call Also Next '
        'Last First New Old All Our Your My We You And But Or For With From Not No Yes If When Then Is Are '
        # tech and task-ledger words
        'Paperclip Supabase Railway Cloudflare GitHub Notion Hermes Claude Codex Task Tasks Issue Issues '
        'Project Projects Gemini Grok OpenClaw Supermemory Crosswalk Antigravity Cursor Anthropic OpenAI '
        'Google Microsoft Outlook Windows Linux Python Node JavaScript TypeScript JSON API MCP Hook Guard '
        'Filter Agent Agents Ledger Todo Backlog Progress Done Blocked Open Closed High Medium Low Critical '
        'Urgent Priority Bug Feature Test Tests Build Deploy Release Branch Commit Merge Pull Config Setup '
        # clinical and tech abbreviations (matched lower-cased, so they also cover ALL-CAPS runs)
        'ED ICU CCU HDU MH MHS EMHS NMHS SMHS WACHS CAHS RPH FSH SCGH KEMH PCH GP NFR NOK MDT ECG MRI CT BP HR IV IM PO PRN BD TDS QID MANE NOCTE STAT TODO FYI ASAP TBC TBA NA OK PDF CSV SQL URL ID IDS UI CI PR PRS'
    ).split()
)


def _is_paperclip_stopword(word: str) -> bool:
    w = re.sub(r"['’]s?$", '', word.lower())
    # Plurals of stoplisted words ("Drafts", "Reviews") are stoplisted too.
    return w in _PAPERCLIP_NAME_STOPLIST or (len(w) > 3 and w.endswith('s') and w[:-1] in _PAPERCLIP_NAME_STOPLIST)


# Near-miss views for the Paperclip write tier (PR 278): filenames ("Citizen_Jane_A1234567.pdf"), letter-hyphen-letter
# joins and zero-width characters hide a name from the word patterns. Each view keeps a map back to the original
# offsets, so spans (and any redaction built on them) always point at the original text. Mirrors paperclipViews().
_PAPERCLIP_ZERO_WIDTH_RE = re.compile('[​-‏‪-‮⁠﻿]')
# A complete canonical UUID (8-4-4-4-12 hex), e.g. a Paperclip task id. Its hyphens are kept as they are in the
# letter-hyphen view, so the UUID keeps its shape and the UMRN pattern's UUID exemption still sees it. Only the
# hyphens of the exact token are kept; anything else (a truncated or longer id) is rewritten as before.
# Mirrors PAPERCLIP_UUID_TOKEN_RE (re.ASCII so \b matches the JS word boundary).
_PAPERCLIP_UUID_TOKEN_RE = re.compile(
    r'\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b', re.ASCII
)


def _uuid_hyphen_indexes(text: str) -> set[int]:
    keep: set[int] = set()
    for m in _PAPERCLIP_UUID_TOKEN_RE.finditer(text):
        keep.update(m.start() + offset for offset in (8, 13, 18, 23))
    return keep


def _paperclip_views(text: str) -> list[tuple[str, list[int] | None]]:
    views: list[tuple[str, list[int] | None]] = [(text, None)]
    chars: list[str] = []
    index_map: list[int] = []
    uuid_hyphens = _uuid_hyphen_indexes(text)
    changed = False
    for i, ch in enumerate(text):
        if _PAPERCLIP_ZERO_WIDTH_RE.match(ch):
            changed = True
            continue
        prev_ch = text[i - 1] if i > 0 else ''
        next_ch = text[i + 1] if i + 1 < len(text) else ''
        if ch == '_' or (
            ch == '-'
            and i not in uuid_hyphens
            and prev_ch.isascii() and prev_ch.isalpha() and next_ch.isascii() and next_ch.isalpha()
        ):
            chars.append(' ')
            changed = True
        else:
            chars.append(ch)
        index_map.append(i)
    if changed:
        views.append((''.join(chars), index_map))
    # Zero-width characters can also stand in for a space ("Jane​Citizen"); this view keeps the original length.
    if _PAPERCLIP_ZERO_WIDTH_RE.search(text):
        views.append((_PAPERCLIP_ZERO_WIDTH_RE.sub(' ', text), None))
    return views


def _map_view_spans(spans: list[tuple[int, int]], index_map: list[int] | None, original_length: int) -> list[tuple[int, int]]:
    if index_map is None:
        return spans
    out = []
    for s_, e_ in spans:
        start = index_map[s_] if s_ < len(index_map) else original_length
        end = (index_map[e_ - 1] + 1) if 0 < e_ <= len(index_map) else (0 if e_ <= 0 else original_length)
        out.append((start, end))
    return out


# Lower-case names after a mail or record label ("Fwd: Re: jane citizen", "From: jane citizen <...>").
_PP_LOWER_WORD = r"[a-z][a-z\u00df-\u00ff'’-]{1,24}"
# Later words may carry Latin accents or a capital ("patient: jane García"), so the label rule matches what the
# older store_send patterns caught (josh, 19 Dec 2026 core filter). The first word stays lower-case.
_PP_LATER_WORD = r"[a-zA-Z\u00c0-\u00ff][a-z\u00df-\u00ff'’-]{1,24}"
# The hyphen in the software term is not a record label separator. Keep scanning the remaining text.
_PAPERCLIP_LOWER_LABEL_RE = re.compile(
    r'\b(?!client-side rendering(?:[ \t]|\Z))(?:' + '|'.join(_ci_phrase(l) for l in ('Re', 'Fwd', 'Fw', 'From', 'To', 'Dear', 'Attn', 'Patient', 'Pt', 'Client', 'Name', 'Patient name', 'Surname'))
    + r')\s*[:#-]+[ \t]*(' + _PP_LOWER_WORD + r'(?:[ \t]+' + _PP_LATER_WORD + r'){1,2})(?![A-Za-z\u00c0-\u00ff])'
)


# A labelled UMRN/MRN/URN directly after two name-like words ("jane citizen umrn a1234567", "J. Citizen UMRN A1234567",
# "jane citizen | mrn: 1234567" from an object's sibling fields) is a name next to a hospital number whatever the case,
# so it stays blocked on the Paperclip and store_send routes (review fix, JOSA-953 c). Stoplisted words never count, and
# the pair must open the text or follow a separator.
_NB_WORD = "[A-Za-z\u00c0-\u024f][A-Za-z\u00c0-\u024f'’-]{1,24}"
_NB_SP = '[ \t\u00a0\u2000-\u200a\u202f\u3000]'
_NAME_BEFORE_LABEL_RE = re.compile(
    r'[\n|,;:(\[]' + _NB_SP + r'*(?:([A-Za-z])\.' + _NB_SP + r'*(' + _NB_WORD + r')|(' + _NB_WORD + r')' + _NB_SP + r'+(' + _NB_WORD + r'))' + _NB_SP + r'*[,;|:(/."\'>-]*' + _NB_SP + r'*\Z'
)


def _labelled_umrn_after_name_spans(text: str, labelled_spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for st, en in labelled_spans:
        # The pair must open the text or follow a separator, so "word word UMRN 1234567" mid-sentence is not a name.
        frm = max(0, st - 60)
        m = _NAME_BEFORE_LABEL_RE.search(('\n' if frm == 0 else '\x01') + text[frm:st])
        if not m:
            continue
        words = [m.group(2)] if m.group(1) else [m.group(3), m.group(4)]
        # Two words count as a name when both start in the same case ("jane citizen", "Jane Citizen"); a mixed pair such
        # as "Ticket mentions" is ordinary prose.
        if not m.group(1) and m.group(3)[0].isupper() != m.group(4)[0].isupper():
            continue
        if all(not _is_paperclip_stopword(w) and not re.fullmatch(r'(?:u?mrn|urn|dob)', w, re.I) for w in words):
            out.append((st, en))
    return out


def _paperclip_lower_label_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _PAPERCLIP_LOWER_LABEL_RE.finditer(text):
        lead = re.split(r'[ \t]+', m.group(1))[:2]
        # Only two leading words that are neither stoplisted nor identifier labels count as a name.
        if all(not _is_paperclip_stopword(w) and not re.fullmatch(r'(?i)u?mrn|urn|dob', w) for w in lead):
            spans.append((m.start(1), m.end(1)))
    return spans


def _paperclip_name_spans(text: str, patient_name_re: re.Pattern[str] | None) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    spans.extend(_find_spans(patient_name_re, text))  # a. whatever the read tier treats as a name
    for rx in _PAPERCLIP_NAME_PATTERNS:
        spans.extend(_find_spans(rx, text))
    spans.extend(_cap_word_before_dob_spans(text))
    for m in _PAPERCLIP_CAP_RUN_RE.finditer(text):  # e. two or more capitalised words, not all stoplisted
        words = _PAPERCLIP_WORD_RE.findall(m.group(0))
        if any(not _is_paperclip_stopword(w) for w in words):
            spans.append((m.start(), m.end()))
    for m in _PAPERCLIP_CAPS_RUN_RE.finditer(text):  # f. two or more ALL-CAPS words, not all stoplisted
        words = _PAPERCLIP_CAPS_WORD_RE.findall(m.group(0))
        if any(not _is_paperclip_stopword(w) for w in words):
            spans.append((m.start(), m.end()))
    return spans


_READ_LABEL_WORDS = frozenset(
    w.lower() for w in _PP_TITLES + tuple(x for l in _PP_LABELS for x in l.split()) + ('Fwd', 'Fw', 'From', 'To', 'Attn')
)


# A medicine beside a patient number is not a name, so it is cut from the masked part ("Jane Citizen A1234567 Lithium Carbonate"). Blocking is unchanged.
# Endings are ones that people's names do not have; add a word only if it cannot be a surname.
_MEDICINE_WORDS = frozenset(
    (
        'Lithium Sodium Potassium Magnesium Calcium Ferrous Vitamin Folic Paracetamol Melatonin Metformin Thiamine Clonidine Benztropine Benzatropine Naltrexone '
        'Carbonate Valproate Decanoate Palmitate Pamoate Embonate Acetate Hydrochloride Sulfate Sulphate Phosphate Citrate Tartrate Maleate Mesilate Succinate Fumarate Bromide Chloride '
        'Seroquel Efexor Epilim Invega Risperdal Zyprexa Clopixol Fluanxol Quilonum Haldol Lithicarb Tegretol Lamictal Valium Ativan Serenace Largactil Modecate Abilify'
    ).lower().split()
)
_MEDICINE_ENDING_RE = re.compile(r'[a-z]{2,}(?:(?:z|ti|n)apine|zepine|(?:per|as)idone|peridol|prazole|azepam|azolam|xetine|triptyline|ipramine|alopram|faxine|thixol|phenazine|promazine|gabalin|trigine|phenidate|amfetamine|amphetamine|zodone|barbital|barbitone|morphine|norphine|codone|(?:i|xa)cillin|mycin|vastatin|nystatin|sartan|gliptin|gliflozin|glutide|pezil|stigmine|naloxone|profen|codeine|setron|semide|thiazide)')


def _is_medicine_word(word: str) -> bool:
    w = word.lower()
    return w in _MEDICINE_WORDS or _MEDICINE_ENDING_RE.fullmatch(w) is not None


# These words can also be surnames ("Jane Im"), so they count only in place: a product word straight after a medicine
# ("Epilim Chrono"), a unit after a short figure ("450 MG"), a route or frequency after a figure and unit ("5 mg IM", but not "5 mg Im Jane").
_PRODUCT_WORD_RE = re.compile(r'chrono|consta|maintena|sustenna|trinza|hafyera|relprevv|acuphase|depot|xr', re.I)
_DOSE_UNIT_WORD_RE = re.compile(r'mg|mcg|ml|iu', re.I)
_DOSE_ROUTE_WORD_RE = re.compile(r'im|iv|po|sc|sl|pr|prn|bd|tds|qid|nocte|mane|stat', re.I)
_SHORT_FIGURE_BEFORE_RE = re.compile(r'(?:^|[^A-Za-z0-9-])[0-9]{1,4}(?:[ ,][0-9]{3})?(?:\.[0-9]+)?[ \t]*\Z')
_DOSE_BEFORE_RE = re.compile(
    r'(?:^|[^A-Za-z0-9-])[0-9]{1,4}(?:[ ,][0-9]{3})?(?:\.[0-9]+)?[ \t]*(?:mg|mcg|micrograms?|ug|ng|g|ml|mmol|units?|iu)[ \t]+'
    r'(?:(?:im|iv|po|sc|sl|pr|prn|bd|tds|qid|nocte|mane|stat)[ \t]+)*\Z', re.I)


def _medicine_flags(text: str, offset: int, words: list[re.Match[str]]) -> list[bool]:
    flags: list[bool] = []
    for i, m in enumerate(words):
        word, at = m.group(0), offset + m.start()
        before = text[max(0, at - 40):at]
        flags.append(
            _is_medicine_word(word)
            or (_PRODUCT_WORD_RE.fullmatch(word) is not None and i > 0 and flags[i - 1])
            or (_DOSE_UNIT_WORD_RE.fullmatch(word) is not None and _SHORT_FIGURE_BEFORE_RE.search(before) is not None)
            or (_DOSE_ROUTE_WORD_RE.fullmatch(word) is not None and not re.match(r'[A-Z][a-z]', word)
                and _DOSE_BEFORE_RE.search(before) is not None)
        )
    return flags


def _without_medicines(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end in spans:
        words = list(re.finditer(r"[A-Za-z\u00c0-\u024f][A-Za-z\u00c0-\u024f'’]*", text[start:end]))
        medicine = _medicine_flags(text, start, words)
        if not any(medicine):
            out.append((start, end))
            continue
        # Every other word of the span stays masked, whatever it is ("Jane May Lithium" masks "Jane May").
        i = 0
        while i < len(words):
            if medicine[i]:
                i += 1
                continue
            first = i
            while i + 1 < len(words) and not medicine[i + 1]:
                i += 1
            run = words[first:i + 1]
            # Skip a run that is only a label such as "Re:"; To is also a surname, so it stays masked.
            if first != 0 or not all(m.group(0).lower() in _READ_LABEL_WORDS - {'to'} for m in run):
                out.append((
                    start if first == 0 else start + words[first].start(),
                    end if i == len(words) - 1 else start + words[i].end(),
                ))
            i += 1
    return out


# A number straight after an identifier that is really a dose ("MRN 1234567 5 mg") is cut from the masked part, as
# long as at least five digits of the identifier stay masked. It changes only what is masked, never whether text is blocked.
_DOSE_AFTER_RE = re.compile(r'(?:[ ,]000)?(?:[.,][0-9]+)?[ \t\u00a0]*(?:mg|mcg|micrograms?|[\u00b5\u03bc]g|ug|nanograms?|ng|k?g|grams?|ml|mmol|mega[ ]?units?|million|units?|iu|x[ ]?[0-9]+(?:\.[0-9]+)?[ ]?m?c?g)(?![A-Za-z])', re.I)
_DOSE_TAIL_RE = re.compile(r'[ \t\u00a0]+(?:[-\u2013][ \t\u00a0]+)?[0-9]{1,4}(?:[ ,]000)?\Z')
# "123456 7 500 units" could be 7 500 units or the end of the number and 500 units. Mask it all, so that
# part of a figure never stands as if it were the dose.
_UNITS_REST_RE = re.compile(r'[ ,\u00a0][0-9]{3}[ \t\u00a0]*(?:units?|iu)(?![A-Za-z])', re.I)
_UNCLEAR_TAIL_RE = re.compile(r'(?:^|[^0-9])[0-9]{1,3}[ \t\u00a0]+(?!000)[0-9]{3}\Z')


def _without_doses(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end in spans:
        value, after = text[start:end], text[end:end + 40]
        tail = _DOSE_TAIL_RE.search(value) if _DOSE_AFTER_RE.match(after) and not _UNCLEAR_TAIL_RE.search(value) else None
        if tail and len(re.findall(r'[0-9]', value[:tail.start()])) >= 5:
            end = start + tail.start()
        elif re.search(r'(?:^|[^0-9])[0-9]{1,3}\Z', value):
            rest = _UNITS_REST_RE.match(after)
            end += len(rest.group(0)) if rest else 0
        out.append((start, end))
    return out


def _read_wide_name_spans(text: str) -> list[tuple[int, int]]:
    """Broad name spans for the read tier: the Paperclip patterns, minus spans whose only words (after title and
    label words) are stoplisted, so "RE: Voluntary referral, UMRN A1234567" (no name) still shows its UMRN."""
    out: list[tuple[int, int]] = []
    for s_, e_ in _paperclip_name_spans(text, None) + _paperclip_lower_label_spans(text):
        words = [w for w in re.findall(r"[A-Za-z][A-Za-z'’-]*", text[s_:e_]) if w.lower() not in _READ_LABEL_WORDS]
        if any(not _is_paperclip_stopword(w) and not re.fullmatch(r'(?i)u?mrn|urn|dob', w) for w in words):
            out.append((s_, e_))
    return out


def _normalize_tier(tier: str) -> str:
    if tier == 'read':
        return 'read'
    # 'paperclip' is an older alias for the same tier (PR 278); both mean the Paperclip write filter.
    if tier in (PAPERCLIP_WRITE_TIER, 'paperclip'):
        return PAPERCLIP_WRITE_TIER
    return 'store_send'


def _evaluate_text(text: str, tier: str, spec: dict[str, Any] | None) -> dict[str, Any]:
    normalized_tier = _normalize_tier(tier)
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    c = _compile_spec(resolved_spec)
    reasons: list[str] = []
    spans: list[tuple[int, int]] = []

    if not isinstance(text, str) or not text:
        return {
            'blocked': False,
            'tier': normalized_tier,
            'reasons': reasons,
            'spans': spans,
            's1a_calibrated': c['s1a_calibrated'],
            'degraded': bool(resolved_spec.get('degraded')),
        }

    # Josh, 19 Dec 2026 13:51 AWST: 'store_send' is the core filter unless HARDSTOPS_STRICT=1 (then the older store_send patterns).
    legacy_store_send = normalized_tier == 'store_send' and core_filter_strict()
    core_tier = normalized_tier != 'read'
    if normalized_tier == PAPERCLIP_WRITE_TIER or (normalized_tier == 'store_send' and not legacy_store_send):
        # A bare identifier is allowed; an identifier with digits near a likely person name is not. This also covers
        # everything the read tier blocks, so it never allows what the read tier would refuse.
        prox: list[tuple[int, int]] = []
        for view_text, index_map in _paperclip_views(text):
            umrn_spans = _find_spans(c['umrn_re'], view_text) + _find_spans(c['labelled_umrn_re'], view_text)
            if not umrn_spans:
                continue
            # Next to a broad (unlabelled) name guess, a bare id that starts with a lower-case hex letter (a-f) is
            # skipped: a short commit or object id such as "d6628497" near two capitalised words is not a UMRN. Next to
            # a labelled patient name any id still counts (josh, 19 Dec 2026 core filter).
            broad_umrns = [sp for sp in _find_spans(c['umrn_re'], view_text) if view_text[sp[0]] not in 'abcdef']
            broad_umrns += _find_spans(c['labelled_umrn_re'], view_text)
            read_names = _find_spans(c['patient_name_re'], view_text)
            view_prox = _find_proximity_spans(umrn_spans, read_names, c['proximity_chars'])
            view_prox += _find_proximity_spans(broad_umrns, _paperclip_name_spans(view_text, None), _PAPERCLIP_PROXIMITY_CHARS)
            view_prox += _find_proximity_spans(umrn_spans, _paperclip_lower_label_spans(view_text), _PAPERCLIP_PROXIMITY_CHARS)
            view_prox += _labelled_umrn_after_name_spans(view_text, _find_spans(c['labelled_umrn_re'], view_text))
            prox += _map_view_spans(view_prox, index_map, len(text))
        if prox:
            reasons.append(_PAPERCLIP_REASON)
            spans.extend(_without_medicines(text, prox))

    run_read = normalized_tier == 'read' or (normalized_tier == 'store_send' and c['inherits_read_tier'])
    if run_read:
        umrn_spans = _find_spans(c['umrn_re'], text) + _find_spans(c['labelled_umrn_re'], text)
        if umrn_spans:
            if not c['require_both_in_read_tier']:
                reasons.append('read_umrn_and_name')
                spans.extend(umrn_spans)
            else:
                name_spans = _find_spans(c['patient_name_re'], text)
                prox = _find_proximity_spans(umrn_spans, name_spans, c['proximity_chars'])
                # Owner's rule (10 Dec 2026): a UMRN/MRN next to a likely patient name is masked, labelled or not.
                # The labelled-name pattern above misses a plain "Jane Citizen A1234567" mail subject, so the broad
                # name detection of the Paperclip write tier is used too (same 200-char window). A bare UMRN with
                # no likely name nearby still shows.
                # A bare letter+7-digit id counts only with an upper-case start (lower-case hex such as a short git
                # commit id is not a UMRN); a labelled UMRN/MRN/URN counts in any case. The Paperclip tier's
                # normalised views (underscores, letter-hyphen joins, zero-width characters) are checked too.
                for view_text, index_map in _paperclip_views(text):
                    view_umrns = [sp for sp in _find_spans(c['umrn_re'], view_text) if view_text[sp[0]].isupper()]
                    view_umrns += _find_spans(c['labelled_umrn_re'], view_text)
                    if not view_umrns:
                        continue
                    view_prox = _find_proximity_spans(view_umrns, _read_wide_name_spans(view_text), _PAPERCLIP_PROXIMITY_CHARS)
                    prox += _map_view_spans(view_prox, index_map, len(text))
                if prox:
                    reasons.append('read_umrn_and_name')
                    spans.extend(_without_medicines(text, prox))

    if core_tier:
        for reason, found in find_core_spans(text).items():
            reasons.append(reason)
            spans.extend(found)

    if legacy_store_send:
        for pat in c['patterns']:
            if pat['keyword_re'] is not None and not pat['keyword_re'].search(text):
                continue
            found = _find_spans(pat['re'], text)
            if found:
                reasons.append(pat['id'])
                spans.extend(found)
        for rule in c['cooccurrence_rules']:
            a_spans = _find_spans(rule['a_re'], text)
            if not a_spans:
                continue
            b_spans = _find_spans(rule['b_re'], text)
            prox = _find_proximity_spans(a_spans, b_spans, rule['proximity_chars'])
            if prox:
                reasons.append(rule['id'])
                spans.extend(prox)

    unique_reasons = list(dict.fromkeys(reasons))
    return {
        'blocked': bool(unique_reasons),
        'tier': normalized_tier,
        'reasons': unique_reasons,
        'spans': _without_doses(text, spans),
        's1a_calibrated': c['s1a_calibrated'],
        'degraded': bool(resolved_spec.get('degraded')),
    }


def check_patient_data(
    text: str,
    *,
    tier: str = 'store_send',
    spec: dict[str, Any] | None = None,
    source_path: str | None = None,
) -> dict[str, Any]:
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    normalized_tier = _normalize_tier(tier)
    fixture = normalized_tier != 'paperclip_write' and _is_synthetic_fixture_path(source_path, resolved_spec)
    res = _evaluate_text('' if fixture else text, normalized_tier, resolved_spec)
    return {
        'blocked': res['blocked'],
        'tier': res['tier'],
        'reasons': res['reasons'],
        's1a_calibrated': res['s1a_calibrated'],
        'degraded': res['degraded'],
    }


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s[0], s[1]))
    merged: list[list[int]] = [[ordered[0][0], ordered[0][1]]]
    for start, end in ordered[1:]:
        if start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def redact_patient_data(
    text: str,
    *,
    tier: str = 'store_send',
    spec: dict[str, Any] | None = None,
    replacement: str = '[PATIENT_REDACTED]',
) -> tuple[str, list[str]]:
    if not isinstance(text, str) or not text:
        return (text if isinstance(text, str) else '', [])
    res = _evaluate_text(text, tier, spec)
    if not res['blocked'] or not res['spans']:
        return (text, [])
    merged = _merge_spans(res['spans'])
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        parts.append(text[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(text[cursor:])
    return (''.join(parts), res['reasons'])


def _as_leaf_text(value: Any) -> str | None:
    """Whole-number fields ({'mrn': 1234567}) are read as text so a numeric UMRN/MRN cannot skip the check."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _collect_strings(
    value: Any,
    leaves: list[str],
    sibling_groups: list[list[str]],
    seen: set[int],
    depth: int = 0,
    key_path: list[str] | None = None,
) -> None:
    if depth > 64 or value is None:
        return
    path = key_path if key_path is not None else []
    if _as_leaf_text(value) is not None:
        value = _as_leaf_text(value)
    if isinstance(value, str):
        if value:
            parent_key = path[-1] if path else ''
            leaves.append(_format_clinical_leaf(path, parent_key, value))
        return
    if not isinstance(value, (dict, list, tuple)):
        return
    obj_id = id(value)
    if obj_id in seen:
        return
    seen.add(obj_id)

    if isinstance(value, (list, tuple)):
        parent_key = path[-1] if path else ''
        direct: list[str] = []
        for raw_item in value:
            item = _as_leaf_text(raw_item) if _as_leaf_text(raw_item) is not None else raw_item
            if isinstance(item, str) and item:
                formatted = _format_clinical_leaf(path, parent_key, item)
                leaves.append(formatted)
                direct.append(formatted)
            else:
                _collect_strings(item, leaves, sibling_groups, seen, depth + 1, path)
        if len(direct) > 1:
            sibling_groups.append(direct)
        return

    direct = []
    for k, v in value.items():
        k_str = k if isinstance(k, str) else ''
        next_path = [*path, k_str] if k_str else path
        if _as_leaf_text(v) is not None:
            v = _as_leaf_text(v)
        if isinstance(v, str) and v:
            formatted = _format_clinical_leaf(next_path, k_str, v)
            leaves.append(formatted)
            direct.append(formatted)
        else:
            _collect_strings(v, leaves, sibling_groups, seen, depth + 1, next_path)
    if len(direct) > 1:
        sibling_groups.append(direct)


def _chunk_projection(parts: list[str]):
    buf = ''
    for part in parts:
        seg = f' | {part}' if buf else part
        if len(buf) + len(seg) > _CHUNK_SIZE and buf:
            yield buf
            tail = buf[max(0, len(buf) - _CHUNK_OVERLAP):]
            buf = f'{tail} | {part}'
        else:
            buf += seg
        while len(buf) > _CHUNK_SIZE:
            yield buf[:_CHUNK_SIZE]
            buf = buf[_CHUNK_SIZE - _CHUNK_OVERLAP:]
    if buf:
        yield buf


def check_object_patient_data(
    value: Any,
    *,
    tier: str = 'store_send',
    spec: dict[str, Any] | None = None,
    source_path: str | None = None,
) -> dict[str, Any]:
    normalized_tier = _normalize_tier(tier)
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    c = _compile_spec(resolved_spec)
    reasons: list[str] = []

    if isinstance(value, str) or (
        normalized_tier != 'paperclip_write' and _is_synthetic_fixture_path(source_path, resolved_spec)
    ):
        return check_patient_data(
            value if isinstance(value, str) else '', tier=normalized_tier, spec=resolved_spec, source_path=source_path,
        )

    leaves: list[str] = []
    sibling_groups: list[list[str]] = []
    _collect_strings(value, leaves, sibling_groups, set(), 0)

    def _add(res: dict[str, Any]) -> None:
        for r in res['reasons']:
            if r not in reasons:
                reasons.append(r)

    for leaf in leaves:
        _add(_evaluate_text(leaf, normalized_tier, resolved_spec))
    for group in sibling_groups:
        for chunk in _chunk_projection(group):
            _add(_evaluate_text(chunk, normalized_tier, resolved_spec))
    if len(leaves) > 1:
        for chunk in _chunk_projection(leaves):
            _add(_evaluate_text(chunk, normalized_tier, resolved_spec))

    return {
        'blocked': bool(reasons),
        'tier': normalized_tier,
        'reasons': reasons,
        's1a_calibrated': c['s1a_calibrated'],
        'degraded': bool(resolved_spec.get('degraded')),
    }


# --- One shared write rule, with masking (Josh, 11 Dec 2026) -----------------------------------------------------
# "Block out the patient details only, with minimal restriction." Every guarded write uses one rule: a UMRN/MRN number
# near a likely person name. A bare number or a name on its own passes. Where the host can rewrite the call, only the
# matched name and number are replaced; hosts that can only allow or deny refuse. Mirrors redactObjectPatientData in
# patient-filter.mjs.
PATIENT_WRITE_TIER = PAPERCLIP_WRITE_TIER
# The core filter by name: the same verdict every route gets (Josh, 19 Dec 2026 13:51 AWST).
CORE_FILTER_TIER = PAPERCLIP_WRITE_TIER


def check_core_content(text: str) -> dict[str, Any]:
    return check_patient_data(text, tier=CORE_FILTER_TIER)


def check_object_core_content(value: Any) -> dict[str, Any]:
    return check_object_patient_data(value, tier=CORE_FILTER_TIER)

PATIENT_MASK = '[patient details removed]'
_IDENTIFIER_KEY_RE = re.compile(r'^(?:u?mrn|urn|umrn_?(?:no|number)|mrn_?(?:no|number))$', re.I)
_NAME_KEY_RE = re.compile(r'^(?:(?:patient|person|client|full|given|first|last|family|sur)[-_ ]?name|name|patient|surname)$', re.I)


def _map_strings(value: Any, fn, key: str = '', depth: int = 0) -> Any:
    if depth > 64:
        return value
    if isinstance(value, str):
        return fn(value, key)
    if _as_leaf_text(value) is not None and _IDENTIFIER_KEY_RE.match(key or ''):
        return fn(_as_leaf_text(value), key)
    if isinstance(value, (list, tuple)):
        return [_map_strings(v, fn, key, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _map_strings(v, fn, k if isinstance(k, str) else '', depth + 1) for k, v in value.items()}
    return value


def _mask_identifiers(text: str, c: dict[str, Any], replacement: str) -> str:
    spans = _find_spans(c['umrn_re'], text) + (_find_spans(c['labelled_umrn_re'], text) if c.get('labelled_umrn_re') else [])
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in _merge_spans(_without_doses(text, spans)):
        parts.append(text[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(text[cursor:])
    return ''.join(parts)


def redact_object_patient_data(
    value: Any,
    *,
    tier: str = PATIENT_WRITE_TIER,
    spec: dict[str, Any] | None = None,
    replacement: str = PATIENT_MASK,
) -> dict[str, Any]:
    """Mask patient details in a tool input: {'value', 'changed', 'blocked', 'reasons'} (see the JS twin)."""
    first = check_object_patient_data(value, tier=tier, spec=spec)
    if not first['blocked']:
        return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}
    # Only a UMRN/MRN next to a name is masked; a secret, card, bank or ID number is refused (19 Dec 2026 core filter).
    if has_core_non_patient_reason(first['reasons']):
        return {'value': value, 'changed': False, 'blocked': True, 'reasons': first['reasons']}
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    c = _compile_spec(resolved_spec)
    out = _map_strings(value, lambda s, _k: redact_patient_data(s, tier=tier, spec=resolved_spec, replacement=replacement)[0])
    res = check_object_patient_data(out, tier=tier, spec=resolved_spec)
    if res['blocked']:
        out = _map_strings(
            out,
            lambda s, k: replacement
            if (_IDENTIFIER_KEY_RE.match(k or '') and re.search(r'\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]?\d){4,}', s)) or (_NAME_KEY_RE.match(k or '') and s.strip())
            else _mask_identifiers(s, c, replacement),
        )
        res = check_object_patient_data(out, tier=tier, spec=resolved_spec)
    return {'value': value if res['blocked'] else out, 'changed': not res['blocked'], 'blocked': res['blocked'], 'reasons': first['reasons']}
