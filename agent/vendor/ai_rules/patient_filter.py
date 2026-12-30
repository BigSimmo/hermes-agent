"""Shared zero-dependency two-tier patient data filter (Phase A4, S1a-calibrated).

Canonical spec: ./sensitive-patterns.json (v2.0.0). Fails closed to embedded v2 spec
if the JSON file is missing or corrupt. Semantics match ./patient-filter.mjs.
"""
from __future__ import annotations

import bisect
import copy
import functools
import json
import pathlib
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

DEFAULT_SPEC_PATH = pathlib.Path(__file__).resolve().with_name('sensitive-patterns.json')

_SWITCH_MOD = None
_SWITCH_LOADED = False


def _is_filter_enabled(name: str, default: bool = True) -> bool:
    global _SWITCH_MOD, _SWITCH_LOADED
    if not _SWITCH_LOADED:
        _SWITCH_LOADED = True
        import importlib.util
        here = pathlib.Path(__file__).resolve().parent
        for cand in (here / 'filter_switches.py', here / 'shared-safety' / 'filter_switches.py'):
            if cand.is_file():
                try:
                    spec = importlib.util.spec_from_file_location('ai_rules_filter_switches', str(cand))
                    if spec and spec.loader:
                        mod = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(mod)
                        _SWITCH_MOD = mod
                        break
                except Exception:
                    pass
    if _SWITCH_MOD is None:
        return default
    try:
        return bool(_SWITCH_MOD.is_filter_enabled(name, fallback=default))
    except Exception:
        return default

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
# Twin of MEDICARE_FIELD_KEY_RE and friends in patient-filter.mjs (30 Dec 2026 review).
_MEDICARE_FIELD_KEY_RE = re.compile(r'medicare(?:[ _-]?(?:card|number|num|no|id))*', re.I)
_MEDICARE_FIELD_NUMBER_RE = re.compile(r'\d(?:[ \t\u00a0\u2000-\u200a\u202f.\u2010-\u2015\u2212/-]{0,2}\d){8,10}')
_MEDICARE_TEXT_NUMBER_RE = re.compile(r'(\bmedicare\b[^\d\n]{0,24})(\d(?:[ \t\u00a0\u2000-\u200a\u202f.\u2010-\u2015\u2212/-]{0,2}\d){8,10})(?!\d)', re.I)


def _mask_medicare_in_text(s: str, replacement: str) -> str:
    return _MEDICARE_TEXT_NUMBER_RE.sub(lambda m: m.group(1) + replacement, s)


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


class _EitherBoundary:
    """A pattern read both ways round accented letters.

    JavaScript's \\b counts only A-Z, a-z, 0-9 and _ as word characters; Python's also counts accented letters and
    other scripts' digits. Each reading finds names and numbers the other misses, so text outside plain ASCII gets the
    matches of both. re.ASCII would not do: it also narrows \\d and \\s.
    """

    def __init__(self, pattern: str, flags: int) -> None:
        self.unicode = re.compile(pattern, flags)
        self.ascii = re.compile(pattern.replace(r'\b', r'(?a:\b)'), flags)

    def finditer(self, text: str) -> Iterable[re.Match[str]]:
        if text.isascii():
            return self.unicode.finditer(text)
        found = {m.span(): m for rx in (self.unicode, self.ascii) for m in rx.finditer(text)}
        return [found[span] for span in sorted(found)]


def _compile_regex(pattern: str, flags_str: str = '', known_only: bool = False) -> re.Pattern[str] | _EitherBoundary:
    flags = 0
    if 'i' in (flags_str or '').lower():
        flags |= re.IGNORECASE
    if 'm' in (flags_str or '').lower():
        flags |= re.MULTILINE
    if 's' in (flags_str or '').lower():
        flags |= re.DOTALL
    return re.compile(pattern, flags) if known_only or r'\b' not in pattern else _EitherBoundary(pattern, flags)


_KNOWN_ONLY = '_known_spellings_only'


def _compile_spec(spec: dict[str, Any]) -> dict[str, Any]:
    key = id(spec)
    cached = _compiled_cache.get(key)
    if cached is not None and cached[0] is spec:
        return cached[1]
    slot = spec.get('s1a_umrn_slot') or _EMBEDDED_FALLBACK_SPEC['s1a_umrn_slot']
    store = spec.get('store_send_tier') or _EMBEDDED_FALLBACK_SPEC['store_send_tier']
    prox = slot.get('proximity_chars', 240)
    known_only = spec.get(_KNOWN_ONLY) is True  # see redact_object_patient_data
    compiled = {
        'known_only': known_only,
        's1a_calibrated': bool(slot.get('s1a_calibrated')),
        'proximity_chars': int(prox) if isinstance(prox, (int, float)) else 240,
        'require_both_in_read_tier': slot.get('require_both_in_read_tier', True) is not False,
        'umrn_re': _compile_regex(slot['umrn_regex'], slot.get('umrn_flags', 'i'), known_only),
        'labelled_umrn_re': (
            _compile_regex(slot['labelled_umrn_regex'], slot.get('labelled_umrn_flags', 'i'), known_only)
            if slot.get('labelled_umrn_regex')
            else None
        ),
        'patient_name_re': _compile_regex(slot['patient_name_regex'], slot.get('patient_name_flags', ''), known_only),
        'inherits_read_tier': store.get('inherits_read_tier', True) is not False,
        'patterns': [
            {
                'id': str(p.get('id') or 'pattern'),
                're': _compile_regex(p['regex'], p.get('flags', 'i'), known_only),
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
                'a_re': _compile_regex(r['a_regex'], r.get('a_flags', ''), known_only),
                'b_re': _compile_regex(r['b_regex'], r.get('b_flags', 'i'), known_only),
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


def _find_spans(regex: re.Pattern[str] | _EitherBoundary | None, text: str) -> list[tuple[int, int]]:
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
# Josh, 30 Dec 2026: filters that only guard Josh's own details never stop an agent. A card, bank, tax file, passport or
# Medicare number on its own is reported in 'notices' and passes. A Medicare number next to a likely person name is a
# patient detail and still blocks. Secrets still block. Mirrors NOTICE_REASONS in ./patient-filter.mjs.
NOTICE_REASONS = frozenset(
    {CORE_REASONS['card'], CORE_REASONS['bank'], CORE_REASONS['tfn'], CORE_REASONS['passport'], CORE_REASONS['medicare']}
)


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
# Private key blocks. _pem_spans below gives, for each kind, the same matches as the one-piece pattern, here the PEM one:
# r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?', but finds the next
# END line once instead of searching to the end of the text again after every BEGIN line (B3 ReDoS fix, JOSA-1166).
_CORE_KEY_BLOCKS = [  # PEM, PGP and PuTTY, each with its own first and last line
    (re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', _A), re.compile(r'-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----', _A)),
    (re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY BLOCK-----', _A), re.compile(r'-----END (?:[A-Z0-9]+ )*PRIVATE KEY BLOCK-----', _A)),
    (re.compile(r'PuTTY-User-Key-File-[0-9]', _A), re.compile(r'Private-MAC:[ \t]*[0-9A-Fa-f]+', _A)),
]
_CORE_PROVIDER_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9_])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|sm_[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}'
    r'|xox[baprs]-[A-Za-z0-9_-]{10,}|xapp-[A-Za-z0-9_-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|ops_[A-Za-z0-9_+/=-]{40,}'
    r'|sb_secret_[A-Za-z0-9_-]{16,}|(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}'
    r'|pypi-[A-Za-z0-9_-]{30,}|ntn_[A-Za-z0-9_-]{20,}|pcp_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])',
    _A,
)
# Other services' keys, told apart by their own fixed prefix or shape, and key headers written another way. Only forms
# that ordinary writing cannot contain are listed.
# Every form in the list below holds an unbroken run at least this long; text without one is skipped, which keeps big tables fast.
_CORE_LONG_RUN_RE = re.compile(r'[A-Za-z0-9+/=_-]{16}')
_CORE_VENDOR_KEY_RE = re.compile(
    '|'.join((
        r"""(?<![A-Za-z0-9_])(?:GOCSPX-[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{30,}|1//0[A-Za-z0-9_-]{40,}|sbp_[a-f0-9]{40}|secret_[A-Za-z0-9]{43}|xoxe-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9+/=_-]{24,})(?![A-Za-z0-9_-])""",
        r"""(?<![A-Za-z0-9_])(?:gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{60,}|pplx-[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{37}|re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|dop_v1_[a-f0-9]{64}|fm2_[A-Za-z0-9+/=_-]{60,}|sntrys_[A-Za-z0-9_=-]{40,}|tskey-[a-z]{3,10}-[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9]{32,}|dp\.(?:st|pt|ct|sa)\.(?:[a-z0-9_-]{2,35}\.)?[A-Za-z0-9]{40,}|AGE-SECRET-KEY-1[A-Z0-9]{58}|fc-[a-f0-9]{32}|ctx7sk-[0-9a-f-]{36})(?![A-Za-z0-9_-])""",
        r"""(?<![A-Za-z0-9_])(?:bot)?\d{8,10}:AA[A-Za-z0-9_-]{32,35}(?![A-Za-z0-9_-])""",
        r"""(?<![A-Za-z0-9_-])eyJhIjoi[A-Za-z0-9_-]{60,}""",
        r"""(?<![A-Za-z0-9])A3-[A-Z0-9]{6}-[A-Z0-9]{6}(?:-[A-Z0-9]{5}){4}(?![A-Za-z0-9])""",
        r"""hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{18,}""",
        r"""(?<![A-Za-z0-9_-])[MNO](?=[A-Za-z0-9_.-]{0,79}\d)[A-Za-z0-9_-]{22,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_-])|discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/\d{16,20}/[A-Za-z0-9_-]{60,}""",
    )),
    _A,
)
_CORE_KEY_HEADER_RE = re.compile(
    '|'.join((
        r"""\bAuthorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:Basic|token)[ \t]+[\"']?([A-Za-z0-9._~+/=-]{16,})""",
        r"""\b(?:X-Auth-Key|CF-Access-Client-Secret)[\"']?[ \t]*[:=][ \t]*[\"']?([A-Za-z0-9_-]{32,})""",
        r"""\bAccountKey=[A-Za-z0-9+/]{40,}={0,2}""",
    )),
    _A | re.I,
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


def _is_key_header_value(m: re.Match[str]) -> bool:
    """"Authorization: basic responsibilities are" is a sentence: a real value there has a digit or mixed capitals."""
    if m.group(1):
        val = m.group(1)
        return _is_secret_value(val, 16) and bool(re.search('[0-9]', val) or (re.search('[a-z]', val) and re.search('[A-Z]', val)))
    return not m.group(2) or _is_secret_value(m.group(2), 32)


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


def _pem_spans(text: str, begin_re: re.Pattern[str], end_re: re.Pattern[str]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    pos = 0
    searched_from = -1
    next_end: tuple[int, int] | None = None  # (index, length) of the first END line at or after searched_from
    while True:
        m = begin_re.search(text, pos)
        if m is None:
            return out
        body_start = m.end()
        if searched_from < 0 or body_start < searched_from or (next_end is not None and next_end[0] < body_start):
            e = end_re.search(text, body_start)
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
        [sp for begin_re, end_re in _CORE_KEY_BLOCKS for sp in _pem_spans(text, begin_re, end_re)]
        + _match_spans(_CORE_PROVIDER_TOKEN_RE, text)
        + (_match_spans(_CORE_VENDOR_KEY_RE, text) if _CORE_LONG_RUN_RE.search(text) else [])
        + _match_spans(_CORE_KEY_HEADER_RE, text, _is_key_header_value)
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
        'medicare_and_name': 'a Medicare number next to a name',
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
# A Medicare number next to a likely person name (30 Dec 2026). Every route, Colab included, holds it.
MEDICARE_NAME_REASON = 'medicare_and_name'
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
        # Josh's own tools, agents and product words: never a person's name (Josh, 30 Dec 2026: specific, not sensitive)
        'Code Colab Pro Worker Hub Daily Switchboard Telegram Cloud Local Bot Copilot PsychSift Docling Zotero Gateway Desktop CLI Edge Estate Proxy Sidecar Runner Pipeline Library Server Portal Broker Notary Sweeper Watchdog Vault Drive Gmail Docs Sheets Wrangler Workers Fly Nous Ollama MiniMax Perplexity Firecrawl Composio Todoist Wispr Plaud Obsidian '
        'Project Projects Gemini Grok OpenClaw Supermemory Crosswalk Antigravity Cursor Anthropic OpenAI '
        'Google Microsoft Outlook Windows Linux Python Node JavaScript TypeScript JSON API MCP Hook Guard '
        'Filter Agent Agents Ledger Todo Backlog Progress Done Blocked Open Closed High Medium Low Critical '
        'Urgent Priority Bug Feature Test Tests Build Deploy Release Branch Commit Merge Pull Config Setup '
        # clinical and tech abbreviations (matched lower-cased, so they also cover ALL-CAPS runs)
        'ED ICU CCU HDU MH MHS EMHS NMHS SMHS WACHS CAHS RPH FSH SCGH KEMH PCH GP NFR NOK MDT ECG MRI CT BP HR IV IM PO PRN BD TDS QID MANE NOCTE STAT TODO FYI ASAP TBC TBA NA OK PDF CSV SQL URL ID IDS UI CI PR PRS'
    ).split()
)


# Josh's product words (30 Dec 2026). A field labelled as a name ("Surname: Code") still counts them as a name.
_PRODUCT_NAME_WORDS = frozenset('Code Colab Pro Worker Hub Daily Switchboard Telegram Cloud Local Bot Copilot PsychSift Docling Zotero Gateway Desktop CLI Edge Estate Proxy Sidecar Runner Pipeline Library Server Portal Broker Notary Sweeper Watchdog Vault Drive Gmail Docs Sheets Wrangler Workers Fly Nous Ollama MiniMax Perplexity Firecrawl Composio Todoist Wispr Plaud Obsidian'.lower().split())
_LABELLED_NAME_START_RE = re.compile(r'''^[\s"'(]*(?:patient(?:[ _-]?name)?|surname|family[ _-]?name|last[ _-]?name|given[ _-]?names?|first[ _-]?name|full[ _-]?name|name)[ \t]*[:=]''', re.I)


@functools.lru_cache(maxsize=8192)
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


# The shortest hospital number has six digits, so a text with fewer needs no closer look.
_SIX_DIGITS_RE = re.compile(r'\d(?:\D*\d){5}')  # \d takes in every script's digits, as the shared patterns do


def _uuid_hyphen_indexes(text: str) -> set[int]:
    keep: set[int] = set()
    for m in _PAPERCLIP_UUID_TOKEN_RE.finditer(text):
        keep.update(m.start() + offset for offset in (8, 13, 18, 23))
    return keep


# An identifier label word, never a name (u?mrn, urn, dob; any case).
_ID_LABEL_WORD_RE = re.compile(r'(?i)u?mrn|urn|dob')


# --- Ways a hospital number is typed, and where it stops (23 Dec 2026) ----------------------------------------
# The rule is unchanged: a UMRN/MRN beside a likely name is hidden, either one alone passes. The two patterns in
# sensitive-patterns.json miss some spellings of the number. This block adds those, and stops them before a dose typed
# straight after. It only ever adds: what the two patterns take in is left exactly as it was. Mirrors patient-filter.mjs
# (re.ASCII so \b and \d match the JS ones).
_ID_WS = r'[ \t\r\n\u00a0\u2000-\u200a\u202f\u3000]'
_ID_GAP = r'[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2015\u2212-]'
_ID_SPACE = r'[ \t\u00a0\u2000-\u200a\u202f]'
_ID_JOIN = _ID_GAP + '{1,3}'
_ID_UNIT = (
    r'(?:mg|mcg|micrograms?|milligrams?|grams?|\u00b5g|\u03bcg|\u039cg|ug|kg|ml|mls|mmol|umol|units?|iu|tabs?|tablets?|caps?|capsules?|puffs?|drops?|doses?|ampoules?|'
    r'hrs?|hours?|hourly|mins?|minutes?|days?|weeks?|wks?|months?|mths?|years?|yrs?|yo|times|nocte|mane|nightly|daily|weekly|bd|tds|qid|prn)(?![A-Za-z])'
)
_ID_DOSE = (
    r'(?:\d{1,5}(?:[.,]\d{1,3})?(?:' + _ID_WS + r'{0,2}(?:[\u2010-\u2015\u2212-]|to)' + _ID_WS + r'{0,2}\d{1,5}(?:\.\d{1,3})?)?'
    + _ID_WS + r'{0,2}(?:' + _ID_UNIT + r'|%)|\d{1,2}(?:[:.]\d{1,2})?' + _ID_WS + r'{0,2}(?:g|l|am|pm)(?![A-Za-z]))'
)
_ID_DOSE_RE = re.compile(_ID_DOSE, re.I | re.ASCII)
_ID_RANGE_RE = re.compile(
    r'(\d+)(?:[.,]\d{1,3})?' + _ID_WS + r'{0,2}(?:[\u2010-\u2015\u2212-]|to)' + _ID_WS + r'{0,2}(\d+)', re.I | re.ASCII
)
_ID_TAIL = (
    r'(?![0-9A-Za-z_])(?:(?=' + _ID_JOIN + _ID_DOSE + r')|(?!' + _ID_GAP + r'{0,3}\d|[./]\d|-[0-9A-Fa-f]{4}))'
)
# A capital letter and seven digits, split anywhere people split them. Only these groupings count, so a quarter and
# year ("Q4 2026-27") or a date is not read as a number.
_ID_SPLIT_BARE_RE = re.compile(
    r'(?<![0-9A-Za-z_])(?<![0-9A-Za-z]-)(?:[A-Z](?:'
    + '|'.join(
        # "B1 200 000" is a sum of money. "K 4 135 101" (a gap after the letter, then 1-3-3) is a row of results, so it is not listed.
        (r'(?!\d' + _ID_JOIN + r'\d{3}' + _ID_JOIN + '000)' if g[0] == 1 else '') + _ID_JOIN.join(r'\d{%d}' % n for n in g)
        for g in ((3, 4), (4, 3), (2, 5), (5, 2), (1, 3, 3), (3, 3, 1), (2, 2, 3), (2, 3, 2), (3, 2, 2))
    )
    # A year after the break ("M123/2026") is a case or file reference, and "T1059.004" is a security code, not a number.
    + r'|\d{3}(?:[./]|[ \t]{0,3}\r?\n[ \t]{0,3})(?!(?:19|20)\d\d)\d{4}|\d{4}[ \t]{0,3}\r?\n[ \t]{0,3}\d{3}|\d{2}\.\d{2}\.\d{3})'
    # Tabs round a year are table columns (sex, year of birth, height).
    + r'|[A-Z](?!\t{1,3}(?:19|20)\d\d\t)' + _ID_JOIN + r'(?:\d{7}|\d{3}' + _ID_JOIN + r'\d{4}|\d{4}' + _ID_JOIN + r'\d{3}))' + _ID_TAIL,
    re.I | re.ASCII,
)
# The same for a labelled number, with the other ways people write the label ("UMRN=", "hosp no:", "MRN was").
# A form feed is the edge of a table cell (see _identifier_spans): the label can stand in the cell before its number.
_LABEL_WS = _ID_WS.replace('[', r'[\f', 1)
_ID_SPLIT_LABELLED_RE = re.compile(
    r'\b(?:UMRN|MRN|URN|hosp(?:ital)?\.?[ \t_\u00a0]{0,3}(?:number|num|no|id)\b(?!\D{0,8}(?:(?:0\d\)?[ -]?)?\d{4}[ -]\d{4}|1[38]00[ -]\d{3}[ -]\d{3})\b))'
    r'(?:\\?["\'])?' + _LABEL_WS + r'{0,5}(?:(?:number|num|no\.?|#)' + _LABEL_WS + r'{0,5})?(?:\.' + _LABEL_WS + r'{0,5})?(?:(?:is|was)' + _LABEL_WS + r'{1,5})?'
    r'(?:[:=#\u2010-\u2015\u2212-]' + _LABEL_WS + r'{0,5}){0,2}(?:\\?["\']|[(\[])?(?:[A-Z]' + _ID_GAP + r'{0,3})?'
    r'(?!(?:19|20)\d{2}' + _ID_JOIN + r'\d{1,2}' + _ID_JOIN + r'\d{1,2}(?!\d))'
    r'(?!\d{1,2}' + _ID_JOIN + r'\d{1,2}' + _ID_JOIN + r'(?:19|20)\d{2}(?!\d))'
    r'(?:\d(?:' + _ID_GAP + r'{0,3}\d){5,7}|\d{3}[./]\d{4}|\d{4}[./]\d{3})(?![0-9A-Za-z_])',
    re.I | re.ASCII,
)


def _is_dose_at(text: str, at: int) -> bool:
    """"5-10 mg" is a dose; "4567 - 5 mg" is the end of the number and then a dose."""
    if not _ID_DOSE_RE.match(text, at):
        return False
    rng = _ID_RANGE_RE.match(text, at)
    return rng is None or int(rng.group(1)[:15]) < int(rng.group(2)[:15])


_ID_AMOUNT = r'[0-9]{1,4}(?:\.[0-9]{1,3})?' + _ID_GAP + r'{0,2}(?:mg|mcg|micrograms?|milligrams?|ml)(?![A-Za-z])'
_ID_AMOUNT_RE = re.compile(
    r'(?:[0-9]{1,4}(?:\.[0-9]{1,3})?' + _ID_GAP + r'{0,2}(?:[\u2010-\u2015\u2212-]|to)' + _ID_GAP + r'{0,2})?' + _ID_AMOUNT,
    re.I | re.ASCII,
)
_ID_MEDICINE_RE = re.compile(r'[A-Z]' + _ID_SPACE + r'+[0-9]+' + _ID_SPACE + '+' + _ID_AMOUNT, re.I | re.ASCII)
_ID_COUNT_LABEL_RE = re.compile(r'[0-9]{1,4}' + _ID_WS + r'{0,2}[A-Za-z]+' + _ID_WS + r'{1,3}[0-9]')  # "8 Day 3": the word belongs to the 3


# A label in one table cell can stand before a dose in the next ("Hosp No" | "200-200-400 mg"). Only a run whose LAST
# figure carries the unit counts, so "1234567" | "5 mg" and "1234-567-5 mg" are still a number and then a dose.
# Only medicine units: "123-4567 Day 3", "1234-567 NG tube" and "803-435 unit record" are hospital numbers.
_CELL_JOIN = _ID_SPACE + r'{0,2}[/\u2010-\u2015\u2212-]' + _ID_SPACE + '{0,2}'
_CELL_DOSE_RE = re.compile(
    r'[^0-9A-Za-z]{0,8}(?:(?:\d{1,3}(?:' + _CELL_JOIN + r'\d{1,3}){2}|\d{1,4}(?:/\d{1,3}){2}|\d{1,5}' + _CELL_JOIN + r'\d{1,5})(?:\.\d{1,3})?' + _ID_SPACE + r'{0,2}'
    r'(?:(?:mg|mcg|micrograms?|milligrams?|grams?|[\u00b5\u03bc\u039cu]g|mls?|mmol)(?![A-Za-z])|%)'
    r'|(?:\d{1,4}0' + _CELL_JOIN + r'\d{1,4}0|(?:\d{2,3}' + _ID_SPACE + r'?000|\d{2}0{5,6})(?:' + _ID_SPACE + r'{0,2}(?:to|or|[\u2010-\u2015\u2212-])' + _ID_SPACE + r'{0,2}\d{1,3}' + _ID_SPACE + r'?000)?)'
    + _ID_SPACE + r'{0,2}(?:units|iu)(?![A-Za-z]))',
    re.I | re.ASCII,
)


def _is_dose_in_next_cell(text: str, span: tuple[int, int]) -> bool:
    edge = text.rfind('\f', span[0], span[1])
    return edge >= 0 and _CELL_DOSE_RE.match(text[edge + 1:edge + 80]) is not None


def _trim_identifier_span(text: str, span: tuple[int, int], labelled: bool) -> tuple[int, int] | None:
    """Where the number really ends. A dose, a count or a time after it must stay readable, but the number is never cut
    short: seven digits must be left before anything is trimmed. Six in one unbroken run are also enough when a space and
    an amount follow ("MRN 123456 5 mg"), since the "5" can only belong to the medicine. When in doubt the whole run is
    hidden."""
    start, end = span
    groups = [(start + m.start(), start + m.end()) for m in re.finditer(r'[0-9]+', text[start:end])]
    if len(groups) < 2:
        return span
    digits = 0
    for i, (group, following) in enumerate(zip(groups, groups[1:])):
        digits += group[1] - group[0]
        if digits < 6 or not _is_dose_at(text, following[0]):
            continue
        amount = _ID_AMOUNT_RE.match(text, following[0])
        if digits == 6 and not (i == 0 and amount and text[group[1]].isspace()):
            continue
        if not amount and _ID_COUNT_LABEL_RE.match(text, following[0]):
            continue
        return (start, group[1])
    # "vitamin D 1000 500 mg": a lone letter, a strength and an amount, all with plain spaces, is a medicine.
    if not labelled and len(groups) == 2 and _ID_MEDICINE_RE.match(text[start:end + 20]):
        return None
    return span


_View = tuple  # (text, index map or None, ends or None), and True as a fourth value for a decoded view


def _identifier_spans(c: dict[str, Any], view: _View, original: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """(bare, labelled) hospital-number spans of one view."""
    text, index_map, _ends, *decoded = view
    # A name may run over table cells ("<td>Jane</td><td>Citizen</td>"), a number may not: the next cell can be a dose.
    if decoded and _WEB_CELL_TAG_RE.search(original):
        text = text.replace('\t', '\f')
    if c['known_only']:
        return _find_spans(c['umrn_re'], text), _find_spans(c['labelled_umrn_re'], text)
    split = []
    for sp in _find_spans(_ID_SPLIT_BARE_RE, text):
        if not 'A' <= text[sp[0]] <= 'Z':
            continue  # capitals only; the flag is there for the dose units ("5 MG")
        # A view may have turned the hyphen of an invoice or part number into a space ("INV-M1670-032"); still one id.
        at = index_map[sp[0]] if index_map is not None else sp[0]
        if at >= 2 and original[at - 1] == '-' and original[at - 2].isascii() and original[at - 2].isalnum():
            continue
        split.append(sp)

    def trim_all(spans: list[tuple[int, int]], labelled: bool) -> list[tuple[int, int]]:
        return [t for t in (_trim_identifier_span(text, sp, labelled) for sp in spans) if t is not None]

    known = _find_spans(c['labelled_umrn_re'], text)
    if decoded:
        known = [sp for sp in known if not _is_dose_in_next_cell(text, sp)]
    return (
        _find_spans(c['umrn_re'], text) + trim_all(split, False),
        known + trim_all([sp for sp in _find_spans(_ID_SPLIT_LABELLED_RE, text) if not _is_dose_in_next_cell(text, sp)], True),
    )


# Web text hides a name or number from the patterns: "Jane&nbsp;Citizen", "G&#49;234567", "Jane%20Citizen", tags around
# the words, full-width digits. This view reads it the way a person would, keeping both ends of every character so a
# mask covers the whole code. Mirrors webTextView().
_WEB_TOKEN_RE = re.compile(
    r'&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z]{2,8});|%[cC]2%[aA]0|%[0-7][0-9A-Fa-f]|</?[A-Za-z][^<>]{0,300}>|[\uff01-\uff5e]|\+'
)
_WEB_NAMED = {
    'nbsp': ' ', 'ensp': ' ', 'emsp': ' ', 'thinsp': ' ', 'amp': '&', 'lt': '<', 'gt': '>', 'quot': '"', 'apos': "'",
    'ndash': '-', 'mdash': '-', 'minus': '-', 'hyphen': '-', 'shy': '', 'zwnj': '', 'zwj': '',
}
_WEB_INLINE_TAG_RE = re.compile(
    r'</?(?:a|abbr|b|bdi|bdo|big|code|em|font|i|ins|kbd|mark|s|small|span|strong|sub|sup|tt|u|wbr)(?![A-Za-z0-9])', re.I | re.ASCII
)


_WEB_CELL_TAG_RE = re.compile(r'</?t[dh](?![A-Za-z0-9])', re.I | re.ASCII)


_WEB_ACCENT_RE = re.compile('([A-Za-z])(?:acute|grave|uml|circ|tilde|cedil|ring|caron|slash)')


def _decode_web_token(token: str, text: str, at: int) -> str | None:
    first = token[0]
    if first == '<':
        return '' if _WEB_INLINE_TAG_RE.match(token) else '\t' if _WEB_CELL_TAG_RE.match(token) else '\n'
    if first == '+':
        # A plus is a space only inside a web address or form text ("name=Jane+Citizen").
        around = text[max(0, at - 1):at] + text[at + 1:at + 2]
        return ' ' if len(around) == 2 and around.isascii() and around.isalpha() and '=' in text[max(0, at - 60):at] else None
    if first == '%':
        return ' ' if len(token) > 3 else chr(int(token[1:], 16))
    if first != '&':
        return chr(ord(token) - 0xFEE0)
    body = token[1:-1]
    if body[0] != '#':
        # An accented letter's web name (&Eacute;) is read as the plain letter.
        accent = _WEB_ACCENT_RE.fullmatch(body)
        return accent[1] if accent else _WEB_NAMED.get(body.lower())
    code = int(body[2:], 16) if body[1] in 'xX' else int(body[1:])
    if not 0 < code < 0xFFFF or 0xD800 <= code <= 0xDFFF:
        return None
    ch = chr(code)
    return '' if _PAPERCLIP_ZERO_WIDTH_RE.match(ch) or code == 0xAD else ch


def _web_text_view(text: str) -> _View | None:
    if not re.search(r'[&%<\uff01-\uff5e]', text) and not ('+' in text and '=' in text):
        return None
    chars: list[str] = []
    index_map: list[int] = []
    ends: list[int] = []

    def copy(frm: int, to: int) -> None:
        chars.extend(text[frm:to].replace('_', ' '))
        index_map.extend(range(frm, to))
        ends.extend(range(frm + 1, to + 1))

    changed = False
    cursor = 0
    for m in _WEB_TOKEN_RE.finditer(text):
        plain = _decode_web_token(m.group(0), text, m.start())
        if plain is None:
            continue
        copy(cursor, m.start())
        for ch in plain:
            chars.append(' ' if ch == '_' else ch)
            index_map.append(m.start())
            ends.append(m.end())
        cursor = m.end()
        changed = True
    if not changed:
        return None
    copy(cursor, len(text))
    return (''.join(chars), index_map, ends, True)


# Characters that don't show split a name or number too: soft hyphens, zero-width characters, and the empty bytes left
# when two-byte text (UTF-16) is read one byte at a time. This view takes them out first, then reads the rest as web
# text. Mirrors hiddenTextView().
_HIDDEN_CHAR_RE = re.compile('[\x00\xad\u200b-\u200f\u202a-\u202e\u2060\ufeff]')


def _hidden_text_view(text: str) -> _View | None:
    if not _HIDDEN_CHAR_RE.search(text):
        return None
    at = [i for i, ch in enumerate(text) if not _HIDDEN_CHAR_RE.match(ch)]
    plain = _HIDDEN_CHAR_RE.sub('', text)
    web = _web_text_view(plain)
    if web is None:
        return (plain.replace('_', ' '), at, None, True)
    web_text, index_map, ends, _decoded = web
    return (web_text, [at[i] for i in index_map], [at[i - 1] + 1 for i in ends], True)


_JOINED_WORDS_RE = re.compile('[_\u200b-\u200f\u202a-\u202e\u2060\ufeff]|[A-Za-z]-[A-Za-z]')


def _paperclip_views(text: str, known_only: bool = False) -> list[_View]:
    views: list[_View] = [(text, None, None)]
    chars: list[str] = []
    index_map: list[int] = []
    joined = _JOINED_WORDS_RE.search(text) is not None  # most text has nothing to rewrite, so the slow walk below is skipped
    uuid_hyphens = _uuid_hyphen_indexes(text) if joined else set()
    changed = False
    for i, ch in enumerate(text if joined else ''):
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
        views.append((''.join(chars), index_map, None))
    # Zero-width characters can also stand in for a space ("Jane​Citizen"); this view keeps the original length.
    if _PAPERCLIP_ZERO_WIDTH_RE.search(text):
        views.append((_PAPERCLIP_ZERO_WIDTH_RE.sub(' ', text), None, None))
    web = None if known_only else _web_text_view(text)
    if web is not None:
        views.append(web)
    hidden = None if known_only else _hidden_text_view(text)
    if hidden is not None:
        views.append(hidden)
    if not known_only and any(_ACCENT_RE.search(view[0]) for view in views):
        views += [_plain_letter_view(view) for view in views]
    return views


# The name patterns begin a name with A-Z, so "Élodie Müller" was no name to them. This view swaps each accented Latin
# letter for its plain one. The views without it stay, so it only ever adds names.
_ACCENT_RE = re.compile('[\\u00c0-\\u00d6\\u00d8-\\u00f6\\u00f8-\\u024f\\u0300-\\u036f\\u1e00-\\u1eff]')
_ACCENT_MARK_RE = re.compile('[\\u0300-\\u036f]')
_PLAIN_LETTERS = dict(zip('\u00c6\u00e6\u00d0\u00f0\u00d8\u00f8\u00de\u00fe\u00df\u0110\u0111\u0126\u0127\u0131\u0141\u0142\u0152\u0153\u0166\u0167\u014a\u014b\u0189', 'AaDdOoTtsDdHhiLlOoTtNnD'))


def _plain_letter(m: re.Match[str]) -> str:
    base = unicodedata.normalize('NFD', m[0])[0]
    return base if base < '\x80' else _PLAIN_LETTERS.get(m[0], m[0])


def _plain_letter_view(view: _View) -> _View:
    text, index_map, ends, *decoded = view
    plain = _ACCENT_RE.sub(_plain_letter, text)  # same length
    if not _ACCENT_MARK_RE.search(plain):
        return (plain, index_map, ends, *decoded)
    # Accents typed as separate marks: leave the mark out, and let a mask over the letter cover it.
    chars: list[str] = []
    out_map: list[int] = []
    out_ends: list[int] = []
    for i, ch in enumerate(plain):
        start = index_map[i] if index_map is not None else i
        end = ends[i] if ends is not None else start + 1
        if _ACCENT_MARK_RE.match(ch) and chars:
            out_ends[-1] = end
            continue
        chars.append(ch)
        out_map.append(start)
        out_ends.append(end)
    return (''.join(chars), out_map, out_ends, *decoded)


def _map_view_spans(spans: list[tuple[int, int]], view: _View, original_length: int) -> list[tuple[int, int]]:
    # In web text and text with hidden characters ("decoded" views, with a fourth value) a dose after the number can only
    # be read in the view ("5&nbsp;000 units", "5<b>-10</b> mg"). So medicines and doses are taken out of a span there,
    # and the third value of the span says so.
    text, index_map, ends, *decoded = view
    if index_map is None:
        return spans
    if decoded:
        spans = _without_doses(text, _without_medicines(text, spans))
    out = []
    for s_, e_ in spans:
        start = index_map[s_] if s_ < len(index_map) else original_length
        end = (ends[e_ - 1] if ends is not None else index_map[e_ - 1] + 1) if 0 < e_ <= len(index_map) else (0 if e_ <= 0 else original_length)
        out.append((start, end, *decoded))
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
        if all(not _is_paperclip_stopword(w) and not _ID_LABEL_WORD_RE.fullmatch(w) for w in words):
            out.append((st, en))
    return out


# The name scans below depend only on the text. One check reads the same views twice (the Paperclip rule, then the
# read rule), so the last few results are kept and copied out (speed, 23 Dec 2026). Results are never changed in place.
_NAME_SPAN_CACHE: dict[tuple[str, str], list[tuple[int, int]]] = {}
_NAME_SPAN_CACHE_MAX = 8


def _cached_spans(kind: str, text: str, compute) -> list[tuple[int, int]]:
    key = (kind, text)
    hit = _NAME_SPAN_CACHE.get(key)
    if hit is None:
        hit = compute(text)
        if len(_NAME_SPAN_CACHE) >= _NAME_SPAN_CACHE_MAX:
            _NAME_SPAN_CACHE.pop(next(iter(_NAME_SPAN_CACHE)))
        _NAME_SPAN_CACHE[key] = hit
    return list(hit)


def _paperclip_lower_label_spans(text: str) -> list[tuple[int, int]]:
    return _cached_spans('lower', text, _paperclip_lower_label_spans_uncached)


def _paperclip_lower_label_spans_uncached(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _PAPERCLIP_LOWER_LABEL_RE.finditer(text):
        lead = re.split(r'[ \t]+', m.group(1))[:2]
        # Only two leading words that are neither stoplisted nor identifier labels count as a name.
        if all(not _is_paperclip_stopword(w) and not _ID_LABEL_WORD_RE.fullmatch(w) for w in lead):
            spans.append((m.start(1), m.end(1)))
    return spans


def _paperclip_name_spans(text: str, patient_name_re: re.Pattern[str] | None) -> list[tuple[int, int]]:
    if patient_name_re is None:
        return _cached_spans('names', text, _paperclip_broad_name_spans)
    return _find_spans(patient_name_re, text) + _paperclip_broad_name_spans(text)


def _paperclip_broad_name_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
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


@functools.lru_cache(maxsize=8192)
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


_TITLE_CASE_START_RE = re.compile(r'[A-Z][a-z]')
# The same words as the three patterns above, as sets looked up in lower case (speed, 23 Dec 2026). These only trim
# what is masked next to a found identifier; they never decide whether text is blocked.
_PRODUCT_WORDS = frozenset(_PRODUCT_WORD_RE.pattern.split('|'))
_DOSE_UNIT_WORDS = frozenset(_DOSE_UNIT_WORD_RE.pattern.split('|'))
_DOSE_ROUTE_WORDS = frozenset(_DOSE_ROUTE_WORD_RE.pattern.split('|'))
_SPAN_WORD_RE = re.compile(r"[A-Za-z\u00c0-\u024f][A-Za-z\u00c0-\u024f'’]*")


def _medicine_flags(text: str, offset: int, words: list[re.Match[str]]) -> list[bool]:
    flags: list[bool] = []
    for i, m in enumerate(words):
        word, at = m.group(0), offset + m.start()
        # The 40 characters before the word are read only for a unit or route word (speed: most words are neither).
        low = word.lower()
        flags.append(
            _is_medicine_word(word)
            or (low in _PRODUCT_WORDS and i > 0 and flags[i - 1])
            or (low in _DOSE_UNIT_WORDS
                and _SHORT_FIGURE_BEFORE_RE.search(text[max(0, at - 40):at]) is not None)
            or (low in _DOSE_ROUTE_WORDS and not _TITLE_CASE_START_RE.match(word)
                and _DOSE_BEFORE_RE.search(text[max(0, at - 40):at]) is not None)
        )
    return flags


def _without_medicines(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end, *done in spans:
        if done:
            out.append((start, end, *done))
            continue
        words = list(_SPAN_WORD_RE.finditer(text[start:end]))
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


_SHORT_FIGURE_END_RE = re.compile(r'(?:^|[^0-9])[0-9]{1,3}\Z')


# What the filter could still leave was part of a dose: "MRN 1234567 5-10 mg" lost only the "5", and "-10 mg" stood as if it
# were the dose. The last figure of a masked part may belong to a dose once five digits stand before it. If the text then
# carries that figure on (2.5, 1/2, 5-10 mg, 5 to 10 mg), nobody can say where the number ends, so the whole dose is masked.
_CUT_WS = r'(?:[ \t\r\n\u00a0\u2000-\u200d\u202f\u2060\u3000\ufeff]|&nbsp;){0,4}'
_CUT_UNIT = r'(?:(?:m?c?gs?|kgs?|[\u00b5\u03bc\u039c]gs?|ug|ng|(?:micro|milli|nano)?grams?|m?ls?|m?mol|mega ?units?|million|units?|iu|tab(?:let)?s?|cap(?:sule)?s?|puffs?|drops?|sprays?|patch(?:es)?|amp(?:oule)?s?|vials?|sachets?|doses?)(?![A-Za-z])|%)'
_CUT_ONE_WORD = r'(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million|half|quarter)(?![A-Za-z])'
# A figure in words is taken to its end: "twenty five", "one hundred and twenty".
_CUT_MORE_WORDS = r'(?:(?:[ \t\u00a0-]{1,3}(?:and[ \t\u00a0]{1,3})?)' + _CUT_ONE_WORD + r')*'
_CUT_WORD = r'(?:' + _CUT_ONE_WORD + _CUT_MORE_WORDS + r')'
_CUT_BRACKET = r'[(\[{]' + _CUT_WS + r'(?:(?:max(?:imum)?\.?|up|to|or)(?![A-Za-z])' + _CUT_WS + r'){0,2}(?:[0-9]+(?:[.,/][0-9]+)?|' + _CUT_WORD + r')(?:' + _CUT_WS + r'(?:[-\u2013]|to)' + _CUT_WS + r'[0-9]+(?:[.,/][0-9]+)?)?(?:' + _CUT_WS + _CUT_UNIT + r')?' + _CUT_WS + r'[)\]}]'
_CUT_RATIO = r'(?:' + _CUT_WS + r'(?::|in)' + _CUT_WS + r'[0-9]{1,3}[ ,]?000(?![0-9])(?:' + _CUT_WS + r'[0-9]+(?:[.,][0-9]+)?(?=' + _CUT_WS + r'(?:[-\u2013]|to|or|' + _CUT_UNIT + r')))?)'
_CUT_REST = r'(?:' + _CUT_RATIO + r'|[ ,\'\u2019\u00a0][0-9]{3}(?![0-9])|[|^][0-9]+|[\u00b2\u00b3\u00b9\u2070-\u2079]+|' + _CUT_WS + r'(?:hundred|thousand|million)(?![A-Za-z])' + _CUT_MORE_WORDS + r'|' + _CUT_WS + _CUT_BRACKET + r'|[ \u00a0]?[.,/:\u00b7\u2044][0-9]+|' + _CUT_WS + r'(?:[\u00bc-\u00be\u2150-\u215e]|[0-9]+[/\u2044][0-9]+|&frac(?:12|14|34);))*'
_CUT_FIGURE = r'(?:[0-9]+|[.,\u00b7][0-9]+|[\u00bc-\u00be\u2150-\u215e]|' + _CUT_WORD + r')'
_CUT_JOIN = r'(?:(?:[-/+&~>x*._\u00b1\u00d7\u2010-\u2015\u2026\u2192\u2212\u2044]{1,3}|&(?:[nm]dash|rarr|amp|#821[12]|#x201[34]);|(?:,' + _CUT_WS + r')?(?:(?:to|or|and|vs|versus|then|up|down|by|of|plus|until|till|through|going|point|dot|decimal|possibly|maybe|perhaps|even|about|around|approx(?:imately)?|a(?=' + _CUT_WS + r'(?:max|half|quarter))|max(?:imum)?|increas(?:e|ed|ing)|reduc(?:e|ed|ing)|decreas(?:e|ed|ing)|titrat(?:e|ed|ing))(?![A-Za-z])' + _CUT_WS + r'){1,5}|[,;](?=' + _CUT_WS + _CUT_FIGURE + _CUT_REST + _CUT_WS + r'(?:[-,;/x+\u00d7\u2013]|to|or|and|then|' + _CUT_UNIT + r')))' + _CUT_WS + r'){1,3}'
_CUT_DOSE_RE = re.compile(
    r'[0-9]*' + _CUT_REST + r'(?:(?:' + _CUT_WS + _CUT_UNIT + r')?' + _CUT_WS + _CUT_JOIN + _CUT_FIGURE + _CUT_REST + r')*',
    re.I | re.A,
)
_CUT_GROUP_RE = re.compile(r'[ ,\u00a0](?!000)[0-9]{3}(?![0-9])')
_CUT_UNIT_RE = re.compile(_CUT_WS + _CUT_UNIT + r'(?: ?/ ?(?:[0-9]{1,3} ?)?(?:kgs?|m2|m\u00b2|ml|l|h|hr|hour|day|d|min|dose|tab)(?![A-Za-z0-9])){0,2}', re.I | re.A)
# "MRN 123 456 7, 10 mg" and "| 123 456 7|10 mg": here the last figure is the end of the number, and the dose stands apart.
_APART_RE = re.compile(
    r'(?:' + _CUT_WS + r';|\||' + _CUT_WS + r',(?=[ \t\r\n\u00a0])' + _CUT_WS + r'[0-9]+(?:[.,][0-9]+)?' + _CUT_WS + _CUT_UNIT + r')',
    re.I | re.A,
)
_LAST_FIGURE_RE = re.compile(r'(?:^|[^0-9])([0-9]+)\Z')


def _past_cut_dose(text: str, start: int, end: int, taken: int = 0, size: int = 120) -> int:
    begin = end + taken  # taken: a part of the dose that is masked already
    value, after = text[start:end], text[begin:begin + size]
    last = _LAST_FIGURE_RE.search(value)
    if not last:
        return end
    before = sum(ch in '0123456789' for ch in value[:last.start(1)])
    whole = before < 5
    # "123456 78 500 mg": more likely two groups of the number and then the dose.
    if not taken and _CUT_GROUP_RE.match(after) and len(last[1]) > 1 and (before < 7 or len(last[1]) > 3):
        return end
    if before < 7 and _APART_RE.match(after) and not re.search(r'[0-9]{5}[^0-9]*\Z', value[:last.start(1)]):
        return begin
    # The figure is needed for the number itself, so it is no dose. Only "1234567.5 mg" is still unclear.
    found = re.match(r'[.\u00b7][0-9]+', after) if whole else _CUT_DOSE_RE.match(after)
    if not found or not found[0]:
        return begin
    unit = _CUT_UNIT_RE.match(after[found.end():])
    # Near the end of the part looked at, read on: a figure must not be cut in half there.
    if found.end() + (unit.end() if unit else 0) > size - 60 and begin + size < len(text):
        return _past_cut_dose(text, start, end, taken, size * 4)
    return begin if whole and not unit else begin + found.end() + (unit.end() if unit else 0)


def _without_doses(text: str, spans: list[tuple[int, int]], known_only: bool = False) -> list[tuple[int, int]]:
    # known_only leaves part of a dose as before 23 Dec 2026, so that what was refused then is still refused.
    out: list[tuple[int, int]] = []
    for start, end, *done in spans:
        if done:
            out.append((start, end))
            continue
        value, after = text[start:end], text[end:end + 40]
        tail = _DOSE_TAIL_RE.search(value) if _DOSE_AFTER_RE.match(after) and not _UNCLEAR_TAIL_RE.search(value) else None
        if tail and sum(ch in '0123456789' for ch in value[:tail.start()]) >= 5:
            end = start + tail.start()
            taken = 0
        else:
            rest = _UNITS_REST_RE.match(after) if _SHORT_FIGURE_END_RE.search(value) else None
            taken = len(rest.group(0)) if rest else 0
        out.append((start, end + taken if known_only else _past_cut_dose(text, start, end, taken)))
    return out


def _read_wide_name_spans(text: str) -> list[tuple[int, int]]:
    """Broad name spans for the read tier: the Paperclip patterns, minus spans whose only words (after title and
    label words) are stoplisted, so "RE: Voluntary referral, UMRN A1234567" (no name) still shows its UMRN."""
    out: list[tuple[int, int]] = []
    for s_, e_ in _paperclip_name_spans(text, None) + _paperclip_lower_label_spans(text):
        span = text[s_:e_]
        labelled = bool(_LABELLED_NAME_START_RE.match(span))
        words = [w for w in re.findall(r"[A-Za-z][A-Za-z'’-]*", span) if w.lower() not in _READ_LABEL_WORDS]
        if any((not _is_paperclip_stopword(w) or (labelled and w.lower() in _PRODUCT_NAME_WORDS)) and not _ID_LABEL_WORD_RE.fullmatch(w) for w in words):
            out.append((s_, e_))
    return out


def _normalize_tier(tier: str) -> str:
    if tier == 'read':
        return 'read'
    # 'paperclip' is an older alias for the same tier (PR 278); both mean the Paperclip write filter.
    if tier in (PAPERCLIP_WRITE_TIER, 'paperclip'):
        return PAPERCLIP_WRITE_TIER
    return 'store_send'


def _resolve_switch_state(switch_name: str | None) -> tuple[bool, bool]:
    # The secret check (outbound_secret_filter) is a hard line: always on, and no switch or caller turns it off.
    return (_is_filter_enabled(switch_name, True) if switch_name else True, True)


def _evaluate_text(
    text: str,
    tier: str,
    spec: dict[str, Any] | None,
    *,
    switch_name: str | None = None,
    switch_state: tuple[bool, bool] | None = None,
    need_spans: bool = True,
) -> dict[str, Any]:
    # need_spans=False (a yes/no check): the steps that only trim what is masked (medicines, doses) are skipped.
    # They never change whether text is blocked (speed, 23 Dec 2026).
    normalized_tier = _normalize_tier(tier)
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    c = _compile_spec(resolved_spec)
    reasons: list[str] = []
    spans: list[tuple[int, int]] = []
    trim_medicines = _without_medicines if need_spans else (lambda _t, found: found)

    if not isinstance(text, str) or not text:
        return {
            'blocked': False,
            'tier': normalized_tier,
            'reasons': reasons,
            'spans': spans,
            's1a_calibrated': c['s1a_calibrated'],
            'degraded': bool(resolved_spec.get('degraded')),
        }

    # Optional switch_name gates patient-detail checks via the switch file while keeping defaults identical.
    # switch_state[1] is ignored: secrets, card, bank and ID numbers are always checked (hard line).
    patient_check_enabled = (
        switch_state if switch_state is not None else _resolve_switch_state(switch_name)
    )[0] is not False
    # Josh, 19 Dec 2026 13:51 AWST: 'store_send' is the core filter unless HARDSTOPS_STRICT=1 (then the older store_send patterns).
    legacy_store_send = normalized_tier == 'store_send' and core_filter_strict()
    core_tier = normalized_tier != 'read'
    # The normalised views and the numbers found in them depend only on the text, so both checks below share them (speed, 23 Dec 2026).
    seen: list[tuple[list[_View], list[tuple[list[tuple[int, int]], list[tuple[int, int]]]]]] = []

    def read_views() -> tuple[list[_View], list[tuple[list[tuple[int, int]], list[tuple[int, int]]]]]:
        # (views, their (bare, labelled) numbers); callers copy before changing them.
        if not seen:
            found = _paperclip_views(text, c['known_only'])
            seen.append((found, [_identifier_spans(c, view, text) for view in found]))
        return seen[0]

    may_hold_number = _SIX_DIGITS_RE.search(text) is not None
    if patient_check_enabled and may_hold_number and (normalized_tier == PAPERCLIP_WRITE_TIER or (normalized_tier == 'store_send' and not legacy_store_send)):
        # A bare identifier is allowed; an identifier with digits near a likely person name is not. This also covers
        # everything the read tier blocks, so it never allows what the read tier would refuse.
        prox: list[tuple[int, int]] = []
        for view, (bare, labelled) in zip(*read_views()):
            view_text = view[0]
            umrn_spans = bare + labelled
            if not umrn_spans:
                continue
            # Next to a broad (unlabelled) name guess, a bare id that starts with a lower-case hex letter (a-f) is
            # skipped: a short commit or object id such as "d6628497" near two capitalised words is not a UMRN. Next to
            # a labelled patient name any id still counts (josh, 19 Dec 2026 core filter).
            broad_umrns = [sp for sp in bare if view_text[sp[0]] not in 'abcdef'] + labelled
            read_names = _find_spans(c['patient_name_re'], view_text)
            view_prox = _find_proximity_spans(umrn_spans, read_names, c['proximity_chars'])
            view_prox += _find_proximity_spans(broad_umrns, _paperclip_name_spans(view_text, None), _PAPERCLIP_PROXIMITY_CHARS)
            view_prox += _find_proximity_spans(umrn_spans, _paperclip_lower_label_spans(view_text), _PAPERCLIP_PROXIMITY_CHARS)
            view_prox += _labelled_umrn_after_name_spans(view_text, list(labelled))
            prox += _map_view_spans(view_prox, view, len(text))
        if prox:
            reasons.append(_PAPERCLIP_REASON)
            spans.extend(trim_medicines(text, prox))

    run_read = patient_check_enabled and may_hold_number and (normalized_tier == 'read' or (normalized_tier == 'store_send' and c['inherits_read_tier']))
    if run_read:
        # The views come first: web text can hold a number the raw text does not show.
        views, view_ids = read_views()
        umrn_spans = view_ids[0][0] + view_ids[0][1]
        found_ids = view_ids[:1] if c['known_only'] else view_ids
        if any(bare or labelled for bare, labelled in found_ids):
            if not c['require_both_in_read_tier']:
                reasons.append('read_umrn_and_name')
                for view, (bare, labelled) in zip(views, found_ids):
                    spans.extend(_map_view_spans(bare + labelled, view, len(text)))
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
                for view, (bare, labelled) in zip(views, view_ids):
                    view_text = view[0]
                    view_umrns = [sp for sp in bare if view_text[sp[0]].isupper()] + labelled
                    if not view_umrns:
                        continue
                    view_prox = _find_proximity_spans(view_umrns, _read_wide_name_spans(view_text), _PAPERCLIP_PROXIMITY_CHARS)
                    prox += _map_view_spans(view_prox, view, len(text))
                if prox:
                    reasons.append('read_umrn_and_name')
                    spans.extend(trim_medicines(text, prox))

    notices: list[str] = []
    if core_tier:
        for reason, found in find_core_spans(text).items():
            if reason in NOTICE_REASONS:
                notices.append(reason)
                # A Medicare number beside a likely person name identifies a patient, so it blocks like a UMRN beside a name.
                if reason == CORE_REASONS['medicare'] and patient_check_enabled:
                    names = _find_spans(c['patient_name_re'], text) + _read_wide_name_spans(text)
                    near = _find_proximity_spans(found, names, _PAPERCLIP_PROXIMITY_CHARS)
                    if near:
                        reasons.append(MEDICARE_NAME_REASON)
                        spans.extend(near)
                continue
            reasons.append(reason)
            spans.extend(found)

    if patient_check_enabled and legacy_store_send:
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
        'notices': list(dict.fromkeys(notices)),
        'spans': _without_doses(text, spans, c['known_only']) if need_spans else spans,
        's1a_calibrated': c['s1a_calibrated'],
        'degraded': bool(resolved_spec.get('degraded')),
    }


def check_patient_data(
    text: str,
    *,
    tier: str = 'store_send',
    spec: dict[str, Any] | None = None,
    source_path: str | None = None,
    switch_name: str | None = None,
    switch_state: tuple[bool, bool] | None = None,
) -> dict[str, Any]:
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    normalized_tier = _normalize_tier(tier)
    fixture = normalized_tier != 'paperclip_write' and _is_synthetic_fixture_path(source_path, resolved_spec)
    res = _evaluate_text('' if fixture else text, normalized_tier, resolved_spec, switch_name=switch_name, switch_state=switch_state,
                         need_spans=False)
    return {
        'blocked': res['blocked'],
        'tier': res['tier'],
        'reasons': res['reasons'],
        'notices': res.get('notices', []),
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
    switch_name: str | None = None,
    switch_state: tuple[bool, bool] | None = None,
) -> tuple[str, list[str]]:
    if not isinstance(text, str) or not text:
        return (text if isinstance(text, str) else '', [])
    res = _evaluate_text(text, tier, spec, switch_name=switch_name, switch_state=switch_state)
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


def _deep_leaf_text(value: Any, info: dict[str, bool] | None = None) -> str:
    """Everything under a too-deep value as plain text, walked with an explicit stack (twin of deepLeafText). Every leaf
    is read: a shallow object has no size cap, so a deep one gets none."""
    parts: list[str] = []
    size = 0
    stack = [value]
    seen_ids: set[int] = set()
    if info is not None:
        info['complete'] = True
    while stack:
        v = stack.pop()
        if v is None:
            continue
        leaf = v if isinstance(v, str) else _as_leaf_text(v)
        if leaf is not None:
            if leaf:
                parts.append(leaf)
                size += len(leaf)
            continue
        if not isinstance(v, (dict, list, tuple)) or id(v) in seen_ids:
            continue
        seen_ids.add(id(v))
        items = list(v.items()) if isinstance(v, dict) else [('', x) for x in v]
        for k, x in reversed(items):
            xl = x if isinstance(x, str) else _as_leaf_text(x)
            stack.append(f'{k}: {xl}' if k and xl is not None else x)
    return '\n'.join(parts)


def _collect_strings(
    value: Any,
    leaves: list[str],
    sibling_groups: list[list[str]],
    seen: set[int],
    depth: int = 0,
    key_path: list[str] | None = None,
) -> None:
    if value is None:
        return
    if depth > 64:
        # Josh, 30 Dec 2026: deep nesting alone never blocks. Read what lies deeper as one text leaf instead of stopping.
        deep_text = _deep_leaf_text(value)
        if deep_text:
            leaves.append(deep_text)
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
    switch_name: str | None = None,
    switch_state: tuple[bool, bool] | None = None,
) -> dict[str, Any]:
    normalized_tier = _normalize_tier(tier)
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    c = _compile_spec(resolved_spec)
    reasons: list[str] = []
    state = switch_state if switch_state is not None else _resolve_switch_state(switch_name)

    if isinstance(value, str) or (
        normalized_tier != 'paperclip_write' and _is_synthetic_fixture_path(source_path, resolved_spec)
    ):
        return check_patient_data(
            value if isinstance(value, str) else '', tier=normalized_tier, spec=resolved_spec, source_path=source_path,
            switch_name=switch_name, switch_state=state,
        )

    leaves: list[str] = []
    sibling_groups: list[list[str]] = []
    notices: list[str] = []
    _collect_strings(value, leaves, sibling_groups, set(), 0)

    def _add(res: dict[str, Any]) -> None:
        for r in res['reasons']:
            if r not in reasons:
                reasons.append(r)
        for r in res.get('notices', []):
            if r not in notices:
                notices.append(r)

    for leaf in leaves:
        _add(_evaluate_text(leaf, normalized_tier, resolved_spec, switch_state=state, need_spans=False))
    for group in sibling_groups:
        for chunk in _chunk_projection(group):
            _add(_evaluate_text(chunk, normalized_tier, resolved_spec, switch_state=state, need_spans=False))
    if len(leaves) > 1:
        for chunk in _chunk_projection(leaves):
            _add(_evaluate_text(chunk, normalized_tier, resolved_spec, switch_state=state, need_spans=False))

    return {
        'blocked': bool(reasons),
        'tier': normalized_tier,
        'reasons': reasons,
        'notices': notices,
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
    if isinstance(value, str):
        return fn(value, key)
    if _as_leaf_text(value) is not None and (_IDENTIFIER_KEY_RE.match(key or '') or _MEDICARE_FIELD_KEY_RE.fullmatch(key or '')):
        # A number that comes back unchanged keeps its own type.
        text = _as_leaf_text(value)
        out = fn(text, key)
        return value if out == text else out
    if depth > 64:
        # Too deep to rewrite field by field: unchanged when its text holds nothing to mask, otherwise replaced by its
        # masked text so the write still goes through (twin of mapStrings). A scan cut short by the cap is never handed
        # back as if it were the whole part: that part is masked whole.
        if not isinstance(value, (dict, list, tuple)):
            return value
        info: dict[str, bool] = {}
        deep_text = _deep_leaf_text(value, info)
        masked = fn(deep_text, key) if deep_text else deep_text
        if masked == deep_text:
            return value
        return masked if info.get('complete', True) else PATIENT_MASK
    if isinstance(value, (list, tuple)):
        return [_map_strings(v, fn, key, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _map_strings(v, fn, k if isinstance(k, str) else '', depth + 1) for k, v in value.items()}
    return value


def _patient_spans(text: str, tier: str, spec: dict[str, Any]) -> list[tuple[int, int]]:
    """What redact_patient_data would mask."""
    res = _evaluate_text(text, tier, spec)
    return res['spans'] if res['blocked'] else []


def _mask_identifiers(text: str, c: dict[str, Any], replacement: str, found: list[tuple[int, int]] | None = None) -> str:
    spans: list[tuple[int, int]] = []
    views = [(text, None, None)] if c['known_only'] else [(text, None, None), _web_text_view(text), _hidden_text_view(text)]
    for view in views:
        if view is None:
            continue
        bare, labelled = _identifier_spans(c, view, text)
        spans += _map_view_spans(bare + labelled, view, len(text))
    if not spans and not found:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in _merge_spans([*(found or []), *_without_doses(text, spans, c['known_only'])]):
        parts.append(text[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(text[cursor:])
    return ''.join(parts)


# Five or more digits in a number field, with the separators a person types; the second is the spelling known before.
_KEYED_NUMBER_RE = re.compile(r'\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2015\u2212./-]{0,3}\d){4,}')
_KEYED_NUMBER_KNOWN_RE = re.compile(r'\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]?\d){4,}')


def _mask_object_fields(value: Any, tier: str, spec: dict[str, Any], replacement: str, state: tuple[bool, bool], across_fields: bool = False) -> tuple[Any, bool, bool]:
    """(masked, blocked, across_fields). across_fields, in and out: numbers and name fields were masked in every field."""
    c = _compile_spec(spec)
    keyed_number = _KEYED_NUMBER_KNOWN_RE if c['known_only'] else _KEYED_NUMBER_RE
    out = _map_strings(value, lambda s, _k: redact_patient_data(s, tier=tier, spec=spec, replacement=replacement, switch_state=state)[0])
    blocked = check_object_patient_data(out, tier=tier, spec=spec, switch_state=state)['blocked']
    across = blocked or across_fields
    if across:
        def mask(s: str) -> str:
            if c['known_only']:
                return _mask_identifiers(s, c, replacement)
            # Numbers are looked for in the original text too: masking a name first can take the number's own letter with it.
            return _mask_medicare_in_text(
                _mask_identifiers(_mask_identifiers(s, c, replacement, _patient_spans(s, tier, spec)), c, replacement), replacement
            )

        # A field masked whole is judged on what it first held, not on what the first pass left of it. The known-only run
        # keeps the older judgement, so that it refuses exactly what was refused before.
        out = _map_strings(
            out if c['known_only'] else value,
            lambda s, k: replacement
            if (_IDENTIFIER_KEY_RE.match(k or '') and keyed_number.search(s)) or (_NAME_KEY_RE.match(k or '') and s.strip())
            or (not c['known_only'] and _MEDICARE_FIELD_KEY_RE.fullmatch(k or '') and _MEDICARE_FIELD_NUMBER_RE.search(s))
            else mask(s),
        )
        blocked = check_object_patient_data(out, tier=tier, spec=spec, switch_state=state)['blocked']
    return out, blocked, across


def _keep_hidden(now: Any, earlier: Any, replacement: str, depth: int = 0) -> Any:
    """A field that would show anything the earlier result hid is masked whole. Example: a umrn field hidden whole because
    of a long dose, which no longer looks like a number once that dose is masked."""
    if depth > 64:
        return now
    if isinstance(earlier, str):
        if not isinstance(now, str):
            return earlier
        left = iter(earlier.replace(replacement, ''))
        return now if all(char in left for char in now.replace(replacement, '')) else replacement
    if isinstance(now, dict):
        return {k: _keep_hidden(v, earlier[k], replacement, depth + 1) for k, v in now.items()}
    if isinstance(now, (list, tuple)):
        return type(now)(_keep_hidden(v, earlier[i], replacement, depth + 1) for i, v in enumerate(now))
    return now


def redact_object_patient_data(
    value: Any,
    *,
    tier: str = PATIENT_WRITE_TIER,
    spec: dict[str, Any] | None = None,
    replacement: str = PATIENT_MASK,
    switch_name: str | None = None,
    switch_state: tuple[bool, bool] | None = None,
) -> dict[str, Any]:
    """Mask patient details in a tool input: {'value', 'changed', 'blocked', 'reasons'} (see the JS twin)."""
    state = switch_state if switch_state is not None else _resolve_switch_state(switch_name)
    first = check_object_patient_data(value, tier=tier, spec=spec, switch_state=state)
    if not first['blocked']:
        return {'value': value, 'changed': False, 'blocked': False, 'reasons': []}
    # Only a UMRN/MRN next to a name is masked; a secret, card, bank or ID number is refused (19 Dec 2026 core filter).
    if has_core_non_patient_reason(first['reasons']):
        return {'value': value, 'changed': False, 'blocked': True, 'reasons': first['reasons']}
    resolved_spec = spec if _is_valid_patient_spec(spec) else load_patient_spec()
    # Reading more spellings must never leave a field visible, or let a call through, that was masked or refused before.
    earlier, blocked, across = _mask_object_fields(value, tier, {**resolved_spec, _KNOWN_ONLY: True}, replacement, state)
    if not blocked:
        out, blocked, _across = _mask_object_fields(value, tier, resolved_spec, replacement, state, across)
        out = _keep_hidden(out, earlier, replacement)
    return {'value': value if blocked else out, 'changed': not blocked, 'blocked': blocked, 'reasons': first['reasons']}
