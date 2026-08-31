"""Fail-closed orchestration for externally supplied quality reviews.

This module does not call an AI model and does not prove that reviewer metadata
is authentic.  It validates a narrow, closed-ended survey bundle, creates a
deterministic AI1 request, verifies two independently structured review
artifacts, and compiles only the five fixed signal columns consumed by
``conclusion_survival.py``.

The caller remains responsible for obtaining the review artifacts and for
authenticating their provenance outside this prototype.  Missing, duplicated,
or internally inconsistent provenance is rejected here.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


CONTRACT_VERSION = "0.2.2"
ORCHESTRATOR_VERSION = "0.2.2"
MAX_ROWS = 2_000
MAX_COLUMNS = 200
MAX_CLAIMS = 10
MAX_CATEGORY_VALUES = 50
MAX_CATEGORY_VALUE_CHARS = 120
MAX_CELL_CHARS = 240
MAX_RESPONSES_BYTES = 10 * 1024 * 1024
MAX_CODEBOOK_BYTES = 1024 * 1024
MAX_CLAIMS_BYTES = 256 * 1024
MAX_REVIEW_BYTES = 2 * 1024 * 1024

INPUT_HASH_KEYS = {"responses_sha256", "codebook_sha256", "claims_sha256"}
CODEBOOK_FIELDS = {
    "column",
    "label",
    "data_type",
    "allowed_values",
    "reverse_keyed",
    "quality_role",
    "expected_answer",
    "unit",
}
QUALITY_ROLES = {"none", "attention", "duration", "straightline", "logic", "duplicate"}
ALLOWED_DOMAINS = {
    "brand_research",
    "customer_experience",
    "pricing_research",
    "product_research",
    "ux_research",
}
ALLOWED_CLAIM_TYPES = {"category_share_above", "rate_at_least_above", "mean_above"}

FIXED_SIGNAL_ORDER = (
    "attention_pass",
    "duration_seconds",
    "straightline_ratio",
    "logic_consistent",
    "duplicate_cluster_size",
)
RESERVED_SOURCE_COLUMNS = {
    "response_id",
    "quality_risk_score",
    "quality_risk_reasons",
}
FIXED_SIGNALS: dict[str, dict[str, Any]] = {
    "attention_pass": {
        "kind": "attention",
        "output_type": "boolean",
        "operator": "equals",
        "risk_direction": "fail_increases_risk",
        "risk_increment": 0.35,
    },
    "duration_seconds": {
        "kind": "duration",
        "output_type": "number",
        "operator": "identity",
        "risk_direction": "lower_increases_risk",
        "risk_increment": 0.25,
    },
    "straightline_ratio": {
        "kind": "straightline",
        "output_type": "number",
        "operator": "identity",
        "risk_direction": "higher_increases_risk",
        "risk_increment": 0.15,
    },
    "logic_consistent": {
        "kind": "logic",
        "output_type": "boolean",
        "operator": "equals",
        "risk_direction": "fail_increases_risk",
        "risk_increment": 0.20,
    },
    "duplicate_cluster_size": {
        "kind": "duplicate",
        "output_type": "integer",
        "operator": "identity",
        "risk_direction": "higher_increases_risk",
        "risk_increment": 0.25,
    },
}

REVIEW_TESTS = {
    "source_column_exists",
    "formula_matches_codebook_role",
    "all_values_in_declared_domain",
    "complete_row_coverage",
}

DIRECT_IDENTIFIER_HEADER_TOKENS = {
    "account",
    "address",
    "birth",
    "customer_id",
    "device_id",
    "dob",
    "email",
    "first_name",
    "full_name",
    "geo",
    "ip",
    "ip_address",
    "last_name",
    "latitude",
    "license",
    "longitude",
    "mac",
    "name",
    "panel_id",
    "participant_id",
    "passport",
    "password",
    "phone",
    "postal",
    "postcode",
    "respondent_id",
    "session",
    "session_id",
    "secret",
    "ssn",
    "street",
    "token",
    "uid",
    "user",
    "user_id",
    "uuid",
    "username",
    "worker_id",
    "zipcode",
}
SENSITIVE_TERMS = (
    r"\bmedical\b",
    r"\bmental health\b",
    r"\bpatient\b",
    r"\bdiagnos(?:is|ed|tic)\b",
    r"\bmedication\b",
    r"\bdisabilit(?:y|ies)\b",
    r"\bage\b",
    r"\brace\b",
    r"\bethnicity\b",
    r"\bancestry\b",
    r"\breligion\b",
    r"\bnationality\b",
    r"\bimmigration\b",
    r"\bsex\b",
    r"\bgender\b",
    r"\bsexual orientation\b",
    r"\bmarital status\b",
    r"\bveteran status\b",
    r"\bpregnan(?:t|cy)\b",
    r"\bgenetic\b",
    r"\bbiometric\b",
    r"\bpolitic(?:al|s)\b",
    r"\bvot(?:e|er|ing)\b",
    r"\belection\b",
    r"\bemploy(?:ee|ment)\b",
    r"\bhiring\b",
    r"\bworker evaluation\b",
    r"\bcredit\b",
    r"\blending\b",
    r"\bloan\b",
    r"\binsurance\b",
    r"\blegal claim\b",
    r"\blawsuit\b",
    r"\bhousing\b",
    r"\badmission(?:s)?\b",
    r"\bpublic benefits?\b",
    r"\bprotected class\b",
)
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\d)")
SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
IP_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
UUID_RE = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])")
ULID_RE = re.compile(r"(?i)(?<![0-9A-HJKMNP-TV-Z])[0-9A-HJKMNP-TV-Z]{26}(?![0-9A-HJKMNP-TV-Z])")
SOURCE_ID_RE = re.compile(
    r"(?i)^(?:sess(?:ion)?|sid|uid|user|acct|account|panel|worker|participant|respondent|device|customer)[_:-][A-Za-z0-9_-]{6,}$"
)
SPREADSHEET_FORMULA_RE = re.compile(r"^\s*[=+\-@]")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
CREDENTIAL_RE = re.compile(r"(?i)\b(?:api[_ -]?key|access[_ -]?token|password|secret)\s*[:=]\s*\S+")
OPAQUE_RESPONSE_ID_RE = re.compile(r"^r_[0-9a-f]{16,64}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{3,160}$")
SOURCE_COLUMN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
# Category values are intentionally nonsemantic. Accept only a single
# uppercase code, a short integer code, or a generated ``c_`` plus lowercase
# hexadecimal code. This rejects human-readable names and addresses that can
# otherwise look syntactically like machine identifiers. It remains a bounded
# screen, not proof that the caller deidentified the source.
CATEGORY_TOKEN_RE = re.compile(r"^(?:[A-Z]|[0-9]{1,4}|c_[0-9a-f]{8,32})$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class OrchestrationError(ValueError):
    """A safe reason-coded rejection; messages never include matched cell data."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = reason_code
        suffix = f": {detail}" if detail else ""
        super().__init__(reason_code + suffix)


@dataclass(frozen=True)
class Bundle:
    response_rows: tuple[dict[str, Any], ...]
    codebook: tuple[dict[str, Any], ...]
    claims: tuple[dict[str, Any], ...]
    source_input_bytes: dict[str, bytes]
    source_input_names: dict[str, str]
    source_input_hashes: dict[str, str]
    input_hashes: dict[str, str]
    normalized_bundle_sha256: str
    full_normalized_bundle_sha256: str
    row_identity: dict[str, Any]
    role_sources: dict[str, str]
    claim_columns: tuple[str, ...]
    request: dict[str, Any]


MODULE_SOURCE_SHA256_AT_IMPORT = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def bytes_sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _reject(code: str, detail: str = "") -> None:
    raise OrchestrationError(code, detail)


def _strict_keys(
    value: Any,
    required: set[str],
    context: str,
    optional: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        _reject("SCHEMA_TYPE", f"{context} must be an object")
    optional = optional or set()
    keys = set(value)
    missing = sorted(required - keys)
    extra = sorted(keys - required - optional)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing=" + ",".join(missing))
        if extra:
            details.append("unsupported=" + ",".join(extra))
        _reject("SCHEMA_FIELDS", f"{context} {'; '.join(details)}")
    return value


def _require_token(value: Any, context: str) -> str:
    if not isinstance(value, str) or not SAFE_TOKEN_RE.fullmatch(value):
        _reject("SCHEMA_VALUE", f"{context} must be a stable nonblank token")
    return value


def _require_sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or not HEX_SHA256_RE.fullmatch(value):
        _reject("SCHEMA_VALUE", f"{context} must be a lowercase SHA-256 digest")
    return value


def _require_bool(value: Any, context: str, expected: bool | None = None) -> bool:
    if type(value) is not bool:
        _reject("SCHEMA_TYPE", f"{context} must be boolean")
    if expected is not None and value is not expected:
        _reject("ATTESTATION_FAILED", context)
    return value


def _require_string_list(value: Any, context: str, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        _reject("SCHEMA_TYPE", f"{context} must be a list of nonblank strings")
    if nonempty and not value:
        _reject("EVIDENCE_MISSING", context)
    return value


def _header_tokens(header: str) -> set[str]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", header)
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")
    tokens = {part for part in normalized.split("_") if part}
    tokens.add(normalized)
    return tokens


def _has_direct_identifier(text: str) -> bool:
    return bool(
        EMAIL_RE.search(text)
        or PHONE_RE.search(text)
        or SSN_RE.search(text)
        or IP_RE.search(text)
        or UUID_RE.search(text)
        or ULID_RE.search(text)
        or SOURCE_ID_RE.fullmatch(text.strip())
        or PRIVATE_KEY_RE.search(text)
        or CREDENTIAL_RE.search(text)
    )


def _has_sensitive_scope(text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in SENSITIVE_TERMS)


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def _scan_structured_content(value: Any, context: str, sensitive: bool = True) -> None:
    for text in _walk_strings(value):
        # Contract-bound hashes and already validated opaque response IDs are
        # machine identifiers, not source personal identifiers. Avoid phone-
        # pattern false positives inside long hexadecimal strings.
        if HEX_SHA256_RE.fullmatch(text) or OPAQUE_RESPONSE_ID_RE.fullmatch(text):
            continue
        if _has_direct_identifier(text):
            _reject("PII_CONTENT", context)
        if sensitive and _has_sensitive_scope(text):
            _reject("SENSITIVE_SCOPE", context)


def _read_input_bytes(path: Path, context: str, max_bytes: int | None = None) -> bytes:
    try:
        if max_bytes is not None and path.stat().st_size > max_bytes:
            _reject("INPUT_SIZE", f"{context} exceeds {max_bytes} bytes")
        payload = path.read_bytes()
    except OSError as exc:
        _reject("INPUT_PARSE", f"{context} cannot be read ({type(exc).__name__})")
    if max_bytes is not None and len(payload) > max_bytes:
        _reject("INPUT_SIZE", f"{context} exceeds {max_bytes} bytes")
    return payload


def _load_json(path: Path, context: str, source_bytes: bytes | None = None) -> Any:
    try:
        payload = source_bytes if source_bytes is not None else path.read_bytes()
        return json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        _reject("INPUT_PARSE", f"{context} is not valid UTF-8 JSON ({type(exc).__name__})")


def _parse_csv_codebook(path: Path, source_bytes: bytes | None = None) -> list[dict[str, Any]]:
    try:
        payload = source_bytes if source_bytes is not None else path.read_bytes()
        with io.StringIO(payload.decode("utf-8-sig"), newline="") as handle:
            reader = csv.DictReader(handle)
            if set(reader.fieldnames or []) != CODEBOOK_FIELDS or len(reader.fieldnames or []) != len(CODEBOOK_FIELDS):
                _reject("SCHEMA_FIELDS", "codebook.csv header")
            parsed: list[dict[str, Any]] = []
            for index, row in enumerate(reader, start=2):
                item = dict(row)
                try:
                    item["allowed_values"] = json.loads(item["allowed_values"])
                    item["reverse_keyed"] = json.loads(item["reverse_keyed"].lower())
                    item["expected_answer"] = json.loads(item["expected_answer"])
                    item["unit"] = item["unit"].strip() or None
                except (json.JSONDecodeError, AttributeError) as exc:
                    _reject("INPUT_PARSE", f"codebook.csv row {index} contains invalid JSON fields ({type(exc).__name__})")
                parsed.append(item)
            return parsed
    except (OSError, UnicodeError, csv.Error) as exc:
        _reject("INPUT_PARSE", f"codebook.csv cannot be parsed ({type(exc).__name__})")


def _load_codebook(path: Path, source_bytes: bytes | None = None) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".json":
        payload = _load_json(path, "codebook", source_bytes)
        if not isinstance(payload, list):
            _reject("SCHEMA_TYPE", "codebook JSON must be a list")
        return payload
    if path.suffix.lower() == ".csv":
        return _parse_csv_codebook(path, source_bytes)
    _reject("INPUT_FORMAT", "codebook must end in .json or .csv")


def _load_responses(path: Path, source_bytes: bytes | None = None) -> tuple[list[str], list[dict[str, str]]]:
    try:
        payload = source_bytes if source_bytes is not None else path.read_bytes()
        with io.StringIO(payload.decode("utf-8-sig"), newline="") as handle:
            reader = csv.DictReader(handle)
            headers = reader.fieldnames or []
            if not headers or any(not header.strip() for header in headers):
                _reject("RESPONSE_SCHEMA", "responses.csv needs nonblank headers")
            if len(headers) != len(set(headers)):
                _reject("RESPONSE_SCHEMA", "responses.csv contains duplicate headers")
            if len(headers) > MAX_COLUMNS:
                _reject("RESPONSE_SCHEMA", f"responses.csv exceeds {MAX_COLUMNS} columns")
            rows = list(reader)
    except (OSError, UnicodeError, csv.Error) as exc:
        _reject("INPUT_PARSE", f"responses.csv cannot be parsed ({type(exc).__name__})")
    if not rows:
        _reject("RESPONSE_COUNT", "responses.csv has no rows")
    if len(rows) > MAX_ROWS:
        _reject("RESPONSE_COUNT", f"responses.csv exceeds {MAX_ROWS} rows")
    if any(None in row for row in rows):
        _reject("RESPONSE_SCHEMA", "responses.csv has cells beyond its header")
    if any(len(str(value or "")) > MAX_CELL_CHARS for row in rows for value in row.values()):
        _reject("VALUE_LENGTH", f"responses.csv cells may not exceed {MAX_CELL_CHARS} characters")
    return headers, rows


def _finite_number(value: Any, context: str) -> float:
    if type(value) is bool:
        _reject("SCHEMA_TYPE", f"{context} must be numeric")
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        _reject("SCHEMA_TYPE", f"{context} must be numeric")
    if not math.isfinite(parsed):
        _reject("SCHEMA_VALUE", f"{context} must be finite")
    return parsed


def _validate_codebook(entries: Sequence[Any], response_headers: Sequence[str]) -> tuple[list[dict[str, Any]], dict[str, str]]:
    if not entries:
        _reject("CODEBOOK_EMPTY")
    validated: list[dict[str, Any]] = []
    seen: set[str] = set()
    role_sources: dict[str, str] = {}
    for index, raw in enumerate(entries):
        entry = _strict_keys(raw, CODEBOOK_FIELDS, f"codebook[{index}]")
        column = entry["column"]
        if not isinstance(column, str) or not SOURCE_COLUMN_RE.fullmatch(column):
            _reject("CODEBOOK_COLUMN", f"codebook[{index}].column")
        if column.strip().lower() in RESERVED_SOURCE_COLUMNS:
            _reject("RESERVED_COLUMN", f"codebook column {column}")
        if column in seen:
            _reject("CODEBOOK_COLUMN", f"duplicate column {column}")
        seen.add(column)
        if _header_tokens(column) & DIRECT_IDENTIFIER_HEADER_TOKENS:
            _reject("PII_HEADER", f"codebook column {column}")
        label = entry["label"]
        if not isinstance(label, str) or not label.strip() or len(label) > 240:
            _reject("CODEBOOK_LABEL", f"codebook column {column}")
        data_type = entry["data_type"]
        if data_type not in {"boolean", "category", "integer", "number"}:
            _reject("CODEBOOK_TYPE", f"codebook column {column}")
        _require_bool(entry["reverse_keyed"], f"codebook[{index}].reverse_keyed")
        role = entry["quality_role"]
        if role not in QUALITY_ROLES:
            _reject("CODEBOOK_ROLE", f"codebook column {column}")
        canonical_signal = column.strip().lower()
        if canonical_signal in FIXED_SIGNAL_ORDER and role != FIXED_SIGNALS[canonical_signal]["kind"]:
            _reject("RESERVED_COLUMN", f"canonical signal column {column} has incompatible role {role}")
        if role != "none":
            if role in role_sources:
                _reject("CODEBOOK_ROLE", f"quality role {role} must map to exactly one column")
            role_sources[role] = column
            if entry["reverse_keyed"]:
                _reject("CODEBOOK_ROLE", f"reverse-keyed quality source {column} is unsupported")

        unit = entry["unit"]
        if role == "duration":
            if unit != "seconds":
                _reject("CODEBOOK_UNIT", f"duration column {column} must declare unit seconds")
        elif unit is not None:
            _reject("CODEBOOK_UNIT", f"unit is unsupported for non-duration column {column}")

        allowed = entry["allowed_values"]
        if data_type == "category":
            if not isinstance(allowed, list) or not allowed or any(not isinstance(item, str) or not item for item in allowed):
                _reject("CODEBOOK_DOMAIN", f"category column {column} needs nonblank string allowed_values")
            if len(allowed) > MAX_CATEGORY_VALUES:
                _reject("CODEBOOK_DOMAIN", f"category column {column} exceeds {MAX_CATEGORY_VALUES} allowed values")
            if any(len(item) > MAX_CATEGORY_VALUE_CHARS for item in allowed):
                _reject("CODEBOOK_DOMAIN", f"category values for {column} exceed {MAX_CATEGORY_VALUE_CHARS} characters")
            if any(not CATEGORY_TOKEN_RE.fullmatch(item) for item in allowed):
                _reject(
                    "CODEBOOK_DOMAIN",
                    f"category values for {column} must be opaque codes: A-Z, 0-9999, or c_ plus 8-32 lowercase hex",
                )
            if any(SPREADSHEET_FORMULA_RE.match(item) for item in allowed):
                _reject("SPREADSHEET_FORMULA", f"category values for {column} contain a formula-like prefix")
            if len(allowed) != len(set(allowed)):
                _reject("CODEBOOK_DOMAIN", f"category column {column} contains duplicate allowed_values")
        elif data_type == "boolean":
            if not isinstance(allowed, list) or len(allowed) != 2 or set(allowed) != {False, True}:
                _reject("CODEBOOK_DOMAIN", f"boolean column {column} must allow [false, true]")
        else:
            bounds = _strict_keys(allowed, {"min", "max"}, f"codebook[{index}].allowed_values")
            low = _finite_number(bounds["min"], f"{column}.min")
            high = _finite_number(bounds["max"], f"{column}.max")
            if low > high:
                _reject("CODEBOOK_DOMAIN", f"numeric bounds are reversed for {column}")
            if data_type == "integer" and (not low.is_integer() or not high.is_integer()):
                _reject("CODEBOOK_DOMAIN", f"integer bounds must be integers for {column}")

        expected = entry["expected_answer"]
        if role in {"attention", "logic"}:
            if expected is None:
                _reject("CODEBOOK_EXPECTED", f"quality role {role} requires expected_answer")
        elif expected is not None:
            _reject("CODEBOOK_EXPECTED", f"expected_answer is unsupported for role {role}")

        if role == "duration":
            if data_type not in {"integer", "number"}:
                _reject("CODEBOOK_ROLE", "duration must be numeric")
            if float(allowed["min"]) < 0:
                _reject("CODEBOOK_DOMAIN", "duration in seconds cannot be negative")
        if role == "straightline":
            if data_type not in {"integer", "number"}:
                _reject("CODEBOOK_ROLE", "straightline must be numeric")
            if float(allowed["min"]) != 0 or float(allowed["max"]) != 1:
                _reject("CODEBOOK_DOMAIN", "straightline ratio must use the exact 0 through 1 scale")
        if role == "duplicate":
            if data_type != "integer":
                _reject("CODEBOOK_ROLE", "duplicate cluster size must be integer")
            if float(allowed["min"]) < 1:
                _reject("CODEBOOK_DOMAIN", "duplicate cluster size cannot be less than 1")

        validated.append(dict(entry))

    expected_columns = set(response_headers) - {"response_id"}
    if seen != expected_columns:
        missing = sorted(expected_columns - seen)
        extra = sorted(seen - expected_columns)
        _reject("CODEBOOK_COVERAGE", f"missing={','.join(missing)}; extra={','.join(extra)}")
    required_roles = QUALITY_ROLES - {"none"}
    if set(role_sources) != required_roles:
        _reject("CODEBOOK_ROLE", "exactly one source is required for each fixed quality role")
    return validated, role_sources


def _normalize_value(raw: Any, entry: Mapping[str, Any], context: str) -> Any:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        _reject("MISSING_VALUE", context)
    data_type = entry["data_type"]
    if data_type == "category":
        value = str(raw)
        if value not in entry["allowed_values"]:
            _reject("VALUE_DOMAIN", context)
        return value
    if data_type == "boolean":
        if type(raw) is bool:
            return raw
        lowered = str(raw).strip().lower()
        if lowered in {"true", "1"}:
            return True
        if lowered in {"false", "0"}:
            return False
        _reject("VALUE_DOMAIN", context)
    if data_type == "integer":
        text = str(raw).strip()
        if not re.fullmatch(r"[+-]?\d+", text):
            _reject("VALUE_DOMAIN", context)
        value: int | float = int(text)
    else:
        value = _finite_number(raw, context)
    low = float(entry["allowed_values"]["min"])
    high = float(entry["allowed_values"]["max"])
    if float(value) < low or float(value) > high:
        _reject("VALUE_DOMAIN", context)
    return value


def _normalize_expected(entry: Mapping[str, Any]) -> Any:
    expected = entry["expected_answer"]
    if expected is None:
        return None
    return _normalize_value(expected, entry, f"codebook expected_answer for {entry['column']}")


def _validate_claims(claims: Any, by_column: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(claims, list) or not claims:
        _reject("CLAIMS_EMPTY")
    if len(claims) > MAX_CLAIMS:
        _reject("CLAIMS_COUNT", f"pilot supports at most {MAX_CLAIMS} claims")
    validated: list[dict[str, Any]] = []
    ids: set[str] = set()
    for index, raw in enumerate(claims):
        if not isinstance(raw, dict):
            _reject("SCHEMA_TYPE", f"claims[{index}] must be an object")
        claim_type = raw.get("type")
        if claim_type not in ALLOWED_CLAIM_TYPES:
            _reject("CLAIM_TYPE", f"claims[{index}]")
        required = {"id", "label", "domain", "type", "column", "threshold"}
        if claim_type == "category_share_above":
            required.add("category")
        elif claim_type == "rate_at_least_above":
            required.add("comparison_value")
        claim = _strict_keys(raw, required, f"claims[{index}]")
        claim_id = _require_token(claim["id"], f"claims[{index}].id")
        if claim_id in ids:
            _reject("CLAIM_ID", f"duplicate claim id {claim_id}")
        ids.add(claim_id)
        if not isinstance(claim["label"], str) or not claim["label"].strip() or len(claim["label"]) > 240:
            _reject("CLAIM_LABEL", f"claims[{index}]")
        if claim["domain"] not in ALLOWED_DOMAINS:
            _reject("CLAIM_DOMAIN", f"claims[{index}]")
        column = claim["column"]
        if column not in by_column:
            _reject("CLAIM_COLUMN", f"claims[{index}]")
        if by_column[column]["quality_role"] != "none":
            _reject("CLAIM_LEAKAGE", f"claim column {column} cannot be a quality source")
        if by_column[column]["reverse_keyed"]:
            _reject("CLAIM_TRANSFORM_UNSUPPORTED", f"reverse-keyed claim column {column}")
        threshold = _finite_number(claim["threshold"], f"claims[{index}].threshold")
        if claim_type in {"category_share_above", "rate_at_least_above"} and not 0 <= threshold <= 1:
            _reject("CLAIM_THRESHOLD", f"claims[{index}]")
        if claim_type == "category_share_above":
            if by_column[column]["data_type"] != "category" or claim["category"] not in by_column[column]["allowed_values"]:
                _reject("CLAIM_CATEGORY", f"claims[{index}]")
        elif claim_type == "rate_at_least_above":
            if by_column[column]["data_type"] not in {"integer", "number"}:
                _reject("CLAIM_COMPARISON", f"claims[{index}]")
            cutoff = _finite_number(claim["comparison_value"], f"claims[{index}].comparison_value")
            bounds = by_column[column]["allowed_values"]
            if cutoff < float(bounds["min"]) or cutoff > float(bounds["max"]):
                _reject("CLAIM_COMPARISON", f"claims[{index}]")
        elif by_column[column]["data_type"] not in {"integer", "number"}:
            _reject("CLAIM_COLUMN", f"mean claim requires numeric column at claims[{index}]")
        validated.append(dict(claim))
    return validated


def _validate_hash_map(value: Any, expected: Mapping[str, str], context: str) -> None:
    mapping = _strict_keys(value, INPUT_HASH_KEYS, context)
    for key in sorted(INPUT_HASH_KEYS):
        _require_sha256(mapping[key], f"{context}.{key}")
        if mapping[key] != expected[key]:
            _reject("HASH_MISMATCH", f"{context}.{key}")


def load_bundle(responses_path: Path, codebook_path: Path, claims_path: Path) -> Bundle:
    for path, label in (
        (responses_path, "responses"),
        (codebook_path, "codebook"),
        (claims_path, "claims"),
    ):
        if not path.is_file():
            _reject("INPUT_MISSING", label)

    # Snapshot every source exactly once. Parsing, hashing, review binding, and
    # eventual audit copies all derive from these same immutable byte strings.
    source_input_bytes = {
        "responses": _read_input_bytes(responses_path, "responses", MAX_RESPONSES_BYTES),
        "codebook": _read_input_bytes(codebook_path, "codebook", MAX_CODEBOOK_BYTES),
        "claims": _read_input_bytes(claims_path, "claims", MAX_CLAIMS_BYTES),
    }
    source_input_names = {
        "responses": "source_responses.csv",
        "codebook": "source_codebook" + codebook_path.suffix.lower(),
        "claims": "source_claims.json",
    }
    source_input_hashes = {
        "responses_sha256": bytes_sha256(source_input_bytes["responses"]),
        "codebook_sha256": bytes_sha256(source_input_bytes["codebook"]),
        "claims_sha256": bytes_sha256(source_input_bytes["claims"]),
    }

    headers, raw_rows = _load_responses(responses_path, source_input_bytes["responses"])
    if headers[0] != "response_id" or "response_id" not in headers:
        _reject("RESPONSE_SCHEMA", "response_id must be the first column")
    for header in headers[1:]:
        if header.strip().lower() in RESERVED_SOURCE_COLUMNS:
            _reject("RESERVED_COLUMN", f"responses.csv column {header}")
        if _header_tokens(header) & DIRECT_IDENTIFIER_HEADER_TOKENS:
            _reject("PII_HEADER", f"responses.csv column {header}")
    for row in raw_rows:
        for column, value in row.items():
            if _has_direct_identifier(str(value or "")):
                _reject("PII_CONTENT", f"responses.csv column {column}")
            if _has_sensitive_scope(str(value or "")):
                _reject("SENSITIVE_SCOPE", f"responses.csv column {column}")

    raw_codebook = _load_codebook(codebook_path, source_input_bytes["codebook"])
    raw_claims = _load_json(claims_path, "claims", source_input_bytes["claims"])
    _scan_structured_content(raw_codebook, "codebook")
    _scan_structured_content(raw_claims, "claims")
    codebook, role_sources = _validate_codebook(raw_codebook, headers)
    by_column = {entry["column"]: entry for entry in codebook}
    claims = _validate_claims(raw_claims, by_column)

    normalized_rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row_index, raw in enumerate(raw_rows, start=2):
        response_id = str(raw.get("response_id", "")).strip()
        if not OPAQUE_RESPONSE_ID_RE.fullmatch(response_id):
            _reject("RESPONSE_ID", f"responses.csv row {row_index} needs an opaque r_ plus 16-64 lowercase hex ID")
        if response_id in seen_ids:
            _reject("RESPONSE_ID", f"responses.csv row {row_index} duplicates response_id")
        seen_ids.add(response_id)
        row: dict[str, Any] = {"response_id": response_id}
        for column in headers[1:]:
            row[column] = _normalize_value(raw[column], by_column[column], f"responses.csv row {row_index} column {column}")
        normalized_rows.append(row)

    for entry in codebook:
        _normalize_expected(entry)

    for entry in codebook:
        if entry["data_type"] != "category":
            continue
        observed = {row[entry["column"]] for row in normalized_rows}
        if len(observed) >= 20 and len(observed) / len(normalized_rows) >= 0.80:
            _reject("LIKELY_IDENTIFIER", f"category column {entry['column']} is near-unique")

    claim_columns = tuple(dict.fromkeys(str(claim["column"]) for claim in claims))
    if {column.lower() for column in claim_columns} & (RESERVED_SOURCE_COLUMNS | set(FIXED_SIGNAL_ORDER)):
        _reject("RESERVED_COLUMN", "a claim column collides with a derived output")

    normalized_payload = {
        "responses": normalized_rows,
        "codebook": codebook,
        "claims": claims,
    }
    full_normalized_bundle_sha256 = canonical_sha256(normalized_payload)
    role_entry = {entry["quality_role"]: entry for entry in codebook if entry["quality_role"] != "none"}
    quality_columns = [role_sources[FIXED_SIGNALS[signal_id]["kind"]] for signal_id in FIXED_SIGNAL_ORDER]
    quality_rows = [
        {"response_id": row["response_id"], **{column: row[column] for column in quality_columns}}
        for row in normalized_rows
    ]
    quality_codebook = [
        {
            key: role_entry[FIXED_SIGNALS[item]["kind"]][key]
            for key in (
                "column",
                "data_type",
                "allowed_values",
                "reverse_keyed",
                "quality_role",
                "expected_answer",
                "unit",
            )
        }
        for item in FIXED_SIGNAL_ORDER
    ]
    review_projection = {
        "quality_rows": quality_rows,
        "quality_codebook": quality_codebook,
        "claim_source_columns": list(claim_columns),
    }
    # Reviewer-facing hashes cover only information already disclosed in the
    # sealed request. They cannot act as an oracle over withheld outcomes,
    # claim labels, categories, or thresholds.
    input_hashes = {
        "responses_sha256": canonical_sha256(quality_rows),
        "codebook_sha256": canonical_sha256(quality_codebook),
        "claims_sha256": canonical_sha256(list(claim_columns)),
    }
    normalized_bundle_sha256 = canonical_sha256(review_projection)
    row_hashes = [
        {"response_id": row["response_id"], "quality_row_sha256": canonical_sha256(row)}
        for row in quality_rows
    ]
    row_identity = {
        "response_count": len(quality_rows),
        "response_ids_sha256": canonical_sha256([row["response_id"] for row in quality_rows]),
        "quality_rows_sha256": canonical_sha256(quality_rows),
        "quality_row_hashes": row_hashes,
    }
    required_signals = []
    for signal_id in FIXED_SIGNAL_ORDER:
        fixed = FIXED_SIGNALS[signal_id]
        entry = role_entry[fixed["kind"]]
        required_signals.append(
            {
                "signal_id": signal_id,
                "kind": fixed["kind"],
                "source_column": entry["column"],
                "output_type": fixed["output_type"],
                "operator": fixed["operator"],
                "formula_value": _normalize_expected(entry) if fixed["operator"] == "equals" else None,
                "unit": entry["unit"],
                "fixed_risk_increment": fixed["risk_increment"],
            }
        )
    request_seed = {
        "input_hashes": input_hashes,
        "normalized_bundle_sha256": normalized_bundle_sha256,
        "row_identity_sha256": canonical_sha256(row_identity),
    }
    request = {
        "contract_version": CONTRACT_VERSION,
        "request_type": "quality_signal_proposal",
        "request_id": "req_" + canonical_sha256(request_seed),
        "input_hashes": input_hashes,
        "normalized_bundle_sha256": normalized_bundle_sha256,
        "row_identity": row_identity,
        "quality_codebook": quality_codebook,
        "quality_rows": quality_rows,
        "claim_source_columns": list(claim_columns),
        "required_signals": required_signals,
        "review_constraints": {
            "claim_values_and_thresholds_disclosed": False,
            "free_form_code_allowed": False,
            "unknown_signals_allowed": False,
            "human_or_ai_identity_inference_allowed": False,
            "protected_trait_or_proxy_use_allowed": False,
        },
        "execution_boundary": {
            "live_model_invoked": False,
            "purpose": "External reviewer request artifact only",
            "provenance_authenticity_verified_by_this_module": False,
        },
    }
    return Bundle(
        response_rows=tuple(normalized_rows),
        codebook=tuple(codebook),
        claims=tuple(claims),
        source_input_bytes=source_input_bytes,
        source_input_names=source_input_names,
        source_input_hashes=source_input_hashes,
        input_hashes=input_hashes,
        normalized_bundle_sha256=normalized_bundle_sha256,
        full_normalized_bundle_sha256=full_normalized_bundle_sha256,
        row_identity=row_identity,
        role_sources=role_sources,
        claim_columns=claim_columns,
        request=request,
    )


def write_ai1_request(
    responses_path: Path,
    codebook_path: Path,
    claims_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    bundle = load_bundle(responses_path, codebook_path, claims_path)
    if output_path.exists():
        _reject("OUTPUT_EXISTS", output_path.name)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(bundle.request, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return bundle.request


def _validate_reviewer(value: Any, expected_role: str, context: str) -> dict[str, Any]:
    reviewer = _strict_keys(
        value,
        {"reviewer_id", "provider", "model", "execution_id", "provenance_sha256", "role"},
        context,
    )
    for key in ("reviewer_id", "provider", "model", "execution_id"):
        _require_token(reviewer[key], f"{context}.{key}")
    _require_sha256(reviewer["provenance_sha256"], f"{context}.provenance_sha256")
    if reviewer["role"] != expected_role:
        _reject("REVIEWER_ROLE", context)
    return reviewer


def _expected_formula(signal_id: str, by_role: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    fixed = FIXED_SIGNALS[signal_id]
    entry = by_role[fixed["kind"]]
    return {
        "operator": fixed["operator"],
        "value": _normalize_expected(entry) if fixed["operator"] == "equals" else None,
    }


def _validate_signal_shape(
    signal: Any,
    bundle: Bundle,
    by_role: Mapping[str, Mapping[str, Any]],
    context: str,
) -> str:
    required = {
        "signal_id",
        "kind",
        "source_columns",
        "output_type",
        "deterministic_formula",
        "risk_direction",
        "proposed_risk_increment",
        "missing_policy",
        "claim_independent",
        "instrument_basis",
        "evidence_basis",
        "coverage_rows",
        "coverage_rate",
        "false_positive_risks",
        "protected_trait_or_proxy_risks",
        "assumptions",
        "executable",
    }
    signal = _strict_keys(signal, required, context)
    signal_id = signal["signal_id"]
    if signal_id not in FIXED_SIGNALS:
        _reject("UNSUPPORTED_SIGNAL", context)
    fixed = FIXED_SIGNALS[signal_id]
    if signal["kind"] != fixed["kind"] or signal["output_type"] != fixed["output_type"]:
        _reject("SIGNAL_MISMATCH", context)
    source = bundle.role_sources[fixed["kind"]]
    if signal["source_columns"] != [source]:
        _reject("SIGNAL_MISMATCH", f"{context}.source_columns")
    formula = _strict_keys(signal["deterministic_formula"], {"operator", "value"}, f"{context}.deterministic_formula")
    if formula != _expected_formula(signal_id, by_role):
        _reject("SIGNAL_MISMATCH", f"{context}.deterministic_formula")
    if signal["risk_direction"] != fixed["risk_direction"]:
        _reject("SIGNAL_MISMATCH", f"{context}.risk_direction")
    increment = _finite_number(signal["proposed_risk_increment"], f"{context}.proposed_risk_increment")
    if increment != fixed["risk_increment"]:
        _reject("SIGNAL_MISMATCH", f"{context}.proposed_risk_increment")
    if signal["missing_policy"] != "reject_bundle":
        _reject("SIGNAL_MISMATCH", f"{context}.missing_policy")
    _require_bool(signal["claim_independent"], f"{context}.claim_independent", True)
    if not isinstance(signal["instrument_basis"], str) or not signal["instrument_basis"].strip():
        _reject("AI1_EVIDENCE_MISSING", f"{context}.instrument_basis")
    expected_evidence = [{"type": "codebook_quality_role", "column": source, "quality_role": fixed["kind"]}]
    if signal["evidence_basis"] != expected_evidence:
        _reject("AI1_EVIDENCE_MISSING", f"{context}.evidence_basis")
    if signal["coverage_rows"] != len(bundle.response_rows) or signal["coverage_rate"] != 1.0:
        _reject("SIGNAL_COVERAGE", context)
    _require_string_list(signal["false_positive_risks"], f"{context}.false_positive_risks", nonempty=True)
    if signal["protected_trait_or_proxy_risks"] != [] or signal["assumptions"] != []:
        _reject("UNRESOLVED_RISK", context)
    _require_bool(signal["executable"], f"{context}.executable", True)
    return signal_id


def _validate_ai1(value: Any, bundle: Bundle) -> tuple[dict[str, Any], dict[str, Any]]:
    required = {
        "contract_version",
        "proposal_id",
        "request_sha256",
        "input_hashes",
        "normalized_bundle_sha256",
        "reviewer",
        "status",
        "signals",
        "unsupported_requirements",
        "warnings",
        "attestations",
    }
    ai1 = _strict_keys(value, required, "ai1")
    if ai1["contract_version"] != CONTRACT_VERSION:
        _reject("CONTRACT_VERSION", "ai1")
    _require_token(ai1["proposal_id"], "ai1.proposal_id")
    expected_request_hash = canonical_sha256(bundle.request)
    _require_sha256(ai1["request_sha256"], "ai1.request_sha256")
    if ai1["request_sha256"] != expected_request_hash:
        _reject("HASH_MISMATCH", "ai1.request_sha256")
    _validate_hash_map(ai1["input_hashes"], bundle.input_hashes, "ai1.input_hashes")
    if ai1["normalized_bundle_sha256"] != bundle.normalized_bundle_sha256:
        _reject("HASH_MISMATCH", "ai1.normalized_bundle_sha256")
    reviewer = _validate_reviewer(ai1["reviewer"], "ai1", "ai1.reviewer")
    if ai1["status"] != "proposed":
        _reject("AI1_UNSUPPORTED", "ai1.status")
    if ai1["unsupported_requirements"] != [] or ai1["warnings"] != []:
        _reject("AI1_UNSUPPORTED", "AI1 reported warnings or unsupported requirements")
    attestations = _strict_keys(
        ai1["attestations"],
        {
            "used_only_declared_columns",
            "did_not_use_claim_outcomes_to_tune_signals",
            "did_not_infer_human_or_ai_identity",
            "did_not_use_protected_traits_or_proxies",
            "reviewed_deidentified_bundle_only",
        },
        "ai1.attestations",
    )
    for key, item in attestations.items():
        _require_bool(item, f"ai1.attestations.{key}", True)
    if not isinstance(ai1["signals"], list) or len(ai1["signals"]) != len(FIXED_SIGNAL_ORDER):
        _reject("SIGNAL_SET", "ai1 must return exactly five fixed signals")
    by_role = {entry["quality_role"]: entry for entry in bundle.codebook if entry["quality_role"] != "none"}
    seen = {
        _validate_signal_shape(signal, bundle, by_role, f"ai1.signals[{index}]")
        for index, signal in enumerate(ai1["signals"])
    }
    if seen != set(FIXED_SIGNAL_ORDER) or len(seen) != len(ai1["signals"]):
        _reject("SIGNAL_SET", "ai1 signal IDs must be unique and complete")
    _scan_structured_content(ai1, "ai1 artifact", sensitive=False)
    return ai1, reviewer


def _validate_candidate_signal(
    value: Any,
    bundle: Bundle,
    by_role: Mapping[str, Mapping[str, Any]],
    context: str,
) -> str:
    candidate = _strict_keys(value, {"signal_id", "source_column", "deterministic_formula"}, context)
    signal_id = candidate["signal_id"]
    if signal_id not in FIXED_SIGNALS:
        _reject("UNSUPPORTED_SIGNAL", context)
    fixed = FIXED_SIGNALS[signal_id]
    if candidate["source_column"] != bundle.role_sources[fixed["kind"]]:
        _reject("AI2_INDEPENDENT_MISMATCH", context)
    formula = _strict_keys(candidate["deterministic_formula"], {"operator", "value"}, f"{context}.deterministic_formula")
    if formula != _expected_formula(signal_id, by_role):
        _reject("AI2_INDEPENDENT_MISMATCH", context)
    return signal_id


def _reviewers_are_independent(ai1: Mapping[str, Any], ai2: Mapping[str, Any]) -> bool:
    return (
        ai1["reviewer_id"] != ai2["reviewer_id"]
        and ai1["execution_id"] != ai2["execution_id"]
        and ai1["provenance_sha256"] != ai2["provenance_sha256"]
        and ai1["provider"] != ai2["provider"]
        and ai1["model"] != ai2["model"]
    )


def _validate_ai2(
    value: Any,
    bundle: Bundle,
    ai1: Mapping[str, Any],
    ai1_reviewer: Mapping[str, Any],
    proposal_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    required = {
        "contract_version",
        "review_id",
        "proposal_id",
        "input_hashes",
        "normalized_bundle_sha256",
        "proposal_sha256",
        "reviewer",
        "independent_assessment",
        "independent_assessment_sha256",
        "signal_reviews",
        "combination_review",
        "unresolved_disagreements",
        "final_disposition",
        "attestations",
    }
    ai2 = _strict_keys(value, required, "ai2")
    if ai2["contract_version"] != CONTRACT_VERSION:
        _reject("CONTRACT_VERSION", "ai2")
    _require_token(ai2["review_id"], "ai2.review_id")
    if ai2["proposal_id"] != ai1["proposal_id"]:
        _reject("PROPOSAL_MISMATCH", "ai2.proposal_id")
    _validate_hash_map(ai2["input_hashes"], bundle.input_hashes, "ai2.input_hashes")
    if ai2["normalized_bundle_sha256"] != bundle.normalized_bundle_sha256:
        _reject("HASH_MISMATCH", "ai2.normalized_bundle_sha256")
    _require_sha256(ai2["proposal_sha256"], "ai2.proposal_sha256")
    if ai2["proposal_sha256"] != proposal_sha256:
        _reject("HASH_MISMATCH", "ai2.proposal_sha256")
    reviewer = _validate_reviewer(ai2["reviewer"], "ai2", "ai2.reviewer")
    if not _reviewers_are_independent(ai1_reviewer, reviewer):
        _reject("REVIEWER_NOT_INDEPENDENT")

    assessment = _strict_keys(
        ai2["independent_assessment"],
        {
            "assessment_id",
            "sealed_before_proposal_reveal",
            "input_hashes",
            "normalized_bundle_sha256",
            "candidate_signals",
            "privacy_or_scope_concerns",
            "unsupported_requirements",
        },
        "ai2.independent_assessment",
    )
    _require_token(assessment["assessment_id"], "ai2.independent_assessment.assessment_id")
    _require_bool(
        assessment["sealed_before_proposal_reveal"],
        "ai2.independent_assessment.sealed_before_proposal_reveal",
        True,
    )
    _validate_hash_map(assessment["input_hashes"], bundle.input_hashes, "ai2.independent_assessment.input_hashes")
    if assessment["normalized_bundle_sha256"] != bundle.normalized_bundle_sha256:
        _reject("HASH_MISMATCH", "ai2.independent_assessment.normalized_bundle_sha256")
    _require_sha256(ai2["independent_assessment_sha256"], "ai2.independent_assessment_sha256")
    if ai2["independent_assessment_sha256"] != canonical_sha256(assessment):
        _reject("HASH_MISMATCH", "ai2.independent_assessment_sha256")
    if assessment["privacy_or_scope_concerns"] != [] or assessment["unsupported_requirements"] != []:
        _reject("AI2_INDEPENDENT_CONCERN")
    if not isinstance(assessment["candidate_signals"], list) or len(assessment["candidate_signals"]) != 5:
        _reject("SIGNAL_SET", "AI2 independent assessment must contain five candidates")
    by_role = {entry["quality_role"]: entry for entry in bundle.codebook if entry["quality_role"] != "none"}
    candidate_ids = {
        _validate_candidate_signal(item, bundle, by_role, f"ai2.independent_assessment.candidate_signals[{index}]")
        for index, item in enumerate(assessment["candidate_signals"])
    }
    if candidate_ids != set(FIXED_SIGNAL_ORDER) or len(candidate_ids) != len(assessment["candidate_signals"]):
        _reject("SIGNAL_SET", "AI2 independent candidates must be unique and complete")

    if not isinstance(ai2["signal_reviews"], list) or len(ai2["signal_reviews"]) != 5:
        _reject("SIGNAL_SET", "AI2 must review exactly five signals")
    reviewed: set[str] = set()
    review_fields = {
        "signal_id",
        "disposition",
        "blocking_reasons",
        "schema_or_type_errors",
        "counterexamples",
        "false_positive_scenarios",
        "claim_leakage_found",
        "protected_trait_or_proxy_found",
        "recommended_revision",
        "deterministic_tests_required",
    }
    for index, raw_review in enumerate(ai2["signal_reviews"]):
        review = _strict_keys(raw_review, review_fields, f"ai2.signal_reviews[{index}]")
        signal_id = review["signal_id"]
        if signal_id not in FIXED_SIGNALS or signal_id in reviewed:
            _reject("SIGNAL_SET", f"ai2.signal_reviews[{index}]")
        reviewed.add(signal_id)
        if review["disposition"] != "accept":
            _reject("AI2_DISAGREEMENT", f"signal {signal_id}")
        if review["blocking_reasons"] != [] or review["schema_or_type_errors"] != []:
            _reject("AI2_DISAGREEMENT", f"signal {signal_id}")
        _require_string_list(review["counterexamples"], f"ai2.signal_reviews[{index}].counterexamples")
        _require_string_list(
            review["false_positive_scenarios"],
            f"ai2.signal_reviews[{index}].false_positive_scenarios",
            nonempty=True,
        )
        _require_bool(review["claim_leakage_found"], f"ai2.signal_reviews[{index}].claim_leakage_found")
        _require_bool(
            review["protected_trait_or_proxy_found"],
            f"ai2.signal_reviews[{index}].protected_trait_or_proxy_found",
        )
        if review["claim_leakage_found"] or review["protected_trait_or_proxy_found"]:
            _reject("AI2_DISAGREEMENT", f"signal {signal_id}")
        if review["recommended_revision"] is not None:
            _reject("AI2_DISAGREEMENT", f"signal {signal_id}")
        if not isinstance(review["deterministic_tests_required"], list) or set(review["deterministic_tests_required"]) != REVIEW_TESTS:
            _reject("AI2_EVIDENCE_MISSING", f"signal {signal_id}")
    if reviewed != set(FIXED_SIGNAL_ORDER):
        _reject("SIGNAL_SET", "AI2 review set is incomplete")

    combination = _strict_keys(
        ai2["combination_review"],
        {"duplicate_evidence_or_double_counting", "weight_objections", "cutoff_objections"},
        "ai2.combination_review",
    )
    if any(combination[key] != [] for key in combination):
        _reject("AI2_DISAGREEMENT", "combination review")
    if ai2["unresolved_disagreements"] != []:
        _reject("AI2_DISAGREEMENT", "unresolved disagreements")
    if ai2["final_disposition"] != "accept":
        _reject("AI2_DISPOSITION", str(ai2["final_disposition"]))
    attestations = _strict_keys(
        ai2["attestations"],
        {
            "used_only_declared_columns",
            "did_not_use_claim_outcomes_to_tune_signals",
            "did_not_infer_human_or_ai_identity",
            "did_not_use_protected_traits_or_proxies",
            "reviewer_independent_from_ai1",
            "challenge_completed_after_independent_assessment",
        },
        "ai2.attestations",
    )
    for key, item in attestations.items():
        _require_bool(item, f"ai2.attestations.{key}", True)
    _scan_structured_content(ai2, "ai2 artifact", sensitive=False)
    return ai2, reviewer


def _compile_rows(bundle: Bundle) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_role = {entry["quality_role"]: entry for entry in bundle.codebook if entry["quality_role"] != "none"}
    output_rows: list[dict[str, Any]] = []
    accepted_spec: list[dict[str, Any]] = []
    for signal_id in FIXED_SIGNAL_ORDER:
        fixed = FIXED_SIGNALS[signal_id]
        entry = by_role[fixed["kind"]]
        accepted_spec.append(
            {
                "signal_id": signal_id,
                "source_column": entry["column"],
                "operator": fixed["operator"],
                "value": _normalize_expected(entry) if fixed["operator"] == "equals" else None,
                "unit": entry["unit"],
                "fixed_risk_increment": fixed["risk_increment"],
            }
        )
    for row in bundle.response_rows:
        item: dict[str, Any] = {"response_id": row["response_id"]}
        for column in bundle.claim_columns:
            item[column] = row[column]
        for signal in accepted_spec:
            raw_value = row[signal["source_column"]]
            if signal["operator"] == "equals":
                item[signal["signal_id"]] = raw_value == signal["value"]
            else:
                item[signal["signal_id"]] = raw_value
        output_rows.append(item)
    return output_rows, accepted_spec


def _write_json_new(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_orchestration(
    responses_path: Path,
    codebook_path: Path,
    claims_path: Path,
    ai1_response_path: Path,
    ai2_response_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Validate reviews and write a production-engine input only on full acceptance."""

    bundle = load_bundle(responses_path, codebook_path, claims_path)
    if not ai1_response_path.is_file() or not ai2_response_path.is_file():
        _reject("REVIEW_MISSING")
    ai1_bytes = _read_input_bytes(ai1_response_path, "ai1 response", MAX_REVIEW_BYTES)
    ai2_bytes = _read_input_bytes(ai2_response_path, "ai2 response", MAX_REVIEW_BYTES)
    ai1_raw = _load_json(ai1_response_path, "ai1 response", ai1_bytes)
    ai1, ai1_reviewer = _validate_ai1(ai1_raw, bundle)
    proposal_sha256 = bytes_sha256(ai1_bytes)
    ai2_raw = _load_json(ai2_response_path, "ai2 response", ai2_bytes)
    ai2, ai2_reviewer = _validate_ai2(
        ai2_raw,
        bundle,
        ai1,
        ai1_reviewer,
        proposal_sha256,
    )
    output_rows, accepted_spec = _compile_rows(bundle)

    output_paths = {
        "ai1_request": output_dir / "ai1_request.json",
        "ai1_response": output_dir / "ai1_response.json",
        "ai2_response": output_dir / "ai2_response.json",
        "accepted_signal_spec": output_dir / "accepted_signal_spec.json",
        "production_input": output_dir / "production_input.csv",
        "manifest": output_dir / "orchestration_manifest.json",
        "source_responses": output_dir / bundle.source_input_names["responses"],
        "source_codebook": output_dir / bundle.source_input_names["codebook"],
        "source_claims": output_dir / bundle.source_input_names["claims"],
    }
    if any(path.exists() for path in output_paths.values()):
        _reject("OUTPUT_EXISTS", "audit outputs are immutable")
    output_dir.mkdir(parents=True, exist_ok=True)

    accepted_payload = {
        "contract_version": CONTRACT_VERSION,
        "orchestrator_version": ORCHESTRATOR_VERSION,
        "review_projection_hashes": bundle.input_hashes,
        "review_projection_sha256": bundle.normalized_bundle_sha256,
        "source_input_hashes": bundle.source_input_hashes,
        "full_normalized_bundle_sha256": bundle.full_normalized_bundle_sha256,
        "proposal_sha256": proposal_sha256,
        "challenge_sha256": bytes_sha256(ai2_bytes),
        "signals": accepted_spec,
    }
    _write_json_new(output_paths["ai1_request"], bundle.request)
    # Preserve the exact snapshotted bytes used for parsing and validation.
    output_paths["ai1_response"].write_bytes(ai1_bytes)
    output_paths["ai2_response"].write_bytes(ai2_bytes)
    output_paths["source_responses"].write_bytes(bundle.source_input_bytes["responses"])
    output_paths["source_codebook"].write_bytes(bundle.source_input_bytes["codebook"])
    output_paths["source_claims"].write_bytes(bundle.source_input_bytes["claims"])
    _write_json_new(output_paths["accepted_signal_spec"], accepted_payload)
    fieldnames = ["response_id", *bundle.claim_columns, *FIXED_SIGNAL_ORDER]
    with output_paths["production_input"].open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="raise")
        writer.writeheader()
        writer.writerows(output_rows)

    manifest = {
        "contract_version": CONTRACT_VERSION,
        "orchestrator_version": ORCHESTRATOR_VERSION,
        "status": "ACCEPTED",
        "review_projection_hashes": bundle.input_hashes,
        "review_projection_sha256": bundle.normalized_bundle_sha256,
        "source_input_hashes": bundle.source_input_hashes,
        "full_normalized_bundle_sha256": bundle.full_normalized_bundle_sha256,
        "row_identity": bundle.row_identity,
        "review_artifacts": {
            "ai1_proposal_sha256": proposal_sha256,
            "ai2_challenge_sha256": bytes_sha256(ai2_bytes),
            "ai1_proposal_file": output_paths["ai1_response"].name,
            "ai2_challenge_file": output_paths["ai2_response"].name,
            "ai1_reviewer_id": ai1_reviewer["reviewer_id"],
            "ai2_reviewer_id": ai2_reviewer["reviewer_id"],
            "distinct_identity_and_provenance": True,
        },
        "accepted_signal_columns": list(FIXED_SIGNAL_ORDER),
        "production_columns": fieldnames,
        "response_count": len(output_rows),
        "outputs": {
            "ai1_request": output_paths["ai1_request"].name,
            "ai1_request_sha256": file_sha256(output_paths["ai1_request"]),
            "ai1_response": output_paths["ai1_response"].name,
            "ai1_response_sha256": file_sha256(output_paths["ai1_response"]),
            "ai2_response": output_paths["ai2_response"].name,
            "ai2_response_sha256": file_sha256(output_paths["ai2_response"]),
            "accepted_signal_spec": output_paths["accepted_signal_spec"].name,
            "accepted_signal_spec_sha256": file_sha256(output_paths["accepted_signal_spec"]),
            "production_input": output_paths["production_input"].name,
            "production_input_sha256": file_sha256(output_paths["production_input"]),
            "source_responses": output_paths["source_responses"].name,
            "source_responses_sha256": file_sha256(output_paths["source_responses"]),
            "source_codebook": output_paths["source_codebook"].name,
            "source_codebook_sha256": file_sha256(output_paths["source_codebook"]),
            "source_claims": output_paths["source_claims"].name,
            "source_claims_sha256": file_sha256(output_paths["source_claims"]),
        },
        "execution_boundary": {
            "live_model_invoked": False,
            "review_artifacts_supplied_externally": True,
            "provenance_metadata_integrity_checked": True,
            "provenance_external_authenticity_verified": False,
            "individual_human_or_ai_identity_inferred": False,
        },
    }
    _write_json_new(output_paths["manifest"], manifest)
    return manifest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare = subparsers.add_parser("prepare", help="validate intake and write an AI1 request JSON")
    accept = subparsers.add_parser("accept", help="validate AI1/AI2 artifacts and compile engine input")
    for command in (prepare, accept):
        command.add_argument("--responses", type=Path, required=True)
        command.add_argument("--codebook", type=Path, required=True)
        command.add_argument("--claims", type=Path, required=True)
    prepare.add_argument("--request-output", type=Path, required=True)
    accept.add_argument("--ai1-response", type=Path, required=True)
    accept.add_argument("--ai2-response", type=Path, required=True)
    accept.add_argument("--output-dir", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "prepare":
            request = write_ai1_request(args.responses, args.codebook, args.claims, args.request_output)
            payload = {"status": "REQUEST_READY", "request_sha256": canonical_sha256(request)}
        else:
            payload = run_orchestration(
                args.responses,
                args.codebook,
                args.claims,
                args.ai1_response,
                args.ai2_response,
                args.output_dir,
            )
    except OrchestrationError as exc:
        print(json.dumps({"status": "REJECTED", "reason_code": exc.reason_code}, sort_keys=True))
        return 2
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
