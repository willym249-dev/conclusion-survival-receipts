"""Deterministic core for a Survey Conclusion Survival Pack.

The engine does not claim to identify whether a respondent is human or AI.
It scores transparent response-quality signals, reruns supplied conclusions
under several defensible inclusion rules, and reports whether each conclusion
survives, is fragile, or flips.
"""

from __future__ import annotations

import csv
import hashlib
import html
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence


ENGINE_VERSION = "0.2.2"
MIN_SCENARIO_RESPONSES = 30
MAX_CLAIMS = 10
SCENARIOS = (
    ("inclusive", None),
    ("moderate", 0.65),
    ("conservative", 0.35),
)
PII_HEADER_TOKENS = {
    "address",
    "birth",
    "dob",
    "email",
    "first_name",
    "full_name",
    "ip",
    "ip_address",
    "session",
    "session_id",
    "last_name",
    "name",
    "passport",
    "phone",
    "postal",
    "postcode",
    "ssn",
    "uid",
    "user",
    "user_id",
    "uuid",
    "zipcode",
}
ALLOWED_DOMAINS = {
    "brand_research",
    "customer_experience",
    "pricing_research",
    "product_research",
    "ux_research",
}
SENSITIVE_SCOPE_PATTERNS = (
    r"\bdiagnos(?:is|ed|tic)\b",
    r"\bpatient\b",
    r"\bmedication\b",
    r"\bmedical condition\b",
    r"\bdisabilit(?:y|ies)\b",
    r"\bprotected class\b",
    r"\brace\b",
    r"\bethnicity\b",
    r"\breligion\b",
    r"\bpolitical party\b",
    r"\bvoting intention\b",
    r"\belection candidate\b",
    r"\bemployee performance\b",
    r"\bhiring decision\b",
    r"\bcredit score\b",
    r"\bloan eligibility\b",
    r"\bbank account\b",
    r"\blegal claim\b",
    r"\blawsuit\b",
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
OPAQUE_RESPONSE_ID_RE = re.compile(r"^r_[0-9a-f]{16,64}$")
SPREADSHEET_FORMULA_RE = re.compile(r"^\s*(?:[=+@]|-(?!\d+(?:\.\d+)?\s*$))")


MODULE_SOURCE_SHA256_AT_IMPORT = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class IntakeError(ValueError):
    """Raised when an input is outside the supported, deidentified scope."""


@dataclass(frozen=True)
class ClaimResult:
    claim_id: str
    label: str
    verdict: str
    inclusive_value: float
    min_value: float
    max_value: float
    flip_after_excluding: int | None
    scenarios: tuple[dict[str, Any], ...]


def _header_tokens(header: str) -> set[str]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(header))
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")
    tokens = {token for token in normalized.split("_") if token}
    tokens.add(normalized)
    return tokens


def _pii_header_hits(headers: Iterable[str]) -> list[str]:
    hits: list[str] = []
    for header in headers:
        tokens = _header_tokens(header)
        if tokens & PII_HEADER_TOKENS:
            hits.append(str(header))
    return sorted(hits)


def _value_contains_direct_identifier(value: Any) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    return bool(
        EMAIL_RE.search(text)
        or PHONE_RE.search(text)
        or SSN_RE.search(text)
        or IP_RE.search(text)
        or UUID_RE.search(text)
        or ULID_RE.search(text)
        or SOURCE_ID_RE.fullmatch(text)
    )


def _as_bool(value: Any) -> bool:
    if type(value) is bool:
        return value
    normalized = str(value).strip().lower()
    if normalized in {"1", "true", "yes", "y", "pass"}:
        return True
    if normalized in {"0", "false", "no", "n", "fail"}:
        return False
    raise IntakeError(f"Boolean quality signal contains an unsupported value: {value!r}")


def _as_float(value: Any, field: str) -> float:
    if type(value) is bool:
        raise IntakeError(f"Column {field!r} contains a boolean where a number is required.")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise IntakeError(f"Column {field!r} contains a nonnumeric value: {value!r}") from exc
    if not math.isfinite(parsed):
        raise IntakeError(f"Column {field!r} contains a non-finite value.")
    return parsed


def validate_intake(rows: Sequence[dict[str, Any]], max_rows: int = 2_000) -> None:
    if not rows:
        raise IntakeError("The survey file has no response rows.")
    if len(rows) > max_rows:
        raise IntakeError(f"Pilot scope supports at most {max_rows:,} responses; received {len(rows):,}.")

    headers = [str(key) for key in rows[0]]
    normalized = {str(key).strip().lower() for key in headers}
    pii_hits = _pii_header_hits(headers)
    if pii_hits:
        raise IntakeError(
            "Deidentify the file before upload. Disallowed direct-identifier columns: "
            + ", ".join(pii_hits)
        )

    required = {
        "response_id",
        "attention_pass",
        "duration_seconds",
        "straightline_ratio",
        "logic_consistent",
        "duplicate_cluster_size",
    }
    missing = sorted(required - normalized)
    if missing:
        raise IntakeError("Missing required quality-signal columns: " + ", ".join(missing))

    seen: set[str] = set()
    for row in rows:
        response_id = str(row.get("response_id", "")).strip()
        if not OPAQUE_RESPONSE_ID_RE.fullmatch(response_id):
            raise IntakeError("Every row needs a newly generated opaque response_id: r_ plus 16-64 lowercase hex characters.")
        if response_id in seen:
            raise IntakeError("Duplicate response_id; the identifier value is not echoed.")
        seen.add(response_id)
        for column, value in row.items():
            if column == "response_id":
                continue
            if _value_contains_direct_identifier(value):
                raise IntakeError(
                    f"Deidentify the file before upload. A direct-identifier pattern was found in column {column!r}."
                )
            if isinstance(value, str) and SPREADSHEET_FORMULA_RE.match(value):
                raise IntakeError(f"Column {column!r} contains a spreadsheet-formula-like value.")


def validate_scope(rows: Sequence[dict[str, Any]], claims: Sequence[dict[str, Any]]) -> None:
    if not claims:
        raise IntakeError("At least one supplied business conclusion is required.")
    if len(claims) > MAX_CLAIMS:
        raise IntakeError(f"Pilot scope supports at most {MAX_CLAIMS} supplied conclusions.")
    headers = set(rows[0])
    seen_claim_ids: set[str] = set()
    for index, claim in enumerate(claims):
        if not isinstance(claim, dict):
            raise IntakeError(f"Claim {index + 1} must be an object.")
        kind = claim.get("type")
        required = {"id", "label", "domain", "type", "column", "threshold"}
        if kind == "category_share_above":
            required.add("category")
        elif kind == "rate_at_least_above":
            required.add("comparison_value")
        elif kind != "mean_above":
            raise IntakeError(f"Unsupported claim type: {kind}")
        missing = sorted(required - set(claim))
        extra = sorted(set(claim) - required)
        if missing:
            raise IntakeError(f"Claim {index + 1} is missing claim {', '.join(missing)}.")
        if extra:
            raise IntakeError(f"Claim {index + 1} has unsupported fields: {', '.join(extra)}.")
        claim_id = str(claim.get("id", "")).strip()
        if not claim_id or claim_id in seen_claim_ids:
            raise IntakeError("Every claim needs a unique nonblank id.")
        seen_claim_ids.add(claim_id)
        label = claim.get("label")
        if not isinstance(label, str) or not label.strip() or len(label) > 240:
            raise IntakeError(f"Claim {claim_id} needs a concise nonblank label.")
        column = str(claim.get("column", ""))
        if column not in headers or column in {
            "response_id",
            "quality_risk_score",
            "quality_risk_reasons",
            "attention_pass",
            "duration_seconds",
            "straightline_ratio",
            "logic_consistent",
            "duplicate_cluster_size",
        }:
            raise IntakeError(f"Claim {claim_id} references an unsupported column.")
        threshold = _as_float(claim.get("threshold"), "threshold")
        if kind in {"category_share_above", "rate_at_least_above"} and not 0 <= threshold <= 1:
            raise IntakeError(f"Claim {claim_id} threshold must be between 0 and 1.")
        if kind == "category_share_above":
            category = claim.get("category")
            if not isinstance(category, (str, int, float, bool)) or str(category) == "":
                raise IntakeError(f"Claim {claim_id} needs a nonblank category.")
        elif kind == "rate_at_least_above":
            _as_float(claim.get("comparison_value"), "comparison_value")
    invalid_domains = sorted(
        {
            str(claim.get("domain", "")).strip()
            for claim in claims
            if str(claim.get("domain", "")).strip() not in ALLOWED_DOMAINS
        }
    )
    if invalid_domains:
        rendered = ", ".join(value or "<missing>" for value in invalid_domains)
        raise IntakeError("Unsupported or missing claim domain: " + rendered)

    scope_text = " ".join(
        [str(key) for key in rows[0]]
        + [str(claim.get("label", "")) for claim in claims]
        + [str(claim.get("column", "")) for claim in claims]
        + [str(value) for row in rows for value in row.values()]
    ).lower()
    hits = [pattern for pattern in SENSITIVE_SCOPE_PATTERNS if re.search(pattern, scope_text, re.IGNORECASE)]
    if hits:
        raise IntakeError("The pilot rejects regulated or sensitive decision domains.")


def score_row(row: dict[str, Any]) -> tuple[float, list[str]]:
    """Return a transparent quality-risk score and its component reasons."""

    score = 0.0
    reasons: list[str] = []

    if not _as_bool(row.get("attention_pass")):
        score += 0.35
        reasons.append("attention_check_failed")
    if _as_float(row.get("duration_seconds"), "duration_seconds") < 90:
        score += 0.25
        reasons.append("very_fast_completion")
    if _as_float(row.get("straightline_ratio"), "straightline_ratio") >= 0.90:
        score += 0.15
        reasons.append("high_straightlining")
    if not _as_bool(row.get("logic_consistent")):
        score += 0.20
        reasons.append("logic_inconsistency")
    if _as_float(row.get("duplicate_cluster_size"), "duplicate_cluster_size") >= 3:
        score += 0.25
        reasons.append("duplicate_response_cluster")

    return round(min(score, 1.0), 6), reasons


def annotate_rows(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    annotated: list[dict[str, Any]] = []
    for row in rows:
        score, reasons = score_row(row)
        item = dict(row)
        item["quality_risk_score"] = score
        item["quality_risk_reasons"] = "|".join(reasons)
        annotated.append(item)
    return annotated


def _wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denominator = 1 + (z * z / total)
    center = (p + z * z / (2 * total)) / denominator
    radius = z * math.sqrt((p * (1 - p) / total) + (z * z / (4 * total * total))) / denominator
    return max(0.0, center - radius), min(1.0, center + radius)


def _student_t_975(degrees_freedom: int) -> float:
    """Return a high-accuracy Cornish-Fisher approximation to t(.975, df)."""

    if degrees_freedom <= 0:
        raise IntakeError("A mean interval needs at least two observations.")
    z = 1.959963984540054
    df = float(degrees_freedom)
    return (
        z
        + (z**3 + z) / (4 * df)
        + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * df**2)
        + (3 * z**7 + 19 * z**5 + 17 * z**3 - 15 * z) / (384 * df**3)
    )


def _mean_interval(values: Sequence[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    mean = sum(values) / len(values)
    if len(values) == 1:
        return mean, mean
    variance = sum((value - mean) ** 2 for value in values) / (len(values) - 1)
    radius = _student_t_975(len(values) - 1) * math.sqrt(variance / len(values))
    return mean - radius, mean + radius


def _evaluate(rows: Sequence[dict[str, Any]], claim: dict[str, Any]) -> dict[str, Any]:
    column = claim["column"]
    kind = claim["type"]
    threshold = float(claim["threshold"])

    if kind == "category_share_above":
        target = str(claim["category"])
        values = [str(row.get(column, "")) for row in rows]
        successes = sum(value == target for value in values)
        total = len(values)
        value = successes / total if total else 0.0
        low, high = _wilson_interval(successes, total)
    elif kind == "rate_at_least_above":
        cutoff = float(claim["comparison_value"])
        values = [_as_float(row.get(column), column) for row in rows]
        successes = sum(value >= cutoff for value in values)
        total = len(values)
        value = successes / total if total else 0.0
        low, high = _wilson_interval(successes, total)
    elif kind == "mean_above":
        numeric = [_as_float(row.get(column), column) for row in rows]
        total = len(numeric)
        value = sum(numeric) / total if total else 0.0
        low, high = _mean_interval(numeric)
    else:
        raise IntakeError(f"Unsupported claim type: {kind}")

    supports_claim = value >= threshold if kind == "rate_at_least_above" else value > threshold
    return {
        "responses": total,
        "value": value,
        "threshold": threshold,
        "margin": value - threshold,
        "supports_claim": supports_claim,
        "interval_95_low": low,
        "interval_95_high": high,
        # These private fields keep verdict decisions independent of the
        # any downstream presentation rounding. They are consumed and
        # removed by ``analyze_claims`` before any customer artifact is made.
        "_decision_margin_unrounded": value - threshold,
        "_decision_interval_spans_threshold": low <= threshold <= high,
    }


def _scenario_rows(rows: Sequence[dict[str, Any]], cutoff: float | None) -> list[dict[str, Any]]:
    if cutoff is None:
        return list(rows)
    return [row for row in rows if float(row["quality_risk_score"]) < cutoff]


def _smallest_flip(rows: Sequence[dict[str, Any]], claim: dict[str, Any]) -> int | None:
    inclusive = _evaluate(rows, claim)["supports_claim"]
    # Never split an equal-risk band. Individual response IDs are arbitrary and
    # must not decide which otherwise identical-risk rows are removed first.
    risk_bands: dict[float, list[dict[str, Any]]] = {}
    for row in rows:
        risk_bands.setdefault(float(row["quality_risk_score"]), []).append(row)
    excluded = 0
    for risk in sorted(risk_bands, reverse=True):
        excluded += len(risk_bands[risk])
        retained = [row for row in rows if float(row["quality_risk_score"]) < risk]
        # More than half the sample, or a result based on fewer than the fixed
        # minimum, is not a defensible post-fieldwork exclusion diagnostic.
        if excluded > len(rows) // 2 or len(retained) < MIN_SCENARIO_RESPONSES:
            break
        if _evaluate(retained, claim)["supports_claim"] != inclusive:
            return excluded
    return None


def analyze_claims(rows: Sequence[dict[str, Any]], claims: Sequence[dict[str, Any]]) -> list[ClaimResult]:
    validate_intake(rows)
    validate_scope(rows, claims)
    annotated = annotate_rows(rows)
    results: list[ClaimResult] = []

    for claim in claims:
        scenario_results: list[dict[str, Any]] = []
        decision_margins: list[float] = []
        for name, cutoff in SCENARIOS:
            retained = _scenario_rows(annotated, cutoff)
            if len(retained) < MIN_SCENARIO_RESPONSES:
                raise IntakeError(
                    f"Scenario {name} retains fewer than {MIN_SCENARIO_RESPONSES} responses "
                    f"({len(retained)} retained); no conclusion can be computed."
                )
            evaluated = _evaluate(retained, claim)
            decision_margins.append(abs(float(evaluated.pop("_decision_margin_unrounded"))))
            evaluated["interval_spans_threshold"] = bool(
                evaluated.pop("_decision_interval_spans_threshold")
            )
            evaluated.update(
                {
                    "scenario": name,
                    "excluded": len(annotated) - len(retained),
                    "risk_cutoff": cutoff,
                }
            )
            scenario_results.append(evaluated)

        supports = {item["supports_claim"] for item in scenario_results}
        if len(supports) > 1:
            verdict = "FLIPS"
        elif min(decision_margins) <= 0.03 or any(
            item["interval_spans_threshold"] for item in scenario_results
        ):
            verdict = "FRAGILE"
        elif supports == {False}:
            verdict = "DOES_NOT_HOLD"
        else:
            verdict = "SURVIVES"

        values = [float(item["value"]) for item in scenario_results]
        results.append(
            ClaimResult(
                claim_id=str(claim["id"]),
                label=str(claim["label"]),
                verdict=verdict,
                inclusive_value=values[0],
                min_value=min(values),
                max_value=max(values),
                flip_after_excluding=_smallest_flip(annotated, claim),
                scenarios=tuple(scenario_results),
            )
        )

    return results


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def load_claims(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, list) or not payload:
        raise IntakeError("Claims JSON must be a nonempty list.")
    return payload


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_csv(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _markdown_cell(value: Any) -> str:
    text = html.escape(str(value).replace("\r", " ").replace("\n", " "), quote=True)
    text = text.replace("\\", "\\\\")
    for character in ("!", "[", "]", "(", ")", "|", "`"):
        text = text.replace(character, "\\" + character)
    return text


def write_pack(
    survey_path: Path,
    claims_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    rows = load_csv(survey_path)
    claims = load_claims(claims_path)
    validate_intake(rows)
    annotated = annotate_rows(rows)
    results = analyze_claims(rows, claims)
    output_dir.mkdir(parents=True, exist_ok=True)

    annotated_path = output_dir / "annotated_responses.csv"
    results_path = output_dir / "conclusion_results.json"
    receipt_path = output_dir / "decision_receipt.md"
    manifest_path = output_dir / "audit_manifest.json"
    _write_csv(annotated_path, annotated)

    claims_by_id = {str(claim["id"]): dict(claim) for claim in claims}
    result_payload = [
        {
            "claim_id": result.claim_id,
            "label": result.label,
            "claim": claims_by_id[result.claim_id],
            "verdict": result.verdict,
            "inclusive_value": result.inclusive_value,
            "min_value": result.min_value,
            "max_value": result.max_value,
            "flip_after_excluding": result.flip_after_excluding,
            "scenarios": list(result.scenarios),
        }
        for result in results
    ]
    results_path.write_text(
        json.dumps(result_payload, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    receipt_lines = [
        "# Conclusion Survival Receipt",
        "",
        f"Responses analyzed: {len(rows):,}",
        f"Engine version: {ENGINE_VERSION}",
        "",
        "This receipt does not label any respondent as human or AI. It tests whether supplied conclusions survive transparent response-quality scenarios.",
        "",
        "| Conclusion | Verdict | Inclusive | Range | Smallest complete risk-band exclusion that flips it |",
        "|---|---:|---:|---:|---:|",
    ]
    for result in results:
        flip = "none found" if result.flip_after_excluding is None else str(result.flip_after_excluding)
        receipt_lines.append(
            f"| {_markdown_cell(result.label)} | {result.verdict} | {result.inclusive_value:.3f} | "
            f"{result.min_value:.3f}-{result.max_value:.3f} | {flip} |"
        )
    receipt_lines.extend(
        [
            "",
            "## Scenario definitions",
            "",
            "- Inclusive: retain every response.",
            "- Moderate: exclude rows with transparent quality-risk score of 0.65 or higher.",
            "- Conservative: exclude rows with transparent quality-risk score of 0.35 or higher.",
            "",
            "All original rows remain in `annotated_responses.csv`; exclusions are scenario views, not silent deletion.",
        ]
    )
    receipt_path.write_text("\n".join(receipt_lines) + "\n", encoding="utf-8")

    manifest = {
        "engine_version": ENGINE_VERSION,
        "survey_sha256": _sha256(survey_path),
        "claims_sha256": _sha256(claims_path),
        "response_count": len(rows),
        "claim_count": len(claims),
        "outputs": {
            "annotated_responses": annotated_path.name,
            "conclusion_results": results_path.name,
            "decision_receipt": receipt_path.name,
        },
        "output_hashes": {
            "annotated_responses_sha256": _sha256(annotated_path),
            "conclusion_results_sha256": _sha256(results_path),
            "decision_receipt_sha256": _sha256(receipt_path),
        },
    }
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def precision_recall(
    rows: Iterable[dict[str, Any]],
    threshold: float = 0.35,
    truth_column: str = "is_low_quality_ground_truth",
) -> dict[str, float | int]:
    """Synthetic-benchmark diagnostic only; never a production human/AI label."""

    tp = fp = tn = fn = 0
    for row in rows:
        truth = _as_bool(row.get(truth_column))
        predicted = score_row(row)[0] >= threshold
        if truth and predicted:
            tp += 1
        elif truth and not predicted:
            fn += 1
        elif not truth and predicted:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
    }
