"""Build deterministic *local* freeze and execution evidence archives.

This module only packages and validates bytes.  It does not execute the frozen
program, contact GitHub, publish an archive, or create a provider attestation.
External workflow and attestation verification are separate protocol steps.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import unicodedata
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

import trusted_execution_archive as _evaluator_policy


JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1 = (
    _evaluator_policy.JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1
)
SUPPORTED_JOB_PROFILES = frozenset({JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1})
FIXED_EXECUTION_COMMAND = _evaluator_policy.DEFAULT_COMMAND

FREEZE_SCHEMA = _evaluator_policy.FREEZE_SCHEMA
EXECUTION_SCHEMA = _evaluator_policy.EXECUTION_SCHEMA
ENVIRONMENT_SCHEMA = _evaluator_policy.ENVIRONMENT_SCHEMA
HOLDOUT_DOMAIN = _evaluator_policy.HOLDOUT_DOMAIN
PROFILE_CONTRACT_SHA256 = _evaluator_policy.PROFILE_CONTRACT_SHA256
PROTOCOL_PATH = Path(__file__).resolve().parents[1] / "TRUSTED_EXECUTION_PROTOCOL.md"

MAX_PACK_FILES = 64
MAX_ARCHIVE_FILES = 80
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_LOG_BYTES = 8 * 1024 * 1024
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
RFC3339_UTC = re.compile(
    r"^(?:[0-9]{4})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?Z$"
)
WINDOWS_RESERVED = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{index}" for index in range(1, 10)),
    *(f"lpt{index}" for index in range(1, 10)),
}

PACK_IMPLEMENTATION_PATHS = (
    "implementation/conclusion_survival.py",
    "implementation/quality_orchestrator.py",
    "implementation/run_customer_pack.py",
)
PACK_ORCHESTRATION_PATHS = (
    "orchestration/ai1_request.json",
    "orchestration/ai1_response.json",
    "orchestration/ai2_response.json",
    "orchestration/accepted_signal_spec.json",
    "orchestration/production_input.csv",
    "orchestration/orchestration_manifest.json",
    "orchestration/source_responses.csv",
    "orchestration/source_codebook.json",
    "orchestration/source_claims.json",
)
PACK_CONCLUSION_PATHS = (
    "conclusion_pack/annotated_responses.csv",
    "conclusion_pack/audit_manifest.json",
    "conclusion_pack/conclusion_results.json",
    "conclusion_pack/decision_receipt.md",
)
PACK_MANIFEST_PATH = "customer_pack_manifest.json"
PACK_PATHS = frozenset(
    (*PACK_IMPLEMENTATION_PATHS, *PACK_ORCHESTRATION_PATHS, *PACK_CONCLUSION_PATHS, PACK_MANIFEST_PATH)
)

ORCHESTRATION_OUTPUTS = {
    "ai1_request": "ai1_request.json",
    "ai1_response": "ai1_response.json",
    "ai2_response": "ai2_response.json",
    "accepted_signal_spec": "accepted_signal_spec.json",
    "production_input": "production_input.csv",
    "source_responses": "source_responses.csv",
    "source_codebook": "source_codebook.json",
    "source_claims": "source_claims.json",
}
CONCLUSION_OUTPUTS = {
    "annotated_responses": "annotated_responses.csv",
    "conclusion_results": "conclusion_results.json",
    "decision_receipt": "decision_receipt.md",
}

FREEZE_STATIC_PATHS = frozenset(
    {
        "implementation/tools/run_frozen_holdout.py",
        "implementation/requirements.lock",
        "implementation/runtime-lock.json",
        "implementation/engine/conclusion_survival.py",
        "implementation/engine/quality_orchestrator.py",
        "implementation/engine/run_customer_pack.py",
        "input/responses.csv",
        "input/codebook.json",
        "input/claims.json",
        "input/ai1_response.json",
        "input/ai2_response.json",
        "claim_request/request.json",
        "protocol/TRUSTED_EXECUTION_PROTOCOL.md",
        "inventories/implementation.json",
        "inventories/input.json",
        "inventories/claim_request.json",
        "freeze_receipt.json",
    }
)


class EvidenceArchiveBuildError(ValueError):
    """A reason-coded, fail-closed local archive-build error."""

    def __init__(self, reason_code: str, detail: str) -> None:
        self.reason_code = reason_code
        self.detail = detail
        super().__init__(f"{reason_code}: {detail}")


@dataclass(frozen=True)
class FreezeArchiveResult:
    archive_path: Path
    archive_sha256: str
    archive_content_tree_sha256: str
    job_profile: str
    package_id: str
    ledger_holdout_id: str
    profile_contract_sha256: str
    execution_holdout_id: str
    implementation_tree_sha256: str
    input_tree_sha256: str
    protocol_sha256: str
    claim_request_tree_sha256: str


@dataclass(frozen=True)
class ExecutionArchiveResult:
    archive_path: Path
    archive_sha256: str
    archive_content_tree_sha256: str
    semantic_root_sha256: str
    job_profile: str
    package_id: str
    ledger_holdout_id: str
    profile_contract_sha256: str
    execution_holdout_id: str
    freeze_artifact_sha256: str
    implementation_tree_sha256: str
    input_tree_sha256: str
    protocol_sha256: str
    claim_request_tree_sha256: str
    output_tree_sha256: str
    gate_binding: Mapping[str, Any]


@dataclass(frozen=True)
class _PackSnapshot:
    root: Path
    files: Mapping[str, bytes]
    manifest: Mapping[str, Any]
    orchestration_manifest: Mapping[str, Any]
    conclusion_manifest: Mapping[str, Any]


def _fail(code: str, detail: str) -> None:
    raise EvidenceArchiveBuildError(code, detail)


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _canonical_json_bytes(value: Any, *, newline: bool = False) -> bytes:
    try:
        payload = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        _fail("JSON_NOT_CANONICALIZABLE", str(exc))
    return payload + (b"\n" if newline else b"")


def _duplicate_rejecting_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("DUPLICATE_JSON_KEY", key)
        result[key] = value
    return result


def _load_json(payload: bytes, context: str) -> Any:
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_duplicate_rejecting_object)
    except EvidenceArchiveBuildError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _fail("JSON_INVALID", f"{context}: {exc}")


def _require_dict(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail("JSON_OBJECT_REQUIRED", context)
    return value


def _require_exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = set(value)
    if actual != expected:
        _fail("JSON_KEYS_INVALID", f"{context}: expected {sorted(expected)}, got {sorted(actual)}")


def _require_sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or HEX_64.fullmatch(value) is None:
        _fail("SHA256_INVALID", context)
    return value


def _validate_job_profile(value: str) -> str:
    if not isinstance(value, str) or value not in SUPPORTED_JOB_PROFILES:
        _fail("JOB_PROFILE_UNSUPPORTED", repr(value))
    return value


def _validate_id(value: str, context: str) -> str:
    if not isinstance(value, str) or SAFE_ID.fullmatch(value) is None:
        _fail("IDENTIFIER_INVALID", context)
    return value


def _validate_timestamp(value: str, context: str) -> datetime:
    if not isinstance(value, str) or RFC3339_UTC.fullmatch(value) is None:
        _fail("TIMESTAMP_INVALID", context)
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        _fail("TIMESTAMP_INVALID", context)
    if parsed.tzinfo != timezone.utc:
        _fail("TIMESTAMP_INVALID", context)
    return parsed


def _resolve_evaluator_profile(
    *,
    job_profile: str,
    package_id: str,
    ledger_holdout_id: str,
    workflow_commit_sha: str,
    protocol_sha256: str,
    runtime_lock_bytes: bytes,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Resolve only the evaluator-owned immutable profile and runtime contract."""

    runtime = _require_dict(_load_json(runtime_lock_bytes, "runtime-lock.json"), "runtime-lock.json")
    _require_exact_keys(
        runtime,
        {
            "schema",
            "runner_label",
            "python_implementation",
            "python_version",
            "platform",
            "machine",
            "dependency_mode",
        },
        "runtime-lock.json",
    )
    python_version = runtime.get("python_version")
    if not isinstance(python_version, str):
        _fail("RUNTIME_LOCK_INVALID", "python_version")
    try:
        detached = _evaluator_policy.get_job_profile_contract(job_profile)
    except _evaluator_policy.ExecutionArchiveVerificationError as exc:
        _fail("PROFILE_CONTRACT_REJECTED", str(exc))
    profile_digest = detached.get("profile_contract_sha256")
    profile = _require_dict(detached.get("contract"), "evaluator profile contract")
    if profile_digest != PROFILE_CONTRACT_SHA256:
        _fail("PROFILE_CONTRACT_REJECTED", "profile digest constant drift")
    if tuple(profile.get("command", ())) != FIXED_EXECUTION_COMMAND:
        _fail("PROFILE_CONTRACT_REJECTED", "execution command drift")
    if profile.get("job_profile") != job_profile:
        _fail("PROFILE_CONTRACT_REJECTED", "job profile mismatch")
    protocol_contract = _require_dict(profile.get("protocol"), "profile.protocol")
    if protocol_contract.get("sha256") != protocol_sha256:
        _fail("PROFILE_CONTRACT_REJECTED", "protocol digest mismatch")
    receipt_schemas = _require_dict(profile.get("receipt_schemas"), "profile.receipt_schemas")
    if receipt_schemas != {
        "freeze": FREEZE_SCHEMA,
        "execution": EXECUTION_SCHEMA,
        "environment": ENVIRONMENT_SCHEMA,
    }:
        _fail("PROFILE_CONTRACT_REJECTED", "receipt schema mismatch")
    profile_runtime = _require_dict(profile.get("runtime"), "profile.runtime")
    expected_runtime = {
        "schema": "csp_runtime_lock_v1",
        "runner_label": profile_runtime.get("runner_label"),
        "python_implementation": profile_runtime.get("python_implementation"),
        "python_version": str(profile_runtime.get("python_version", "")).removeprefix("Python "),
        "platform": profile_runtime.get("platform"),
        "machine": profile_runtime.get("machine"),
        "dependency_mode": profile_runtime.get("dependency_mode"),
    }
    if runtime != expected_runtime:
        _fail("RUNTIME_LOCK_INVALID", "runtime-lock.json differs from evaluator profile")
    if "Python " + python_version != profile_runtime.get("python_version"):
        _fail("RUNTIME_LOCK_INVALID", "python version")
    return profile, runtime, profile_digest


def _verify_profile_implementation(files: Mapping[str, bytes], profile: Mapping[str, Any]) -> None:
    expected_paths = set(profile.get("implementation_files", []))
    if set(files) != expected_paths:
        _fail("IMPLEMENTATION_PROFILE_PATHS", "implementation allowlist mismatch")
    hashes = _require_dict(profile.get("implementation_sha256s"), "implementation_sha256s")
    if set(hashes) != expected_paths:
        _fail("IMPLEMENTATION_PROFILE_PATHS", "implementation hash allowlist mismatch")
    for path, expected_sha256 in hashes.items():
        if _sha256_bytes(files[path]) != expected_sha256:
            _fail("IMPLEMENTATION_PROFILE_MISMATCH", path)


def _validate_archive_name(name: str) -> str:
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        _fail("PATH_UNSAFE", repr(name))
    if name != unicodedata.normalize("NFC", name):
        _fail("PATH_NOT_NFC", name)
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ":" in name:
        _fail("PATH_UNSAFE", name)
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        _fail("PATH_UNSAFE", name)
    for part in path.parts:
        if part.endswith((" ", ".")) or any(ord(character) < 32 for character in part):
            _fail("PATH_UNSAFE", name)
        if part.split(".", 1)[0].casefold() in WINDOWS_RESERVED:
            _fail("PATH_RESERVED", name)
    return path.as_posix()


def _is_reparse(stat_result: os.stat_result) -> bool:
    attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(stat_result, "st_file_attributes", 0) & attribute)


def _assert_plain_directory(path: Path, context: str) -> Path:
    try:
        status = path.lstat()
    except OSError as exc:
        _fail("DIRECTORY_UNAVAILABLE", f"{context}: {exc}")
    if stat.S_ISLNK(status.st_mode) or _is_reparse(status) or not stat.S_ISDIR(status.st_mode):
        _fail("DIRECTORY_UNSAFE", context)
    return path.resolve()


def _read_plain_file(path: Path, context: str, maximum: int = MAX_FILE_BYTES) -> bytes:
    try:
        status = path.lstat()
    except OSError as exc:
        _fail("FILE_UNAVAILABLE", f"{context}: {exc}")
    if stat.S_ISLNK(status.st_mode) or _is_reparse(status) or not stat.S_ISREG(status.st_mode):
        _fail("FILE_UNSAFE", context)
    if status.st_size > maximum:
        _fail("FILE_TOO_LARGE", context)
    try:
        payload = path.read_bytes()
        after = path.lstat()
    except OSError as exc:
        _fail("FILE_UNAVAILABLE", f"{context}: {exc}")
    if len(payload) > maximum:
        _fail("FILE_TOO_LARGE", context)
    before_identity = (status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity or len(payload) != status.st_size:
        _fail("FILE_CHANGED_DURING_READ", context)
    return payload


def _scan_plain_tree(root: Path) -> dict[str, bytes]:
    root = _assert_plain_directory(root, "pack_dir")
    files: dict[str, bytes] = {}
    folded: dict[str, str] = {}
    total = 0
    for current, directories, names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        directories.sort(key=lambda item: item.encode("utf-8"))
        names.sort(key=lambda item: item.encode("utf-8"))
        for directory in directories:
            candidate = current_path / directory
            status = candidate.lstat()
            relative = _validate_archive_name(candidate.relative_to(root).as_posix())
            if stat.S_ISLNK(status.st_mode) or _is_reparse(status) or not stat.S_ISDIR(status.st_mode):
                _fail("TREE_ENTRY_UNSAFE", relative)
        for name in names:
            candidate = current_path / name
            relative = _validate_archive_name(candidate.relative_to(root).as_posix())
            folded_name = relative.casefold()
            if folded_name in folded:
                _fail("PATH_CASEFOLD_COLLISION", f"{folded[folded_name]} and {relative}")
            folded[folded_name] = relative
            payload = _read_plain_file(candidate, relative)
            total += len(payload)
            if total > MAX_TOTAL_BYTES:
                _fail("TREE_TOO_LARGE", "pack_dir")
            files[relative] = payload
            if len(files) > MAX_PACK_FILES:
                _fail("TREE_FILE_COUNT", "pack_dir")
    return files


def _inventory(files: Mapping[str, bytes]) -> list[dict[str, Any]]:
    records = [
        {"path": path, "bytes": len(payload), "sha256": _sha256_bytes(payload)}
        for path, payload in files.items()
    ]
    return sorted(records, key=lambda record: record["path"].encode("utf-8"))


def _tree_root(files: Mapping[str, bytes]) -> str:
    return _sha256_bytes(_canonical_json_bytes(_inventory(files)))


def _validate_customer_inventory(files: Mapping[str, bytes], manifest: Mapping[str, Any]) -> None:
    artifacts = _require_dict(manifest.get("artifacts"), "customer_pack_manifest.artifacts")
    expected_paths = set(files) - {PACK_MANIFEST_PATH}
    if set(artifacts) != expected_paths:
        _fail("PACK_INVENTORY_PATHS", "customer pack artifact inventory does not match actual files")
    for path in sorted(expected_paths, key=lambda item: item.encode("utf-8")):
        record = _require_dict(artifacts[path], f"artifacts.{path}")
        _require_exact_keys(record, {"bytes", "sha256"}, f"artifacts.{path}")
        if isinstance(record["bytes"], bool) or record["bytes"] != len(files[path]):
            _fail("PACK_INVENTORY_BYTES", path)
        if _require_sha256(record["sha256"], f"artifacts.{path}.sha256") != _sha256_bytes(files[path]):
            _fail("PACK_INVENTORY_DIGEST", path)


def _validate_output_references(
    manifest: Mapping[str, Any],
    expected_names: Mapping[str, str],
    directory: str,
    files: Mapping[str, bytes],
    context: str,
) -> None:
    outputs = _require_dict(manifest.get("outputs"), f"{context}.outputs")
    expected_keys = set(expected_names) | {f"{key}_sha256" for key in expected_names}
    if set(outputs) != expected_keys:
        _fail("OUTPUT_REFERENCE_KEYS", context)
    for key, expected_name in expected_names.items():
        if outputs[key] != expected_name:
            _fail("OUTPUT_REFERENCE_NAME", f"{context}.{key}")
        path = f"{directory}/{expected_name}"
        digest = _require_sha256(outputs[f"{key}_sha256"], f"{context}.{key}_sha256")
        if digest != _sha256_bytes(files[path]):
            _fail("OUTPUT_REFERENCE_DIGEST", path)


def _snapshot_pack(pack_dir: Path) -> _PackSnapshot:
    files = _scan_plain_tree(Path(pack_dir))
    if set(files) != PACK_PATHS:
        missing = sorted(PACK_PATHS - set(files))
        extra = sorted(set(files) - PACK_PATHS)
        _fail("PACK_PROFILE_PATHS", f"missing={missing}, extra={extra}")
    manifest = _require_dict(_load_json(files[PACK_MANIFEST_PATH], PACK_MANIFEST_PATH), PACK_MANIFEST_PATH)
    if manifest.get("status") != "COMPLETE":
        _fail("PACK_STATUS", "customer pack is not COMPLETE")
    boundary = _require_dict(manifest.get("execution_boundary"), "execution_boundary")
    required_boundary = {
        "live_model_invoked": False,
        "review_artifacts_supplied_externally": True,
        "source_input_files_copied_into_pack": True,
        "data_inputs_self_contained_for_engine_rerun": True,
    }
    for key, expected in required_boundary.items():
        if boundary.get(key) is not expected:
            _fail("PACK_EXECUTION_BOUNDARY", key)
    _validate_customer_inventory(files, manifest)

    orchestration_path = "orchestration/orchestration_manifest.json"
    orchestration = _require_dict(_load_json(files[orchestration_path], orchestration_path), orchestration_path)
    if orchestration.get("status") != "ACCEPTED":
        _fail("ORCHESTRATION_STATUS", "orchestration is not ACCEPTED")
    _validate_output_references(orchestration, ORCHESTRATION_OUTPUTS, "orchestration", files, "orchestration")

    conclusion_path = "conclusion_pack/audit_manifest.json"
    conclusion = _require_dict(_load_json(files[conclusion_path], conclusion_path), conclusion_path)
    conclusion_outputs = _require_dict(conclusion.get("outputs"), "conclusion.outputs")
    if conclusion_outputs != CONCLUSION_OUTPUTS:
        _fail("OUTPUT_REFERENCE_NAME", "conclusion.outputs")
    conclusion_hashes = _require_dict(conclusion.get("output_hashes"), "conclusion.output_hashes")
    expected_hash_keys = {f"{key}_sha256" for key in CONCLUSION_OUTPUTS}
    if set(conclusion_hashes) != expected_hash_keys:
        _fail("OUTPUT_REFERENCE_KEYS", "conclusion.output_hashes")
    for key, name in CONCLUSION_OUTPUTS.items():
        digest = _require_sha256(conclusion_hashes[f"{key}_sha256"], f"conclusion.{key}")
        if digest != _sha256_bytes(files[f"conclusion_pack/{name}"]):
            _fail("OUTPUT_REFERENCE_DIGEST", f"conclusion_pack/{name}")

    source_hashes = _require_dict(manifest.get("source_input_hashes"), "source_input_hashes")
    _require_exact_keys(
        source_hashes,
        {"responses_sha256", "codebook_sha256", "claims_sha256"},
        "source_input_hashes",
    )
    source_paths = {
        "responses_sha256": "orchestration/source_responses.csv",
        "codebook_sha256": "orchestration/source_codebook.json",
        "claims_sha256": "orchestration/source_claims.json",
    }
    orchestration_source_hashes = _require_dict(
        orchestration.get("source_input_hashes"), "orchestration.source_input_hashes"
    )
    if orchestration_source_hashes != source_hashes:
        _fail("SOURCE_HASH_BINDING", "customer and orchestration manifests differ")
    for key, path in source_paths.items():
        if _require_sha256(source_hashes[key], key) != _sha256_bytes(files[path]):
            _fail("SOURCE_HASH_BINDING", path)
    if _require_sha256(conclusion.get("claims_sha256"), "conclusion.claims_sha256") != source_hashes["claims_sha256"]:
        _fail("CONCLUSION_INPUT_BINDING", "claims")
    production_digest = _sha256_bytes(files["orchestration/production_input.csv"])
    if _require_sha256(conclusion.get("survey_sha256"), "conclusion.survey_sha256") != production_digest:
        _fail("CONCLUSION_INPUT_BINDING", "production input")
    return _PackSnapshot(
        root=Path(pack_dir).resolve(),
        files=files,
        manifest=manifest,
        orchestration_manifest=orchestration,
        conclusion_manifest=conclusion,
    )


def _assert_no_obvious_secret(payload: bytes, context: str) -> None:
    lowered = payload.lower()
    markers = (
        b"-----begin private key-----",
        b"authorization: bearer ",
        b'"api_key"',
        b'"apikey"',
        b'"access_token"',
        b'"password"',
        b'"secret"',
    )
    if any(marker in lowered for marker in markers):
        _fail("SECRET_MARKER_FORBIDDEN", context)


def _validate_claim_request_bytes(
    payload: bytes,
    *,
    job_profile: str,
    profile_contract_sha256: str,
    package_id: str,
    ledger_holdout_id: str,
    claims_bytes: bytes,
    freeze_created_at: str,
) -> None:
    request = _require_dict(_load_json(payload, "claim request"), "claim request")
    if payload != _canonical_json_bytes(request):
        _fail("CLAIM_REQUEST_INVALID", "request.json must be canonical JSON without newline")
    _require_exact_keys(
        request,
        {
            "schema",
            "job_profile",
            "profile_contract_sha256",
            "package_id",
            "ledger_holdout_id",
            "claims_sha256",
            "requested_at",
        },
        "claim request",
    )
    if (
        request.get("schema") != "trusted_job_request_v1"
        or request.get("job_profile") != job_profile
        or request.get("profile_contract_sha256") != profile_contract_sha256
        or request.get("package_id") != package_id
        or request.get("ledger_holdout_id") != ledger_holdout_id
        or request.get("claims_sha256") != _sha256_bytes(claims_bytes)
    ):
        _fail("CLAIM_REQUEST_INVALID", "request binding")
    requested_at = _validate_timestamp(request.get("requested_at"), "claim request requested_at")
    if requested_at > _validate_timestamp(freeze_created_at, "freeze created_at"):
        _fail("TIMESTAMP_ORDER", "claim request follows freeze")


def _snapshot_external(path: Path, expected_name: str, context: str) -> bytes:
    path = Path(path)
    if path.name != expected_name:
        _fail("FILE_NAME_INVALID", f"{context} must be named {expected_name}")
    payload = _read_plain_file(path, context)
    if not payload:
        _fail("FILE_EMPTY", context)
    _assert_no_obvious_secret(payload, context)
    return payload


def _protocol_bytes() -> bytes:
    return _read_plain_file(PROTOCOL_PATH, "TRUSTED_EXECUTION_PROTOCOL.md", 2 * 1024 * 1024)


def _freeze_trees(
    pack: _PackSnapshot,
    runner_bytes: bytes,
    dependency_lock_bytes: bytes,
    runtime_lock_bytes: bytes,
    claim_request_bytes: bytes,
) -> tuple[dict[str, bytes], dict[str, bytes], dict[str, bytes], bytes]:
    implementation = {
        "tools/run_frozen_holdout.py": runner_bytes,
        "requirements.lock": dependency_lock_bytes,
        "runtime-lock.json": runtime_lock_bytes,
        "engine/conclusion_survival.py": pack.files["implementation/conclusion_survival.py"],
        "engine/quality_orchestrator.py": pack.files["implementation/quality_orchestrator.py"],
        "engine/run_customer_pack.py": pack.files["implementation/run_customer_pack.py"],
    }
    input_files = {
        "responses.csv": pack.files["orchestration/source_responses.csv"],
        "codebook.json": pack.files["orchestration/source_codebook.json"],
        "claims.json": pack.files["orchestration/source_claims.json"],
        "ai1_response.json": pack.files["orchestration/ai1_response.json"],
        "ai2_response.json": pack.files["orchestration/ai2_response.json"],
    }
    claim_request = {"request.json": claim_request_bytes}
    return implementation, input_files, claim_request, _protocol_bytes()


def _holdout_id(
    job_profile: str,
    profile_contract_sha256: str,
    package_id: str,
    ledger_holdout_id: str,
    nonce_hex: str,
    implementation_root: str,
    input_root: str,
    protocol_digest: str,
    claim_request_root: str,
) -> str:
    identity_binding = _canonical_json_bytes(
        {
            "job_profile": job_profile,
            "profile_contract_sha256": profile_contract_sha256,
            "package_id": package_id,
            "ledger_holdout_id": ledger_holdout_id,
        }
    )
    digest = hashlib.sha256(HOLDOUT_DOMAIN + b"\x00" + identity_binding + b"\x00")
    for value in (nonce_hex, implementation_root, input_root, protocol_digest, claim_request_root):
        digest.update(bytes.fromhex(value))
    return "h_" + digest.hexdigest()


def _deterministic_zip(entries: Mapping[str, bytes]) -> bytes:
    if not entries or len(entries) > MAX_ARCHIVE_FILES:
        _fail("ARCHIVE_FILE_COUNT", str(len(entries)))
    folded: dict[str, str] = {}
    total = 0
    normalized: dict[str, bytes] = {}
    for name, payload in entries.items():
        safe = _validate_archive_name(name)
        if safe != name:
            _fail("PATH_NOT_CANONICAL", name)
        collision = folded.get(name.casefold())
        if collision is not None:
            _fail("PATH_CASEFOLD_COLLISION", f"{collision} and {name}")
        folded[name.casefold()] = name
        if not isinstance(payload, bytes) or len(payload) > MAX_FILE_BYTES:
            _fail("ARCHIVE_MEMBER_INVALID", name)
        total += len(payload)
        if total > MAX_TOTAL_BYTES:
            _fail("ARCHIVE_TOO_LARGE", str(total))
        normalized[name] = payload
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED, strict_timestamps=True) as archive:
        for name in sorted(normalized, key=lambda item: item.encode("utf-8")):
            info = zipfile.ZipInfo(name, ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.flag_bits = 0x800
            archive.writestr(info, normalized[name])
    return buffer.getvalue()


def _publish_archive(payload: bytes, destination: Path, forbidden_roots: Sequence[Path]) -> Path:
    destination = Path(destination)
    if destination.suffix.lower() != ".zip":
        _fail("ARCHIVE_EXTENSION", str(destination))
    if destination.exists():
        _fail("OUTPUT_EXISTS", str(destination))
    parent = _assert_plain_directory(destination.parent, "archive output parent")
    resolved = (parent / destination.name).resolve(strict=False)
    for root in forbidden_roots:
        checked = Path(root).resolve()
        if resolved == checked or checked in resolved.parents:
            _fail("OUTPUT_INSIDE_INPUT", str(destination))
    temporary: Path | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=parent)
        temporary = Path(temporary_name)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, resolved)
        except FileExistsError:
            _fail("OUTPUT_EXISTS", str(destination))
        except OSError as exc:
            _fail("OUTPUT_PUBLICATION_FAILED", str(exc))
        temporary.unlink()
        temporary = None
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
    return resolved


def _read_deterministic_zip(path: Path) -> tuple[bytes, dict[str, bytes]]:
    archive_bytes = _read_plain_file(Path(path), "freeze.evidence.zip", MAX_TOTAL_BYTES)
    entries: dict[str, bytes] = {}
    folded: dict[str, str] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
            infos = archive.infolist()
            if not infos or len(infos) > MAX_ARCHIVE_FILES:
                _fail("ARCHIVE_FILE_COUNT", str(len(infos)))
            names = [info.filename for info in infos]
            if names != sorted(names, key=lambda item: item.encode("utf-8")):
                _fail("ZIP_MEMBER_ORDER", "freeze archive is not canonical")
            for info in infos:
                name = _validate_archive_name(info.filename)
                if info.is_dir() or info.flag_bits & 0x1:
                    _fail("ZIP_MEMBER_UNSAFE", name)
                if info.date_time != ZIP_TIMESTAMP or info.compress_type != zipfile.ZIP_STORED:
                    _fail("ZIP_NOT_DETERMINISTIC", name)
                mode = (info.external_attr >> 16) & 0xFFFF
                if info.create_system != 3 or mode != (stat.S_IFREG | 0o644):
                    _fail("ZIP_METADATA_INVALID", name)
                if info.file_size > MAX_FILE_BYTES or info.compress_size != info.file_size:
                    _fail("ZIP_MEMBER_TOO_LARGE", name)
                if name in entries or name.casefold() in folded:
                    _fail("ZIP_DUPLICATE_PATH", name)
                folded[name.casefold()] = name
                payload = archive.read(info)
                total += len(payload)
                if total > MAX_TOTAL_BYTES:
                    _fail("ARCHIVE_TOO_LARGE", str(total))
                entries[name] = payload
    except EvidenceArchiveBuildError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        _fail("ZIP_INVALID", str(exc))
    if _deterministic_zip(entries) != archive_bytes:
        _fail("ZIP_NOT_CANONICAL", "freeze archive bytes differ from canonical encoding")
    return archive_bytes, entries


def _prefixed_tree(entries: Mapping[str, bytes], prefix: str) -> dict[str, bytes]:
    marker = prefix + "/"
    return {name[len(marker) :]: payload for name, payload in entries.items() if name.startswith(marker)}


def _validate_inventory_bytes(payload: bytes, files: Mapping[str, bytes], context: str) -> None:
    expected = _canonical_json_bytes(_inventory(files))
    if payload != expected:
        _fail("INVENTORY_MISMATCH", context)


def _parse_freeze_archive(path: Path) -> tuple[bytes, dict[str, bytes], dict[str, Any]]:
    archive_bytes, entries = _read_deterministic_zip(path)
    if set(entries) != FREEZE_STATIC_PATHS:
        _fail("FREEZE_MEMBER_ALLOWLIST", f"missing={sorted(FREEZE_STATIC_PATHS-set(entries))}, extra={sorted(set(entries)-FREEZE_STATIC_PATHS)}")
    implementation = _prefixed_tree(entries, "implementation")
    input_files = _prefixed_tree(entries, "input")
    claim_request = _prefixed_tree(entries, "claim_request")
    _validate_inventory_bytes(entries["inventories/implementation.json"], implementation, "implementation")
    _validate_inventory_bytes(entries["inventories/input.json"], input_files, "input")
    _validate_inventory_bytes(entries["inventories/claim_request.json"], claim_request, "claim_request")
    receipt = _require_dict(_load_json(entries["freeze_receipt.json"], "freeze_receipt.json"), "freeze_receipt.json")
    _require_exact_keys(
        receipt,
        {
            "schema",
            "job_profile",
            "profile_contract_sha256",
            "package_id",
            "ledger_holdout_id",
            "execution_holdout_id",
            "nonce_hex",
            "implementation_tree_sha256",
            "input_tree_sha256",
            "protocol_sha256",
            "claim_request_tree_sha256",
            "dependency_lock_sha256",
            "runtime_lock_sha256",
            "workflow_commit_sha",
            "created_at",
        },
        "freeze_receipt",
    )
    if receipt["schema"] != FREEZE_SCHEMA:
        _fail("FREEZE_SCHEMA", str(receipt["schema"]))
    _validate_job_profile(receipt["job_profile"])
    _validate_id(receipt["package_id"], "freeze package_id")
    _validate_id(receipt["ledger_holdout_id"], "freeze ledger_holdout_id")
    nonce = receipt["nonce_hex"]
    if not isinstance(nonce, str) or HEX_64.fullmatch(nonce) is None:
        _fail("NONCE_INVALID", "freeze nonce")
    if not isinstance(receipt["workflow_commit_sha"], str) or HEX_40.fullmatch(receipt["workflow_commit_sha"]) is None:
        _fail("COMMIT_SHA_INVALID", "freeze workflow commit")
    _validate_timestamp(receipt["created_at"], "freeze created_at")
    profile, _runtime, profile_digest = _resolve_evaluator_profile(
        job_profile=receipt["job_profile"],
        package_id=receipt["package_id"],
        ledger_holdout_id=receipt["ledger_holdout_id"],
        workflow_commit_sha=receipt["workflow_commit_sha"],
        protocol_sha256=_sha256_bytes(entries["protocol/TRUSTED_EXECUTION_PROTOCOL.md"]),
        runtime_lock_bytes=implementation["runtime-lock.json"],
    )
    if receipt["profile_contract_sha256"] != profile_digest:
        _fail("PROFILE_CONTRACT_REJECTED", "freeze receipt profile digest")
    _verify_profile_implementation(implementation, profile)
    if set(input_files) != set(profile["input_files"]):
        _fail("INPUT_PROFILE_PATHS", "freeze input allowlist")
    if set(claim_request) != set(profile["claim_request_files"]):
        _fail("CLAIM_REQUEST_PROFILE_PATHS", "freeze claim request allowlist")
    _validate_claim_request_bytes(
        claim_request["request.json"],
        job_profile=receipt["job_profile"],
        profile_contract_sha256=profile_digest,
        package_id=receipt["package_id"],
        ledger_holdout_id=receipt["ledger_holdout_id"],
        claims_bytes=input_files["claims.json"],
        freeze_created_at=receipt["created_at"],
    )
    roots = {
        "implementation_tree_sha256": _tree_root(implementation),
        "input_tree_sha256": _tree_root(input_files),
        "protocol_sha256": _sha256_bytes(entries["protocol/TRUSTED_EXECUTION_PROTOCOL.md"]),
        "claim_request_tree_sha256": _tree_root(claim_request),
    }
    for key, actual in roots.items():
        if _require_sha256(receipt[key], key) != actual:
            _fail("FREEZE_ROOT_MISMATCH", key)
    if receipt["dependency_lock_sha256"] != _sha256_bytes(implementation["requirements.lock"]):
        _fail("FREEZE_ROOT_MISMATCH", "dependency_lock_sha256")
    if receipt["runtime_lock_sha256"] != _sha256_bytes(implementation["runtime-lock.json"]):
        _fail("FREEZE_ROOT_MISMATCH", "runtime_lock_sha256")
    expected_holdout = _holdout_id(
        receipt["job_profile"],
        profile_digest,
        receipt["package_id"],
        receipt["ledger_holdout_id"],
        nonce,
        roots["implementation_tree_sha256"],
        roots["input_tree_sha256"],
        roots["protocol_sha256"],
        roots["claim_request_tree_sha256"],
    )
    if receipt["execution_holdout_id"] != expected_holdout:
        _fail("HOLDOUT_ID_MISMATCH", "freeze execution_holdout_id")
    return archive_bytes, entries, receipt


def _gate_binding_from_snapshot(
    pack: _PackSnapshot,
    anchor_bytes: bytes,
    package_id: str,
    ledger_holdout_id: str,
) -> dict[str, Any]:
    anchor = _require_dict(_load_json(anchor_bytes, "customer pack anchor"), "customer pack anchor")
    _require_exact_keys(
        anchor,
        {
            "anchor_version",
            "customer_pack_manifest_sha256",
            "artifact_inventory_sha256",
            "recording_instruction",
        },
        "customer pack anchor",
    )
    manifest_digest = _sha256_bytes(pack.files[PACK_MANIFEST_PATH])
    inventory_digest = _sha256_bytes(_canonical_json_bytes(pack.manifest["artifacts"]))
    if _require_sha256(anchor["customer_pack_manifest_sha256"], "anchor manifest digest") != manifest_digest:
        _fail("ANCHOR_BINDING", "customer pack manifest")
    if _require_sha256(anchor["artifact_inventory_sha256"], "anchor inventory digest") != inventory_digest:
        _fail("ANCHOR_BINDING", "artifact inventory")
    source_hashes = {
        "responses_sha256": _sha256_bytes(pack.files["orchestration/source_responses.csv"]),
        "codebook_sha256": _sha256_bytes(pack.files["orchestration/source_codebook.json"]),
        "claims_sha256": _sha256_bytes(pack.files["orchestration/source_claims.json"]),
    }
    source_bundle = _require_sha256(
        pack.manifest.get("full_normalized_bundle_sha256"),
        "full_normalized_bundle_sha256",
    )
    return {
        "package_id": package_id,
        "ledger_holdout_id": ledger_holdout_id,
        "manifest_sha256": manifest_digest,
        "result_sha256": _sha256_bytes(pack.files["conclusion_pack/conclusion_results.json"]),
        "anchor_sha256": _sha256_bytes(anchor_bytes),
        "source_bundle_sha256": source_bundle,
        "source_input_hashes": source_hashes,
        "artifact_inventory_sha256": inventory_digest,
    }


def compute_gate_binding(
    pack_dir: Path,
    anchor_path: Path,
    *,
    package_id: str,
    ledger_holdout_id: str,
) -> dict[str, Any]:
    """Recompute the ledger/package binding from actual output and anchor bytes."""

    _validate_id(package_id, "package_id")
    _validate_id(ledger_holdout_id, "ledger_holdout_id")
    pack = _snapshot_pack(Path(pack_dir))
    expected_anchor = f"{pack.root.name}.anchor.json"
    anchor_path = Path(anchor_path)
    if anchor_path.resolve().parent != pack.root.parent:
        _fail("ANCHOR_LOCATION", "customer pack anchor must be the pack's sibling")
    anchor_bytes = _snapshot_external(anchor_path, expected_anchor, "customer pack anchor")
    return _gate_binding_from_snapshot(pack, anchor_bytes, package_id, ledger_holdout_id)


def build_freeze_archive(
    pack_dir: Path,
    output_zip: Path,
    *,
    runner_path: Path,
    dependency_lock_path: Path,
    runtime_lock_path: Path,
    claim_request_path: Path,
    job_profile: str,
    package_id: str,
    ledger_holdout_id: str,
    workflow_commit_sha: str,
    freeze_nonce_hex: str,
    created_at: str,
) -> FreezeArchiveResult:
    """Create the deterministic pre-outcome freeze archive for one fixed profile."""

    _validate_job_profile(job_profile)
    _validate_id(package_id, "package_id")
    _validate_id(ledger_holdout_id, "ledger_holdout_id")
    if not isinstance(workflow_commit_sha, str) or HEX_40.fullmatch(workflow_commit_sha) is None:
        _fail("COMMIT_SHA_INVALID", "workflow_commit_sha")
    if not isinstance(freeze_nonce_hex, str) or HEX_64.fullmatch(freeze_nonce_hex) is None:
        _fail("NONCE_INVALID", "freeze_nonce_hex")
    _validate_timestamp(created_at, "created_at")
    pack = _snapshot_pack(Path(pack_dir))
    runner = _snapshot_external(Path(runner_path), "run_frozen_holdout.py", "frozen runner")
    lock = _snapshot_external(Path(dependency_lock_path), "requirements.lock", "dependency lock")
    runtime_lock = _snapshot_external(Path(runtime_lock_path), "runtime-lock.json", "runtime lock")
    claim_request = _snapshot_external(Path(claim_request_path), "request.json", "claim request")
    protocol = _protocol_bytes()
    protocol_digest = _sha256_bytes(protocol)
    profile, _runtime, profile_digest = _resolve_evaluator_profile(
        job_profile=job_profile,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        workflow_commit_sha=workflow_commit_sha,
        protocol_sha256=protocol_digest,
        runtime_lock_bytes=runtime_lock,
    )
    _validate_claim_request_bytes(
        claim_request,
        job_profile=job_profile,
        profile_contract_sha256=profile_digest,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        claims_bytes=pack.files["orchestration/source_claims.json"],
        freeze_created_at=created_at,
    )
    implementation, input_files, request_files, protocol = _freeze_trees(
        pack, runner, lock, runtime_lock, claim_request
    )
    _verify_profile_implementation(implementation, profile)
    implementation_root = _tree_root(implementation)
    input_root = _tree_root(input_files)
    request_root = _tree_root(request_files)
    holdout = _holdout_id(
        job_profile,
        profile_digest,
        package_id,
        ledger_holdout_id,
        freeze_nonce_hex,
        implementation_root,
        input_root,
        protocol_digest,
        request_root,
    )
    receipt = {
        "schema": FREEZE_SCHEMA,
        "job_profile": job_profile,
        "profile_contract_sha256": profile_digest,
        "package_id": package_id,
        "ledger_holdout_id": ledger_holdout_id,
        "execution_holdout_id": holdout,
        "nonce_hex": freeze_nonce_hex,
        "implementation_tree_sha256": implementation_root,
        "input_tree_sha256": input_root,
        "protocol_sha256": protocol_digest,
        "claim_request_tree_sha256": request_root,
        "dependency_lock_sha256": _sha256_bytes(lock),
        "runtime_lock_sha256": _sha256_bytes(runtime_lock),
        "workflow_commit_sha": workflow_commit_sha,
        "created_at": created_at,
    }
    entries: dict[str, bytes] = {
        **{f"implementation/{path}": payload for path, payload in implementation.items()},
        **{f"input/{path}": payload for path, payload in input_files.items()},
        **{f"claim_request/{path}": payload for path, payload in request_files.items()},
        "protocol/TRUSTED_EXECUTION_PROTOCOL.md": protocol,
        "inventories/implementation.json": _canonical_json_bytes(_inventory(implementation)),
        "inventories/input.json": _canonical_json_bytes(_inventory(input_files)),
        "inventories/claim_request.json": _canonical_json_bytes(_inventory(request_files)),
        "freeze_receipt.json": _canonical_json_bytes(receipt, newline=True),
    }
    if set(entries) != FREEZE_STATIC_PATHS:
        _fail("INTERNAL_FREEZE_ALLOWLIST", "builder emitted an unexpected path")
    archive_bytes = _deterministic_zip(entries)
    destination = _publish_archive(
        archive_bytes,
        Path(output_zip),
        (
            pack.root,
            Path(runner_path),
            Path(dependency_lock_path),
            Path(runtime_lock_path),
            Path(claim_request_path),
        ),
    )
    return FreezeArchiveResult(
        archive_path=destination,
        archive_sha256=_sha256_bytes(archive_bytes),
        archive_content_tree_sha256=_tree_root(entries),
        job_profile=job_profile,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        profile_contract_sha256=profile_digest,
        execution_holdout_id=holdout,
        implementation_tree_sha256=implementation_root,
        input_tree_sha256=input_root,
        protocol_sha256=protocol_digest,
        claim_request_tree_sha256=request_root,
    )


def build_execution_archive(
    pack_dir: Path,
    freeze_archive_path: Path,
    anchor_path: Path,
    output_zip: Path,
    *,
    job_profile: str,
    package_id: str,
    ledger_holdout_id: str,
    expected_gate_binding: Mapping[str, Any],
    execution_nonce_hex: str,
    python_implementation: str,
    python_version: str,
    platform: str,
    machine: str,
    process_exit_code: int,
    started_at: str,
    finished_at: str,
    stdout_bytes: bytes = b"",
    stderr_bytes: bytes = b"",
) -> ExecutionArchiveResult:
    """Create one local run archive bound to an already-built freeze archive."""

    _validate_job_profile(job_profile)
    _validate_id(package_id, "package_id")
    _validate_id(ledger_holdout_id, "ledger_holdout_id")
    if not isinstance(execution_nonce_hex, str) or HEX_64.fullmatch(execution_nonce_hex) is None:
        _fail("NONCE_INVALID", "execution_nonce_hex")
    started = _validate_timestamp(started_at, "started_at")
    finished = _validate_timestamp(finished_at, "finished_at")
    if finished <= started:
        _fail("TIMESTAMP_ORDER", "finished_at must follow started_at")
    if not isinstance(python_version, str) or not python_version.strip() or len(python_version) > 200:
        _fail("PYTHON_VERSION_INVALID", "python_version")
    if any(ord(character) < 32 for character in python_version):
        _fail("PYTHON_VERSION_INVALID", "python_version")
    if isinstance(process_exit_code, bool) or process_exit_code != 0:
        _fail("EXIT_CODE_INVALID", "process_exit_code")
    for payload, context in ((stdout_bytes, "stdout"), (stderr_bytes, "stderr")):
        if not isinstance(payload, bytes) or len(payload) > MAX_LOG_BYTES:
            _fail("LOG_INVALID", context)

    pack = _snapshot_pack(Path(pack_dir))
    freeze_bytes, freeze_entries, freeze_receipt = _parse_freeze_archive(Path(freeze_archive_path))
    if freeze_receipt["job_profile"] != job_profile:
        _fail("FREEZE_BINDING", "job_profile")
    if freeze_receipt["package_id"] != package_id:
        _fail("FREEZE_BINDING", "package_id")
    if freeze_receipt["ledger_holdout_id"] != ledger_holdout_id:
        _fail("FREEZE_BINDING", "ledger_holdout_id")
    freeze_created = _validate_timestamp(freeze_receipt["created_at"], "freeze created_at")
    if started <= freeze_created:
        _fail("TIMESTAMP_ORDER", "execution must start after freeze creation")
    if freeze_entries["protocol/TRUSTED_EXECUTION_PROTOCOL.md"] != _protocol_bytes():
        _fail("PROTOCOL_DRIFT", "freeze protocol differs from local reviewed protocol")

    pack_to_freeze = {
        "implementation/conclusion_survival.py": "implementation/engine/conclusion_survival.py",
        "implementation/quality_orchestrator.py": "implementation/engine/quality_orchestrator.py",
        "implementation/run_customer_pack.py": "implementation/engine/run_customer_pack.py",
        "orchestration/source_responses.csv": "input/responses.csv",
        "orchestration/source_codebook.json": "input/codebook.json",
        "orchestration/source_claims.json": "input/claims.json",
        "orchestration/ai1_response.json": "input/ai1_response.json",
        "orchestration/ai2_response.json": "input/ai2_response.json",
    }
    for pack_path, freeze_path in pack_to_freeze.items():
        if pack.files[pack_path] != freeze_entries[freeze_path]:
            _fail("FROZEN_BYTES_MISMATCH", pack_path)

    anchor_bytes = _snapshot_external(
        Path(anchor_path),
        f"{pack.root.name}.anchor.json",
        "customer pack anchor",
    )
    actual_gate_binding = _gate_binding_from_snapshot(
        pack,
        anchor_bytes,
        package_id,
        ledger_holdout_id,
    )
    if not isinstance(expected_gate_binding, Mapping):
        _fail("GATE_BINDING_INVALID", "expected_gate_binding must be an object")
    expected_binding_object = _require_dict(dict(expected_gate_binding), "expected_gate_binding")
    if expected_binding_object != actual_gate_binding:
        _fail("GATE_BINDING_MISMATCH", "explicit expected binding differs from output bytes")

    implementation = _prefixed_tree(freeze_entries, "implementation")
    input_files = _prefixed_tree(freeze_entries, "input")
    claim_request = _prefixed_tree(freeze_entries, "claim_request")
    output_files = dict(pack.files)
    output_files["customer_pack.anchor.json"] = anchor_bytes
    output_root = _tree_root(output_files)
    dependency_lock_digest = _sha256_bytes(implementation["requirements.lock"])
    runtime_lock_digest = _sha256_bytes(implementation["runtime-lock.json"])
    profile, _runtime_lock, profile_digest = _resolve_evaluator_profile(
        job_profile=job_profile,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        workflow_commit_sha=freeze_receipt["workflow_commit_sha"],
        protocol_sha256=freeze_receipt["protocol_sha256"],
        runtime_lock_bytes=implementation["runtime-lock.json"],
    )
    runtime = _require_dict(profile["runtime"], "profile.runtime")
    expected_runtime_observation = {
        "python_implementation": runtime["python_implementation"],
        "python_version": runtime["python_version"],
        "platform": runtime["platform"],
        "machine": runtime["machine"],
    }
    actual_runtime_observation = {
        "python_implementation": python_implementation,
        "python_version": python_version,
        "platform": platform,
        "machine": machine,
    }
    if actual_runtime_observation != expected_runtime_observation:
        _fail("RUNTIME_OBSERVATION_MISMATCH", "explicit run metadata differs from profile")
    if execution_nonce_hex == freeze_receipt["nonce_hex"]:
        _fail("NONCE_REUSE", "execution nonce equals freeze nonce")
    receipt = {
        "schema": EXECUTION_SCHEMA,
        "job_profile": job_profile,
        "profile_contract_sha256": profile_digest,
        "package_id": package_id,
        "ledger_holdout_id": ledger_holdout_id,
        "execution_holdout_id": freeze_receipt["execution_holdout_id"],
        "freeze_artifact_sha256": _sha256_bytes(freeze_bytes),
        "implementation_tree_sha256": freeze_receipt["implementation_tree_sha256"],
        "input_tree_sha256": freeze_receipt["input_tree_sha256"],
        "protocol_sha256": freeze_receipt["protocol_sha256"],
        "claim_request_tree_sha256": freeze_receipt["claim_request_tree_sha256"],
        "output_tree_sha256": output_root,
        "dependency_lock_sha256": dependency_lock_digest,
        "runtime_lock_sha256": runtime_lock_digest,
        "execution_nonce_hex": execution_nonce_hex,
        "command": list(FIXED_EXECUTION_COMMAND),
        "python_version": python_version,
        "process_exit_code": process_exit_code,
        "started_at": started_at,
        "finished_at": finished_at,
        "gate_binding": actual_gate_binding,
    }
    environment_receipt = {
        "schema": ENVIRONMENT_SCHEMA,
        "job_profile": job_profile,
        "profile_contract_sha256": profile_digest,
        "package_id": package_id,
        "ledger_holdout_id": ledger_holdout_id,
        "execution_nonce_hex": execution_nonce_hex,
        "command": list(FIXED_EXECUTION_COMMAND),
        "python_implementation": python_implementation,
        "python_version": python_version,
        "platform": platform,
        "machine": machine,
        "dependency_lock_sha256": dependency_lock_digest,
        "runtime_lock_sha256": runtime_lock_digest,
        "process_exit_code": process_exit_code,
        "started_at": started_at,
        "finished_at": finished_at,
    }
    entries: dict[str, bytes] = {
        "run_receipt.json": _canonical_json_bytes(receipt, newline=True),
        "environment_receipt.json": _canonical_json_bytes(environment_receipt, newline=True),
        "freeze.evidence.zip": freeze_bytes,
        "logs/stdout.bin": stdout_bytes,
        "logs/stderr.bin": stderr_bytes,
        "protocol/TRUSTED_EXECUTION_PROTOCOL.md": freeze_entries["protocol/TRUSTED_EXECUTION_PROTOCOL.md"],
        **{f"implementation/{path}": payload for path, payload in implementation.items()},
        **{f"input/{path}": payload for path, payload in input_files.items()},
        **{f"claim_request/{path}": payload for path, payload in claim_request.items()},
        **{f"output/{path}": payload for path, payload in output_files.items()},
    }
    expected_run_paths = {
        "run_receipt.json",
        "environment_receipt.json",
        "freeze.evidence.zip",
        "logs/stdout.bin",
        "logs/stderr.bin",
        "protocol/TRUSTED_EXECUTION_PROTOCOL.md",
        *{f"implementation/{path}" for path in profile["implementation_files"]},
        *{f"input/{path}" for path in profile["input_files"]},
        *{f"claim_request/{path}" for path in profile["claim_request_files"]},
        *{f"output/{path}" for path in profile["output_files"]},
    }
    if set(entries) != expected_run_paths:
        _fail("INTERNAL_RUN_ALLOWLIST", "builder emitted an unexpected path")
    archive_bytes = _deterministic_zip(entries)
    semantic_payload = {
        "job_profile": job_profile,
        "profile_contract_sha256": profile_digest,
        "package_id": package_id,
        "ledger_holdout_id": ledger_holdout_id,
        "execution_holdout_id": freeze_receipt["execution_holdout_id"],
        "freeze_artifact_sha256": _sha256_bytes(freeze_bytes),
        "implementation_tree_sha256": freeze_receipt["implementation_tree_sha256"],
        "input_tree_sha256": freeze_receipt["input_tree_sha256"],
        "protocol_sha256": freeze_receipt["protocol_sha256"],
        "claim_request_tree_sha256": freeze_receipt["claim_request_tree_sha256"],
        "output_tree_sha256": output_root,
        "dependency_lock_sha256": dependency_lock_digest,
        "runtime_lock_sha256": runtime_lock_digest,
        "workflow_commit_sha": freeze_receipt["workflow_commit_sha"],
        "gate_binding": actual_gate_binding,
        "gate_binding_sha256": _sha256_bytes(_canonical_json_bytes(actual_gate_binding)),
        "command": list(FIXED_EXECUTION_COMMAND),
        "python_version": python_version,
        "process_exit_code": 0,
    }
    destination = _publish_archive(
        archive_bytes,
        Path(output_zip),
        (pack.root, Path(freeze_archive_path), Path(anchor_path)),
    )
    return ExecutionArchiveResult(
        archive_path=destination,
        archive_sha256=_sha256_bytes(archive_bytes),
        archive_content_tree_sha256=_tree_root(entries),
        semantic_root_sha256=_sha256_bytes(_canonical_json_bytes(semantic_payload)),
        job_profile=job_profile,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        profile_contract_sha256=profile_digest,
        execution_holdout_id=freeze_receipt["execution_holdout_id"],
        freeze_artifact_sha256=_sha256_bytes(freeze_bytes),
        implementation_tree_sha256=freeze_receipt["implementation_tree_sha256"],
        input_tree_sha256=freeze_receipt["input_tree_sha256"],
        protocol_sha256=freeze_receipt["protocol_sha256"],
        claim_request_tree_sha256=freeze_receipt["claim_request_tree_sha256"],
        output_tree_sha256=output_root,
        gate_binding=actual_gate_binding,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    freeze = subparsers.add_parser("freeze")
    freeze.add_argument("--pack-dir", type=Path, required=True)
    freeze.add_argument("--output-zip", type=Path, required=True)
    freeze.add_argument("--runner", type=Path, required=True)
    freeze.add_argument("--dependency-lock", type=Path, required=True)
    freeze.add_argument("--runtime-lock", type=Path, required=True)
    freeze.add_argument("--claim-request", type=Path, required=True)
    freeze.add_argument("--job-profile", required=True, choices=sorted(SUPPORTED_JOB_PROFILES))
    freeze.add_argument("--package-id", required=True)
    freeze.add_argument("--ledger-holdout-id", required=True)
    freeze.add_argument("--workflow-commit-sha", required=True)
    freeze.add_argument("--freeze-nonce-hex", required=True)
    freeze.add_argument("--created-at", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.action == "freeze":
            result = build_freeze_archive(
                args.pack_dir,
                args.output_zip,
                runner_path=args.runner,
                dependency_lock_path=args.dependency_lock,
                runtime_lock_path=args.runtime_lock,
                claim_request_path=args.claim_request,
                job_profile=args.job_profile,
                package_id=args.package_id,
                ledger_holdout_id=args.ledger_holdout_id,
                workflow_commit_sha=args.workflow_commit_sha,
                freeze_nonce_hex=args.freeze_nonce_hex,
                created_at=args.created_at,
            )
        else:  # pragma: no cover - argparse makes this unreachable
            _fail("ACTION_INVALID", args.action)
    except EvidenceArchiveBuildError as exc:
        print(_canonical_json_bytes({"status": "REJECTED", "reason_code": exc.reason_code}, newline=True).decode("utf-8"), end="")
        return 2
    print(
        _canonical_json_bytes(
            {
                "status": "BUILT_LOCAL_ONLY_NOT_ATTESTED",
                "archive_path": str(result.archive_path),
                "archive_sha256": result.archive_sha256,
                "execution_holdout_id": result.execution_holdout_id,
            },
            newline=True,
        ).decode("utf-8"),
        end="",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
