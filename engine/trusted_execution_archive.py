"""Recompute trusted freeze and execution evidence from safe ZIP bytes.

This module implements the internal-byte half of
``TRUSTED_EXECUTION_PROTOCOL.md``.  It does not authenticate GitHub, Sigstore,
or workflow identity.  A successful result means the real archive bytes obey
the caller-owned allowlist and every receipt field recomputes; external
attestation remains a separate requirement.

There is intentionally no injectable ZIP parser, file map, receipt, digest, or
``verified`` override.  Tests and callers must provide actual archive files.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import tempfile
import unicodedata
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any


PROTOCOL_VERSION = "0.1.1-draft"
FREEZE_SCHEMA = "csp_trusted_freeze_v2"
EXECUTION_SCHEMA = "csp_trusted_execution_v2"
ENVIRONMENT_SCHEMA = "csp_execution_environment_v2"
PROFILE_CONTRACT_SCHEMA = "csp_job_profile_contract_v1"
HOLDOUT_DOMAIN = b"CSP-HOLDOUT-v2"

MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_MEMBER_COUNT = 512
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_COMPRESSION_RATIO = 1000

RUN_RECEIPT_PATH = "run_receipt.json"
ENVIRONMENT_RECEIPT_PATH = "environment_receipt.json"
FREEZE_ARCHIVE_PATH = "freeze.evidence.zip"
PROTOCOL_PATH = "protocol/TRUSTED_EXECUTION_PROTOCOL.md"
STDOUT_PATH = "logs/stdout.bin"
STDERR_PATH = "logs/stderr.bin"
FREEZE_RECEIPT_PATH = "freeze_receipt.json"

TREE_PREFIXES = ("implementation", "input", "claim_request", "output")
FREEZE_TREE_PREFIXES = ("implementation", "input", "claim_request")
INVENTORY_PATHS = {
    "implementation": "inventories/implementation.json",
    "input": "inventories/input.json",
    "claim_request": "inventories/claim_request.json",
}
DEFAULT_COMMAND = (
    "python",
    "-E",
    "-S",
    "-s",
    "-B",
    "freeze/implementation/tools/run_frozen_holdout.py",
    "--frozen",
    "freeze",
)
JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1 = "conclusion_survival_pack_v1"
PROFILE_CONTRACT_SHA256 = (
    "41991368436cda9f0989e39817c2c0eb4ad38af8a37f43439f6b8aa392e587b2"
)


@dataclass(frozen=True)
class _JobProfile:
    implementation_files: tuple[str, ...]
    input_files: tuple[str, ...]
    claim_request_files: tuple[str, ...]
    output_files: tuple[str, ...]
    dependency_lock_path: str
    runtime_lock_path: str
    command: tuple[str, ...]
    implementation_sha256s: tuple[tuple[str, str], ...]
    protocol_sha256: str
    python_version: str
    python_implementation: str
    platform: str
    machine: str
    runner_label: str
    dependency_mode: str
    profile_contract_sha256: str


_JOB_PROFILES = {
    JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1: _JobProfile(
        implementation_files=(
            "engine/conclusion_survival.py",
            "engine/quality_orchestrator.py",
            "engine/run_customer_pack.py",
            "requirements.lock",
            "runtime-lock.json",
            "tools/run_frozen_holdout.py",
        ),
        input_files=(
            "ai1_response.json",
            "ai2_response.json",
            "claims.json",
            "codebook.json",
            "responses.csv",
        ),
        claim_request_files=("request.json",),
        output_files=(
            "conclusion_pack/annotated_responses.csv",
            "conclusion_pack/audit_manifest.json",
            "conclusion_pack/conclusion_results.json",
            "conclusion_pack/decision_receipt.md",
            "customer_pack.anchor.json",
            "customer_pack_manifest.json",
            "implementation/conclusion_survival.py",
            "implementation/quality_orchestrator.py",
            "implementation/run_customer_pack.py",
            "orchestration/accepted_signal_spec.json",
            "orchestration/ai1_request.json",
            "orchestration/ai1_response.json",
            "orchestration/ai2_response.json",
            "orchestration/orchestration_manifest.json",
            "orchestration/production_input.csv",
            "orchestration/source_claims.json",
            "orchestration/source_codebook.json",
            "orchestration/source_responses.csv",
        ),
        dependency_lock_path="requirements.lock",
        command=DEFAULT_COMMAND,
        implementation_sha256s=(
            (
                "engine/conclusion_survival.py",
                "4e5278c0244299319fb0f9b56d478cd26fce591e48fd8aa091d9a448a62d8e5a",
            ),
            (
                "engine/quality_orchestrator.py",
                "5e0f50b6a698b428138277de20d3b27fef00bd74c500774fe97aa35988de7005",
            ),
            (
                "engine/run_customer_pack.py",
                "5810ccd0ee4c070b13c45414b4a47181f861f09c0a857d4b0d2f8ba91d2be483",
            ),
            (
                "requirements.lock",
                "7df44e24524d5ae17b2c53705f35e76cd3ec77f739e30c5de88d952f97f268c4",
            ),
            (
                "runtime-lock.json",
                "1ee55c5f5b649f1645b902d3b4eb89f9ed6b7846df659ec3014dd9b7ec1ecc92",
            ),
            (
                "tools/run_frozen_holdout.py",
                "5eaf34a85a246805dbebcb1a2e70b301621f8ae324ea49746b41f2191632cbb8",
            ),
        ),
        protocol_sha256=(
            "702b50f8ede9395e18f4451e7a733fae0b67ae0c4792cdc56a17b265d51d9f13"
        ),
        python_version="Python 3.12.10",
        python_implementation="CPython",
        platform="win32",
        machine="win-amd64",
        runner_label="windows-2025",
        dependency_mode="stdlib_only",
        runtime_lock_path="runtime-lock.json",
        profile_contract_sha256=PROFILE_CONTRACT_SHA256,
    ),
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_HOLDOUT_RE = re.compile(r"^h_[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$")
_PYTHON_VERSION_RE = re.compile(r"^Python 3\.[0-9]{1,2}\.[0-9]{1,2}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{3,160}$")
_DANGEROUS_SUFFIXES = {
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".exe",
    ".hta",
    ".jar",
    ".js",
    ".mjs",
    ".msi",
    ".ps1",
    ".scr",
    ".vbs",
}


class ExecutionArchiveVerificationError(ValueError):
    """A reason-coded internal evidence rejection."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = reason_code
        suffix = f": {detail}" if detail else ""
        super().__init__(reason_code + suffix)


def _reject(reason_code: str, detail: str = "") -> None:
    raise ExecutionArchiveVerificationError(reason_code, detail)


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ExecutionArchiveVerificationError("NON_CANONICAL_JSON") from exc


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _profile_contract_payload(
    job_profile: str,
    profile: _JobProfile,
) -> dict[str, Any]:
    """Return the evaluator-owned policy surface covered by one fixed digest."""

    return {
        "schema": PROFILE_CONTRACT_SCHEMA,
        "job_profile": job_profile,
        "receipt_schemas": {
            "freeze": FREEZE_SCHEMA,
            "execution": EXECUTION_SCHEMA,
            "environment": ENVIRONMENT_SCHEMA,
        },
        "tree_hash_schema": "sha256_canonical_path_bytes_records_v1",
        "implementation_files": list(profile.implementation_files),
        "implementation_sha256s": dict(profile.implementation_sha256s),
        "input_files": list(profile.input_files),
        "claim_request_files": list(profile.claim_request_files),
        "output_files": list(profile.output_files),
        "dependency_lock_path": profile.dependency_lock_path,
        "runtime_lock_path": profile.runtime_lock_path,
        "command": list(profile.command),
        "protocol": {
            "path": PROTOCOL_PATH,
            "version": PROTOCOL_VERSION,
            "sha256": profile.protocol_sha256,
        },
        "runtime": {
            "runner_label": profile.runner_label,
            "python_implementation": profile.python_implementation,
            "python_version": profile.python_version,
            "platform": profile.platform,
            "machine": profile.machine,
            "dependency_mode": profile.dependency_mode,
        },
    }


def _computed_profile_contract_sha256(job_profile: str, profile: _JobProfile) -> str:
    return _sha256(_canonical_bytes(_profile_contract_payload(job_profile, profile)))


def _validate_relative_path(value: str, context: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        _reject("UNSAFE_PATH", context)
    normalized = unicodedata.normalize("NFC", value)
    if normalized.startswith("/") or _DRIVE_RE.match(normalized) or ":" in normalized:
        _reject("UNSAFE_PATH", context)
    path = PurePosixPath(normalized)
    parts = path.parts
    if path.is_absolute() or not parts or any(part in ("", ".", "..") for part in parts):
        _reject("UNSAFE_PATH", context)
    if normalized.endswith("/") or "//" in normalized:
        _reject("UNSAFE_PATH", context)
    return normalized


@dataclass(frozen=True)
class ExecutionArchivePolicy:
    """Caller-owned, exact file and runtime policy for both executions."""

    job_profile: str
    package_id: str
    ledger_holdout_id: str
    workflow_commit_sha: str
    protocol_sha256: str
    python_version: str

    def validate(self) -> None:
        if self.job_profile not in _JOB_PROFILES:
            _reject("UNSUPPORTED_JOB_PROFILE")
        if not _SAFE_ID_RE.fullmatch(self.package_id):
            _reject("POLICY_PACKAGE_ID")
        if not _SAFE_ID_RE.fullmatch(self.ledger_holdout_id):
            _reject("POLICY_LEDGER_HOLDOUT_ID")
        profile = _JOB_PROFILES[self.job_profile]
        implementation_sha256s = dict(profile.implementation_sha256s)
        if (
            len(implementation_sha256s) != len(profile.implementation_sha256s)
            or set(implementation_sha256s) != set(profile.implementation_files)
            or any(
                not isinstance(value, str) or not _SHA256_RE.fullmatch(value)
                for value in implementation_sha256s.values()
            )
        ):
            _reject("PROFILE_IMPLEMENTATION_CONTRACT")
        computed_contract = _computed_profile_contract_sha256(self.job_profile, profile)
        if (
            not isinstance(profile.profile_contract_sha256, str)
            or not _SHA256_RE.fullmatch(profile.profile_contract_sha256)
            or computed_contract != profile.profile_contract_sha256
        ):
            _reject("PROFILE_CONTRACT_MISMATCH")
        groups = {
            "implementation": profile.implementation_files,
            "input": profile.input_files,
            "claim_request": profile.claim_request_files,
            "output": profile.output_files,
        }
        for group, values in groups.items():
            if not isinstance(values, tuple) or not values:
                _reject("POLICY_ALLOWLIST", group)
            normalized: list[str] = []
            for index, value in enumerate(values):
                item = _validate_relative_path(value, f"{group}[{index}]")
                if item != value:
                    _reject("POLICY_ALLOWLIST", f"{group} path must already be NFC")
                normalized.append(item)
            if len(set(normalized)) != len(normalized):
                _reject("POLICY_ALLOWLIST", f"duplicate {group}")
            if len({item.casefold() for item in normalized}) != len(normalized):
                _reject("POLICY_ALLOWLIST", f"case collision {group}")
        lock_path = _validate_relative_path(profile.dependency_lock_path, "dependency_lock_path")
        if lock_path != profile.dependency_lock_path or lock_path not in profile.implementation_files:
            _reject("POLICY_DEPENDENCY_LOCK")
        runtime_lock_path = _validate_relative_path(
            profile.runtime_lock_path,
            "runtime_lock_path",
        )
        if (
            runtime_lock_path != profile.runtime_lock_path
            or runtime_lock_path not in profile.implementation_files
        ):
            _reject("POLICY_RUNTIME_LOCK")
        if "tools/run_frozen_holdout.py" not in profile.implementation_files:
            _reject("POLICY_RUNNER_MISSING")
        for item in profile.implementation_files:
            if Path(item).suffix.casefold() in _DANGEROUS_SUFFIXES:
                _reject("POLICY_EXECUTABLE", f"implementation/{item}")
        if not _COMMIT_RE.fullmatch(self.workflow_commit_sha):
            _reject("POLICY_COMMIT")
        if not _SHA256_RE.fullmatch(self.protocol_sha256):
            _reject("POLICY_PROTOCOL")
        if self.protocol_sha256 != profile.protocol_sha256:
            _reject("POLICY_PROTOCOL_PROFILE_MISMATCH")
        if not _PYTHON_VERSION_RE.fullmatch(self.python_version):
            _reject("POLICY_PYTHON_VERSION")
        if self.python_version != profile.python_version:
            _reject("POLICY_PYTHON_PROFILE_MISMATCH")
        if profile.command != DEFAULT_COMMAND:
            _reject("POLICY_COMMAND")

    @property
    def profile(self) -> _JobProfile:
        self.validate()
        return _JOB_PROFILES[self.job_profile]

    def expected_run_paths(self) -> set[str]:
        self.validate()
        profile = _JOB_PROFILES[self.job_profile]
        fixed = {
            RUN_RECEIPT_PATH,
            ENVIRONMENT_RECEIPT_PATH,
            FREEZE_ARCHIVE_PATH,
            PROTOCOL_PATH,
            STDOUT_PATH,
            STDERR_PATH,
        }
        return fixed | {
            f"{prefix}/{relative}"
            for prefix, paths in (
                ("implementation", profile.implementation_files),
                ("input", profile.input_files),
                ("claim_request", profile.claim_request_files),
                ("output", profile.output_files),
            )
            for relative in paths
        }

    def expected_freeze_paths(self) -> set[str]:
        self.validate()
        profile = _JOB_PROFILES[self.job_profile]
        fixed = {FREEZE_RECEIPT_PATH, PROTOCOL_PATH, *INVENTORY_PATHS.values()}
        return fixed | {
            f"{prefix}/{relative}"
            for prefix, paths in (
                ("implementation", profile.implementation_files),
                ("input", profile.input_files),
                ("claim_request", profile.claim_request_files),
            )
            for relative in paths
        }


@dataclass(frozen=True)
class _ArchiveSnapshot:
    archive_sha256: str
    members: Mapping[str, bytes]


def _read_real_file(path_value: Path | str) -> bytes:
    if not isinstance(path_value, (str, os.PathLike)):
        _reject("ARCHIVE_PATH")
    path = Path(path_value)
    try:
        before = path.lstat()
    except OSError as exc:
        raise ExecutionArchiveVerificationError("ARCHIVE_PATH") from exc
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(before, "st_file_attributes", 0)
    if path.is_symlink() or not stat.S_ISREG(before.st_mode) or attributes & reparse_flag:
        _reject("ARCHIVE_PATH", "regular non-reparse file required")
    if before.st_size <= 0 or before.st_size > MAX_ARCHIVE_BYTES:
        _reject("ARCHIVE_SIZE")
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_ARCHIVE_BYTES + 1)
        after = path.lstat()
    except OSError as exc:
        raise ExecutionArchiveVerificationError("ARCHIVE_READ") from exc
    if len(raw) != before.st_size or len(raw) > MAX_ARCHIVE_BYTES:
        _reject("ARCHIVE_SIZE")
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        _reject("ARCHIVE_CHANGED_DURING_READ")
    return raw


def _safe_zip_snapshot(raw: bytes, context: str) -> _ArchiveSnapshot:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_ARCHIVE_BYTES:
        _reject("ARCHIVE_SIZE", context)
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ExecutionArchiveVerificationError("INVALID_ZIP", context) from exc
    with archive:
        if archive.comment:
            _reject("ZIP_METADATA", f"{context} archive comment")
        infos = archive.infolist()
        if not infos or len(infos) > MAX_MEMBER_COUNT:
            _reject("ZIP_MEMBER_COUNT", context)
        normalized_names: set[str] = set()
        casefold_names: set[str] = set()
        total_size = 0
        members: dict[str, bytes] = {}
        for index, info in enumerate(infos):
            # On Windows ZipInfo normalizes archive backslashes to forward
            # slashes in ``filename``.  Validate the original central-directory
            # spelling so that unsafe names cannot disappear before policy.
            original_name = getattr(info, "orig_filename", info.filename)
            name = _validate_relative_path(original_name, f"{context}[{index}]")
            if name in normalized_names:
                _reject("ZIP_PATH_COLLISION", name)
            folded = name.casefold()
            if folded in casefold_names:
                _reject("ZIP_CASE_COLLISION", name)
            normalized_names.add(name)
            casefold_names.add(folded)
            if original_name != name or info.filename != name:
                # NFC normalization is part of hashing, but the archive itself
                # must already use the canonical spelling to avoid aliases.
                _reject("ZIP_NONCANONICAL_PATH", name)
            if info.is_dir() or info.filename.endswith("/"):
                _reject("ZIP_NONREGULAR_MEMBER", name)
            if info.flag_bits & 0x1:
                _reject("ZIP_ENCRYPTED_MEMBER", name)
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                _reject("ZIP_COMPRESSION", name)
            if info.extra or info.comment:
                _reject("ZIP_METADATA", name)
            unix_mode = info.external_attr >> 16
            file_type = stat.S_IFMT(unix_mode)
            if file_type not in (0, stat.S_IFREG):
                _reject("ZIP_NONREGULAR_MEMBER", name)
            dos_attributes = info.external_attr & 0xFFFF
            if dos_attributes & 0x400 or dos_attributes & 0x40:
                _reject("ZIP_REPARSE_OR_DEVICE", name)
            if info.file_size < 0 or info.file_size > MAX_MEMBER_BYTES:
                _reject("ZIP_MEMBER_SIZE", name)
            total_size += info.file_size
            if total_size > MAX_TOTAL_UNCOMPRESSED_BYTES:
                _reject("ZIP_TOTAL_SIZE", context)
            if info.file_size and info.compress_size == 0:
                _reject("ZIP_COMPRESSION_RATIO", name)
            if info.compress_size and info.file_size > info.compress_size * MAX_COMPRESSION_RATIO:
                _reject("ZIP_COMPRESSION_RATIO", name)
            try:
                with archive.open(info, "r") as handle:
                    data = handle.read(MAX_MEMBER_BYTES + 1)
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                raise ExecutionArchiveVerificationError("ZIP_MEMBER_READ", name) from exc
            if len(data) != info.file_size or len(data) > MAX_MEMBER_BYTES:
                _reject("ZIP_MEMBER_SIZE", name)
            members[name] = data
        names = set(members)
        for name in names:
            parts = name.split("/")
            for end in range(1, len(parts)):
                if "/".join(parts[:end]) in names:
                    _reject("ZIP_FILE_DIRECTORY_COLLISION", name)
    return _ArchiveSnapshot(archive_sha256=_sha256(raw), members=members)


def _duplicate_checked_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            _reject("DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def _reject_nonfinite(value: str) -> None:
    _reject("NONFINITE_JSON", value)


def _json_object(raw: bytes, context: str) -> dict[str, Any]:
    if not raw or len(raw) > MAX_JSON_BYTES:
        _reject("JSON_SIZE", context)
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_duplicate_checked_object,
            parse_constant=_reject_nonfinite,
        )
    except ExecutionArchiveVerificationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExecutionArchiveVerificationError("INVALID_JSON", context) from exc
    if not isinstance(value, dict):
        _reject("JSON_SCHEMA", context)
    return value


def _json_value(raw: bytes, context: str) -> Any:
    if not raw or len(raw) > MAX_JSON_BYTES:
        _reject("JSON_SIZE", context)
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_duplicate_checked_object,
            parse_constant=_reject_nonfinite,
        )
    except ExecutionArchiveVerificationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExecutionArchiveVerificationError("INVALID_JSON", context) from exc


def _exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    if set(value) != expected:
        _reject("JSON_SCHEMA", f"{context} keys")


def _parse_utc(value: Any, context: str) -> datetime:
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        _reject("UTC_TIMESTAMP", context)
    normalized = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ExecutionArchiveVerificationError("UTC_TIMESTAMP", context) from exc
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        _reject("UTC_TIMESTAMP", context)
    return parsed


def _tree_records(members: Mapping[str, bytes], prefix: str) -> list[dict[str, Any]]:
    marker = prefix + "/"
    records = [
        {
            "path": name[len(marker) :],
            "bytes": len(data),
            "sha256": _sha256(data),
        }
        for name, data in members.items()
        if name.startswith(marker)
    ]
    records.sort(key=lambda item: item["path"].encode("utf-8"))
    if not records:
        _reject("TREE_EMPTY", prefix)
    return records


def _tree_root(records: Sequence[Mapping[str, Any]]) -> str:
    return _sha256(_canonical_bytes(list(records)))


def _verify_profile_implementation(
    members: Mapping[str, bytes],
    policy: ExecutionArchivePolicy,
) -> None:
    """Reject recomputed-but-unapproved implementation bytes."""

    profile = _JOB_PROFILES[policy.job_profile]
    for relative_path, expected_sha256 in profile.implementation_sha256s:
        actual_sha256 = _sha256(members["implementation/" + relative_path])
        if actual_sha256 != expected_sha256:
            _reject("IMPLEMENTATION_PROFILE_MISMATCH", relative_path)


def _verify_output_implementation_copies(members: Mapping[str, bytes]) -> None:
    """Bind the three implementation copies shipped in the customer output."""

    for filename in (
        "conclusion_survival.py",
        "quality_orchestrator.py",
        "run_customer_pack.py",
    ):
        source_path = "implementation/engine/" + filename
        output_path = "output/implementation/" + filename
        if members[output_path] != members[source_path]:
            _reject("OUTPUT_IMPLEMENTATION_MISMATCH", filename)


def _derive_holdout_id(
    policy: ExecutionArchivePolicy,
    nonce_hex: str,
    implementation_tree_sha256: str,
    input_tree_sha256: str,
    protocol_sha256: str,
    claim_request_tree_sha256: str,
) -> str:
    digest_values = (
        nonce_hex,
        implementation_tree_sha256,
        input_tree_sha256,
        protocol_sha256,
        claim_request_tree_sha256,
    )
    if any(not _SHA256_RE.fullmatch(value) for value in digest_values):
        _reject("HASH_SCHEMA", "holdout derivation")
    profile_contract_sha256 = _JOB_PROFILES[
        policy.job_profile
    ].profile_contract_sha256
    identity_binding = _canonical_bytes(
        {
            "job_profile": policy.job_profile,
            "profile_contract_sha256": profile_contract_sha256,
            "package_id": policy.package_id,
            "ledger_holdout_id": policy.ledger_holdout_id,
        }
    )
    digest = hashlib.sha256(
        HOLDOUT_DOMAIN
        + b"\x00"
        + identity_binding
        + b"\x00"
        + b"".join(bytes.fromhex(value) for value in digest_values)
    ).hexdigest()
    return "h_" + digest


def _verify_inventory(
    members: Mapping[str, bytes],
    prefix: str,
    records: list[dict[str, Any]],
) -> None:
    inventory_path = INVENTORY_PATHS[prefix]
    parsed = _json_value(members[inventory_path], inventory_path)
    if parsed != records or members[inventory_path] != _canonical_bytes(records):
        _reject("INVENTORY_MISMATCH", prefix)


def _recompute_gate_binding(
    members: Mapping[str, bytes],
    output_records: Sequence[Mapping[str, Any]],
    policy: ExecutionArchivePolicy,
) -> dict[str, Any]:
    """Bind ledger identity to actual manifest/result/anchor/source/inventory bytes."""

    manifest_bytes = members["output/customer_pack_manifest.json"]
    manifest = _json_object(manifest_bytes, "output/customer_pack_manifest.json")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        _reject("GATE_BINDING_MISMATCH", "manifest.artifacts")
    actual_artifacts = {
        record["path"]: {
            "bytes": record["bytes"],
            "sha256": record["sha256"],
        }
        for record in output_records
        if record["path"] not in {"customer_pack_manifest.json", "customer_pack.anchor.json"}
    }
    if artifacts != actual_artifacts:
        _reject("GATE_BINDING_MISMATCH", "manifest.artifacts")
    for path, metadata in artifacts.items():
        if _validate_relative_path(path, "manifest.artifacts") != path:
            _reject("GATE_BINDING_MISMATCH", "manifest artifact path")
        if not isinstance(metadata, dict) or set(metadata) != {"bytes", "sha256"}:
            _reject("GATE_BINDING_MISMATCH", "manifest artifact metadata")
        if isinstance(metadata["bytes"], bool) or not isinstance(metadata["bytes"], int):
            _reject("GATE_BINDING_MISMATCH", "manifest artifact bytes")
        if not isinstance(metadata["sha256"], str) or not _SHA256_RE.fullmatch(
            metadata["sha256"]
        ):
            _reject("GATE_BINDING_MISMATCH", "manifest artifact sha256")
    source_input_hashes = {
        "responses_sha256": _sha256(members["input/responses.csv"]),
        "codebook_sha256": _sha256(members["input/codebook.json"]),
        "claims_sha256": _sha256(members["input/claims.json"]),
    }
    if manifest.get("source_input_hashes") != source_input_hashes:
        _reject("GATE_BINDING_MISMATCH", "manifest.source_input_hashes")
    source_bundle_sha256 = manifest.get("full_normalized_bundle_sha256")
    if not isinstance(source_bundle_sha256, str) or not _SHA256_RE.fullmatch(
        source_bundle_sha256
    ):
        _reject("GATE_BINDING_MISMATCH", "manifest.full_normalized_bundle_sha256")
    manifest_sha256 = _sha256(manifest_bytes)
    artifact_inventory_sha256 = _sha256(_canonical_bytes(artifacts))
    anchor_bytes = members["output/customer_pack.anchor.json"]
    anchor = _json_object(anchor_bytes, "output/customer_pack.anchor.json")
    _exact_keys(
        anchor,
        {
            "anchor_version",
            "customer_pack_manifest_sha256",
            "artifact_inventory_sha256",
            "recording_instruction",
        },
        "customer_pack.anchor.json",
    )
    if (
        anchor.get("customer_pack_manifest_sha256") != manifest_sha256
        or anchor.get("artifact_inventory_sha256") != artifact_inventory_sha256
    ):
        _reject("GATE_BINDING_MISMATCH", "anchor")
    return {
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "manifest_sha256": manifest_sha256,
        "result_sha256": _sha256(
            members["output/conclusion_pack/conclusion_results.json"]
        ),
        "anchor_sha256": _sha256(anchor_bytes),
        "source_bundle_sha256": source_bundle_sha256,
        "source_input_hashes": source_input_hashes,
        "artifact_inventory_sha256": artifact_inventory_sha256,
    }


def _verify_trusted_job_request(
    members: Mapping[str, bytes],
    policy: ExecutionArchivePolicy,
    freeze_created_at: datetime,
) -> None:
    """Bind the pre-execution request to this exact profile and identity."""

    path = "claim_request/request.json"
    raw = members[path]
    request = _json_object(raw, path)
    expected_keys = {
        "schema",
        "job_profile",
        "profile_contract_sha256",
        "package_id",
        "ledger_holdout_id",
        "claims_sha256",
        "requested_at",
    }
    _exact_keys(request, expected_keys, path)
    if raw != _canonical_bytes(request):
        _reject("JOB_REQUEST_NONCANONICAL")
    profile = _JOB_PROFILES[policy.job_profile]
    expected_values = {
        "schema": "trusted_job_request_v1",
        "job_profile": policy.job_profile,
        "profile_contract_sha256": profile.profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "claims_sha256": _sha256(members["input/claims.json"]),
    }
    for key, expected in expected_values.items():
        if request.get(key) != expected:
            _reject("JOB_REQUEST_MISMATCH", key)
    requested_at = _parse_utc(request.get("requested_at"), "request.requested_at")
    if requested_at > freeze_created_at:
        _reject("JOB_REQUEST_AFTER_FREEZE")


def _verify_freeze_archive(
    raw: bytes,
    policy: ExecutionArchivePolicy,
) -> dict[str, Any]:
    snapshot = _safe_zip_snapshot(raw, "freeze")
    if set(snapshot.members) != policy.expected_freeze_paths():
        _reject("FREEZE_ALLOWLIST_MISMATCH")
    _verify_profile_implementation(snapshot.members, policy)
    records = {prefix: _tree_records(snapshot.members, prefix) for prefix in FREEZE_TREE_PREFIXES}
    roots = {f"{prefix}_tree_sha256": _tree_root(items) for prefix, items in records.items()}
    for prefix, items in records.items():
        _verify_inventory(snapshot.members, prefix, items)
    protocol_sha256 = _sha256(snapshot.members[PROTOCOL_PATH])
    if protocol_sha256 != policy.protocol_sha256:
        _reject("PROTOCOL_POLICY_MISMATCH")
    receipt = _json_object(snapshot.members[FREEZE_RECEIPT_PATH], FREEZE_RECEIPT_PATH)
    expected_keys = {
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
    }
    _exact_keys(receipt, expected_keys, "freeze_receipt")
    nonce = receipt.get("nonce_hex")
    if not isinstance(nonce, str) or not _SHA256_RE.fullmatch(nonce):
        _reject("NONCE_SCHEMA", "freeze")
    created_at = _parse_utc(receipt.get("created_at"), "freeze.created_at")
    _verify_trusted_job_request(snapshot.members, policy, created_at)
    expected_values = {
        "schema": FREEZE_SCHEMA,
        "job_profile": policy.job_profile,
        "profile_contract_sha256": _JOB_PROFILES[
            policy.job_profile
        ].profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "implementation_tree_sha256": roots["implementation_tree_sha256"],
        "input_tree_sha256": roots["input_tree_sha256"],
        "protocol_sha256": protocol_sha256,
        "claim_request_tree_sha256": roots["claim_request_tree_sha256"],
        "dependency_lock_sha256": _sha256(
            snapshot.members[
                "implementation/"
                + _JOB_PROFILES[policy.job_profile].dependency_lock_path
            ]
        ),
        "runtime_lock_sha256": _sha256(
            snapshot.members[
                "implementation/" + _JOB_PROFILES[policy.job_profile].runtime_lock_path
            ]
        ),
        "workflow_commit_sha": policy.workflow_commit_sha,
    }
    for key, expected in expected_values.items():
        if receipt.get(key) != expected:
            _reject("FREEZE_RECEIPT_MISMATCH", key)
    execution_holdout_id = _derive_holdout_id(
        policy,
        nonce,
        roots["implementation_tree_sha256"],
        roots["input_tree_sha256"],
        protocol_sha256,
        roots["claim_request_tree_sha256"],
    )
    if receipt.get("execution_holdout_id") != execution_holdout_id:
        _reject("HOLDOUT_ID_MISMATCH")
    return {
        "archive_sha256": snapshot.archive_sha256,
        "job_profile": policy.job_profile,
        "profile_contract_sha256": _JOB_PROFILES[
            policy.job_profile
        ].profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "execution_holdout_id": execution_holdout_id,
        "nonce_hex": nonce,
        "created_at": receipt["created_at"],
        "created_at_value": created_at,
        **roots,
        "protocol_sha256": protocol_sha256,
        "dependency_lock_sha256": expected_values["dependency_lock_sha256"],
        "runtime_lock_sha256": expected_values["runtime_lock_sha256"],
    }


def _verify_run_snapshot(
    snapshot: _ArchiveSnapshot,
    policy: ExecutionArchivePolicy,
    freeze: Mapping[str, Any],
    freeze_archive_bytes: bytes,
) -> dict[str, Any]:
    if set(snapshot.members) != policy.expected_run_paths():
        _reject("RUN_ALLOWLIST_MISMATCH")
    _verify_profile_implementation(snapshot.members, policy)
    _verify_output_implementation_copies(snapshot.members)
    tree_records = {prefix: _tree_records(snapshot.members, prefix) for prefix in TREE_PREFIXES}
    roots = {f"{prefix}_tree_sha256": _tree_root(items) for prefix, items in tree_records.items()}
    protocol_sha256 = _sha256(snapshot.members[PROTOCOL_PATH])
    if protocol_sha256 != policy.protocol_sha256:
        _reject("PROTOCOL_POLICY_MISMATCH")
    if snapshot.members[FREEZE_ARCHIVE_PATH] != freeze_archive_bytes:
        _reject("EMBEDDED_FREEZE_MISMATCH")
    if _sha256(snapshot.members[FREEZE_ARCHIVE_PATH]) != freeze["archive_sha256"]:
        _reject("EMBEDDED_FREEZE_MISMATCH")
    for key in (
        "implementation_tree_sha256",
        "input_tree_sha256",
        "claim_request_tree_sha256",
    ):
        if roots[key] != freeze[key]:
            _reject("RUN_FREEZE_TREE_MISMATCH", key)
    if protocol_sha256 != freeze["protocol_sha256"]:
        _reject("RUN_FREEZE_TREE_MISMATCH", "protocol_sha256")

    environment = _json_object(
        snapshot.members[ENVIRONMENT_RECEIPT_PATH],
        ENVIRONMENT_RECEIPT_PATH,
    )
    environment_keys = {
        "schema",
        "job_profile",
        "profile_contract_sha256",
        "package_id",
        "ledger_holdout_id",
        "execution_nonce_hex",
        "command",
        "python_implementation",
        "python_version",
        "platform",
        "machine",
        "dependency_lock_sha256",
        "runtime_lock_sha256",
        "process_exit_code",
        "started_at",
        "finished_at",
    }
    _exact_keys(environment, environment_keys, "environment_receipt")
    profile = _JOB_PROFILES[policy.job_profile]
    if (
        environment.get("schema") != ENVIRONMENT_SCHEMA
        or environment.get("job_profile") != policy.job_profile
        or environment.get("profile_contract_sha256")
        != profile.profile_contract_sha256
        or environment.get("package_id") != policy.package_id
        or environment.get("ledger_holdout_id") != policy.ledger_holdout_id
    ):
        _reject(
            "ENVIRONMENT_RECEIPT_MISMATCH",
            "schema, job_profile, or profile_contract_sha256",
        )

    receipt = _json_object(snapshot.members[RUN_RECEIPT_PATH], RUN_RECEIPT_PATH)
    receipt_keys = {
        "schema",
        "job_profile",
        "profile_contract_sha256",
        "package_id",
        "ledger_holdout_id",
        "execution_holdout_id",
        "freeze_artifact_sha256",
        "implementation_tree_sha256",
        "input_tree_sha256",
        "protocol_sha256",
        "claim_request_tree_sha256",
        "output_tree_sha256",
        "dependency_lock_sha256",
        "runtime_lock_sha256",
        "execution_nonce_hex",
        "command",
        "python_version",
        "process_exit_code",
        "started_at",
        "finished_at",
        "gate_binding",
    }
    _exact_keys(receipt, receipt_keys, "run_receipt")
    execution_nonce = receipt.get("execution_nonce_hex")
    if not isinstance(execution_nonce, str) or not _SHA256_RE.fullmatch(execution_nonce):
        _reject("NONCE_SCHEMA", "execution")
    if execution_nonce == freeze["nonce_hex"]:
        _reject("NONCE_REUSE")
    command = receipt.get("command")
    if command != list(profile.command):
        _reject("COMMAND_MISMATCH")
    if environment.get("command") != command:
        _reject("ENVIRONMENT_RECEIPT_MISMATCH", "command")
    if receipt.get("python_version") != policy.python_version:
        _reject("PYTHON_VERSION_MISMATCH")
    if environment.get("python_version") != policy.python_version:
        _reject("ENVIRONMENT_RECEIPT_MISMATCH", "python_version")
    for key, expected in (
        ("python_implementation", profile.python_implementation),
        ("platform", profile.platform),
        ("machine", profile.machine),
    ):
        if environment.get(key) != expected:
            _reject("ENVIRONMENT_RECEIPT_MISMATCH", key)
    if isinstance(receipt.get("process_exit_code"), bool) or receipt.get("process_exit_code") != 0:
        _reject("PROCESS_EXIT_CODE")
    if isinstance(environment.get("process_exit_code"), bool) or environment.get(
        "process_exit_code"
    ) != 0:
        _reject("ENVIRONMENT_RECEIPT_MISMATCH", "process_exit_code")
    started_at = _parse_utc(receipt.get("started_at"), "run.started_at")
    finished_at = _parse_utc(receipt.get("finished_at"), "run.finished_at")
    if not freeze["created_at_value"] < started_at < finished_at:
        _reject("RUN_CHRONOLOGY")
    for key in ("execution_nonce_hex", "started_at", "finished_at"):
        if environment.get(key) != receipt.get(key):
            _reject("ENVIRONMENT_RECEIPT_MISMATCH", key)

    lock_member = "implementation/" + profile.dependency_lock_path
    runtime_lock_member = "implementation/" + profile.runtime_lock_path
    gate_binding = _recompute_gate_binding(
        snapshot.members,
        tree_records["output"],
        policy,
    )
    if receipt.get("gate_binding") != gate_binding:
        _reject("RUN_RECEIPT_MISMATCH", "gate_binding")
    expected_values = {
        "schema": EXECUTION_SCHEMA,
        "job_profile": policy.job_profile,
        "profile_contract_sha256": profile.profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "execution_holdout_id": freeze["execution_holdout_id"],
        "freeze_artifact_sha256": freeze["archive_sha256"],
        "implementation_tree_sha256": roots["implementation_tree_sha256"],
        "input_tree_sha256": roots["input_tree_sha256"],
        "protocol_sha256": protocol_sha256,
        "claim_request_tree_sha256": roots["claim_request_tree_sha256"],
        "output_tree_sha256": roots["output_tree_sha256"],
        "dependency_lock_sha256": _sha256(snapshot.members[lock_member]),
        "runtime_lock_sha256": _sha256(snapshot.members[runtime_lock_member]),
    }
    for key, expected in expected_values.items():
        if receipt.get(key) != expected:
            _reject("RUN_RECEIPT_MISMATCH", key)
    for key in ("dependency_lock_sha256", "runtime_lock_sha256"):
        if environment.get(key) != expected_values[key]:
            _reject("ENVIRONMENT_RECEIPT_MISMATCH", key)
    semantic_roots = {
        "job_profile": policy.job_profile,
        "profile_contract_sha256": profile.profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "execution_holdout_id": freeze["execution_holdout_id"],
        "freeze_artifact_sha256": freeze["archive_sha256"],
        "implementation_tree_sha256": roots["implementation_tree_sha256"],
        "input_tree_sha256": roots["input_tree_sha256"],
        "protocol_sha256": protocol_sha256,
        "claim_request_tree_sha256": roots["claim_request_tree_sha256"],
        "output_tree_sha256": roots["output_tree_sha256"],
        "dependency_lock_sha256": expected_values["dependency_lock_sha256"],
        "runtime_lock_sha256": expected_values["runtime_lock_sha256"],
        "workflow_commit_sha": policy.workflow_commit_sha,
        "gate_binding": gate_binding,
        "gate_binding_sha256": _sha256(_canonical_bytes(gate_binding)),
        "command": list(profile.command),
        "python_version": policy.python_version,
        "process_exit_code": 0,
    }
    return {
        "internal_evidence_verified": True,
        "archive_sha256": snapshot.archive_sha256,
        "archive_member_count": len(snapshot.members),
        "job_profile": policy.job_profile,
        "profile_contract_sha256": profile.profile_contract_sha256,
        "package_id": policy.package_id,
        "ledger_holdout_id": policy.ledger_holdout_id,
        "execution_holdout_id": freeze["execution_holdout_id"],
        "execution_nonce_hex": execution_nonce,
        "started_at": receipt["started_at"],
        "finished_at": receipt["finished_at"],
        "started_at_value": started_at,
        "finished_at_value": finished_at,
        "semantic_roots": semantic_roots,
        "tree_records": tree_records,
    }


def get_job_profile_contract(job_profile: str) -> dict[str, Any]:
    """Return a detached copy of the evaluator-owned registered contract."""

    if job_profile not in _JOB_PROFILES:
        _reject("UNSUPPORTED_JOB_PROFILE")
    profile = _JOB_PROFILES[job_profile]
    computed = _computed_profile_contract_sha256(job_profile, profile)
    if computed != profile.profile_contract_sha256:
        _reject("PROFILE_CONTRACT_MISMATCH")
    # Canonical encode/decode yields a deep detached copy; callers cannot
    # mutate the private registry through this accessor.
    payload = _json_object(_canonical_bytes(_profile_contract_payload(job_profile, profile)), "profile")
    return {
        "profile_contract_sha256": profile.profile_contract_sha256,
        "contract": payload,
    }


def verify_freeze_archive(
    freeze_archive_path: Path | str,
    policy: ExecutionArchivePolicy,
    *,
    expected_archive_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify one real, separately supplied pre-execution freeze archive."""

    policy.validate()
    if expected_archive_sha256 is not None and not _SHA256_RE.fullmatch(expected_archive_sha256):
        _reject("EXPECTED_ARCHIVE_DIGEST")
    raw = _read_real_file(freeze_archive_path)
    result = _verify_freeze_archive(raw, policy)
    if expected_archive_sha256 is not None and result["archive_sha256"] != expected_archive_sha256:
        _reject("ARCHIVE_DIGEST_MISMATCH")
    public_result = dict(result)
    public_result.pop("created_at_value")
    public_result["internal_freeze_evidence_verified"] = True
    public_result["external_subject_digest_checked"] = expected_archive_sha256 is not None
    return public_result


def materialize_verified_freeze_payload(
    freeze_archive_path: Path | str,
    destination: Path | str,
    policy: ExecutionArchivePolicy,
    *,
    expected_archive_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify one freeze and atomically stage only its executable payload.

    This must run from the pinned checkout before the frozen runner is ever
    executed. Receipt, inventory, and protocol members remain in the original
    archive; the staged directory intentionally contains only the exact
    implementation/input/claim_request projection consumed by the runner.
    """

    policy.validate()
    if expected_archive_sha256 is not None and not _SHA256_RE.fullmatch(
        expected_archive_sha256
    ):
        _reject("EXPECTED_ARCHIVE_DIGEST")
    raw = _read_real_file(freeze_archive_path)
    snapshot = _safe_zip_snapshot(raw, "freeze")
    verified = _verify_freeze_archive(raw, policy)
    if (
        expected_archive_sha256 is not None
        and verified["archive_sha256"] != expected_archive_sha256
    ):
        _reject("ARCHIVE_DIGEST_MISMATCH", "freeze")

    target = Path(destination).absolute()
    if target.exists() or target.is_symlink():
        _reject("PAYLOAD_DESTINATION_EXISTS")
    parent = target.parent
    try:
        parent_stat = parent.lstat()
    except OSError as exc:
        raise ExecutionArchiveVerificationError("PAYLOAD_PARENT") from exc
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (
        parent.is_symlink()
        or not stat.S_ISDIR(parent_stat.st_mode)
        or getattr(parent_stat, "st_file_attributes", 0) & reparse_flag
    ):
        _reject("PAYLOAD_PARENT")

    staging = Path(tempfile.mkdtemp(prefix=".verified-freeze-", dir=str(parent)))
    published = False
    try:
        payload_names = sorted(
            name
            for name in snapshot.members
            if name.startswith(("implementation/", "input/", "claim_request/"))
        )
        expected_payload = policy.expected_freeze_paths() - {
            FREEZE_RECEIPT_PATH,
            PROTOCOL_PATH,
            *INVENTORY_PATHS.values(),
        }
        if set(payload_names) != expected_payload:
            _reject("PAYLOAD_ALLOWLIST_MISMATCH")
        for name in payload_names:
            output = staging.joinpath(*name.split("/"))
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as handle:
                handle.write(snapshot.members[name])
            if _sha256(output.read_bytes()) != _sha256(snapshot.members[name]):
                _reject("PAYLOAD_WRITE_MISMATCH", name)
        # Recheck the publication boundary after all writes.  A caller must
        # not be able to swap the destination parent or create the target in
        # the verification-to-publish window.
        if target.exists() or target.is_symlink():
            _reject("PAYLOAD_DESTINATION_EXISTS")
        try:
            current_parent_stat = parent.lstat()
        except OSError as exc:
            raise ExecutionArchiveVerificationError("PAYLOAD_PARENT") from exc
        if (
            parent.is_symlink()
            or not stat.S_ISDIR(current_parent_stat.st_mode)
            or getattr(current_parent_stat, "st_file_attributes", 0) & reparse_flag
            or (current_parent_stat.st_dev, current_parent_stat.st_ino)
            != (parent_stat.st_dev, parent_stat.st_ino)
        ):
            _reject("PAYLOAD_PARENT_CHANGED")
        os.replace(staging, target)
        published = True
    finally:
        if not published and staging.exists():
            shutil.rmtree(staging)

    public_result = dict(verified)
    public_result.pop("created_at_value")
    public_result.update(
        {
            "internal_freeze_evidence_verified": True,
            "external_subject_digest_checked": expected_archive_sha256 is not None,
            "payload_materialized": True,
            "payload_path": str(target),
        }
    )
    return public_result


def verify_execution_archive(
    freeze_archive_path: Path | str,
    archive_path: Path | str,
    policy: ExecutionArchivePolicy,
    *,
    expected_freeze_sha256: str | None = None,
    expected_archive_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify one run against a separately supplied and verified freeze."""

    policy.validate()
    freeze_raw = _read_real_file(freeze_archive_path)
    freeze = _verify_freeze_archive(freeze_raw, policy)
    if expected_freeze_sha256 is not None:
        if not _SHA256_RE.fullmatch(expected_freeze_sha256) or freeze[
            "archive_sha256"
        ] != expected_freeze_sha256:
            _reject("ARCHIVE_DIGEST_MISMATCH", "freeze")
    if expected_archive_sha256 is not None and not _SHA256_RE.fullmatch(expected_archive_sha256):
        _reject("EXPECTED_ARCHIVE_DIGEST")
    raw = _read_real_file(archive_path)
    snapshot = _safe_zip_snapshot(raw, "run")
    if expected_archive_sha256 is not None and snapshot.archive_sha256 != expected_archive_sha256:
        _reject("ARCHIVE_DIGEST_MISMATCH", "run")
    result = _verify_run_snapshot(snapshot, policy, freeze, freeze_raw)
    result["external_subject_digest_checked"] = expected_archive_sha256 is not None
    result["external_freeze_subject_digest_checked"] = expected_freeze_sha256 is not None
    result["freeze_created_at"] = freeze["created_at"]
    # Datetime objects are verifier internals and never part of the public
    # result or canonical receipt surface.
    result.pop("started_at_value")
    result.pop("finished_at_value")
    return result


def verify_execution_archive_pair(
    freeze_archive_path: Path | str,
    primary_archive_path: Path | str,
    repeat_archive_path: Path | str,
    policy: ExecutionArchivePolicy,
    *,
    expected_freeze_sha256: str | None = None,
    expected_primary_sha256: str | None = None,
    expected_repeat_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify two real archives and enforce equal semantics, distinct runs."""

    policy.validate()
    freeze_path = Path(freeze_archive_path)
    primary_path = Path(primary_archive_path)
    repeat_path = Path(repeat_archive_path)
    resolved_paths = {
        freeze_path.resolve(),
        primary_path.resolve(),
        repeat_path.resolve(),
    }
    if len(resolved_paths) != 3:
        _reject("ARCHIVE_PATHS_NOT_DISTINCT")
    freeze_raw = _read_real_file(freeze_path)
    primary_raw = _read_real_file(primary_path)
    repeat_raw = _read_real_file(repeat_path)
    freeze = _verify_freeze_archive(freeze_raw, policy)
    if expected_freeze_sha256 is not None:
        if not _SHA256_RE.fullmatch(expected_freeze_sha256) or freeze[
            "archive_sha256"
        ] != expected_freeze_sha256:
            _reject("ARCHIVE_DIGEST_MISMATCH", "freeze")
    primary_snapshot = _safe_zip_snapshot(primary_raw, "primary")
    repeat_snapshot = _safe_zip_snapshot(repeat_raw, "repeat")
    if primary_snapshot.archive_sha256 == repeat_snapshot.archive_sha256:
        _reject("ARCHIVE_DIGESTS_NOT_DISTINCT")
    for expected, actual, context in (
        (expected_primary_sha256, primary_snapshot.archive_sha256, "primary"),
        (expected_repeat_sha256, repeat_snapshot.archive_sha256, "repeat"),
    ):
        if expected is not None:
            if not _SHA256_RE.fullmatch(expected) or expected != actual:
                _reject("ARCHIVE_DIGEST_MISMATCH", context)
    primary = _verify_run_snapshot(primary_snapshot, policy, freeze, freeze_raw)
    repeat = _verify_run_snapshot(repeat_snapshot, policy, freeze, freeze_raw)
    if primary["semantic_roots"] != repeat["semantic_roots"]:
        _reject("SEMANTIC_ROOTS_MISMATCH")
    if primary["execution_nonce_hex"] == repeat["execution_nonce_hex"]:
        _reject("EXECUTION_NONCES_NOT_DISTINCT")
    if primary["started_at"] == repeat["started_at"] or primary["finished_at"] == repeat["finished_at"]:
        _reject("EXECUTION_TIMES_NOT_DISTINCT")
    if not primary["finished_at_value"] < repeat["started_at_value"]:
        _reject("PAIR_CHRONOLOGY")
    for result in (primary, repeat):
        result.pop("started_at_value")
        result.pop("finished_at_value")
        result["external_subject_digest_checked"] = (
            expected_primary_sha256 is not None if result is primary else expected_repeat_sha256 is not None
        )
        result["external_freeze_subject_digest_checked"] = expected_freeze_sha256 is not None
        result["freeze_created_at"] = freeze["created_at"]
    return {
        "internal_execution_evidence_verified": True,
        "semantic_roots_equal": True,
        "archive_digests_distinct": True,
        "execution_nonces_distinct": True,
        "execution_times_distinct": True,
        "primary_finished_before_repeat_started": True,
        "semantic_roots": primary["semantic_roots"],
        "freeze": {
            "internal_freeze_evidence_verified": True,
            "archive_sha256": freeze["archive_sha256"],
            "created_at": freeze["created_at"],
            "execution_holdout_id": freeze["execution_holdout_id"],
            "package_id": freeze["package_id"],
            "ledger_holdout_id": freeze["ledger_holdout_id"],
            "external_subject_digest_checked": expected_freeze_sha256 is not None,
        },
        "primary": primary,
        "repeat": repeat,
    }


__all__ = [
    "DEFAULT_COMMAND",
    "ENVIRONMENT_SCHEMA",
    "EXECUTION_SCHEMA",
    "ExecutionArchivePolicy",
    "ExecutionArchiveVerificationError",
    "FREEZE_SCHEMA",
    "JOB_PROFILE_CONCLUSION_SURVIVAL_PACK_V1",
    "PROFILE_CONTRACT_SCHEMA",
    "PROFILE_CONTRACT_SHA256",
    "PROTOCOL_VERSION",
    "get_job_profile_contract",
    "materialize_verified_freeze_payload",
    "verify_execution_archive",
    "verify_execution_archive_pair",
    "verify_freeze_archive",
]
