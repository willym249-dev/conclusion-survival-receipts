"""Authenticate one freeze plus two execution archives with GitHub attestations.

The workflow trust policy is deliberately separate from the per-package receipt
locator.  A package may identify archive files, their SHA-256 digests, and run
IDs; it cannot choose the repository, source commit/ref, or workflow identities
that are trusted to create those receipts.

This module combines two independent checks:

* the built-in ``gh attestation verify`` subprocess authenticates the three
  external subjects and their GitHub-hosted workflow certificates; and
* :func:`trusted_execution_archive.verify_execution_archive_pair` recomputes
  the archive contents, receipts, roots, and repeat-run invariants.

An injected command runner is useful for unit tests, but can never produce
``live_authenticated: true`` or ``verified: true``.  No live attestation is
claimed merely because this module and its tests exist.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import trusted_execution_archive


ADAPTER_ID = "github_cli_trusted_execution_triplet_v1"
MINIMUM_GH_VERSION = (2, 97, 0)
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
REKOR_TLOG_URI = "https://rekor.sigstore.dev"
MAX_CLI_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
CLI_TIMEOUT_SECONDS = 120

_REPOSITORY_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,99})/[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,99})$"
)
_WORKFLOW_RE = re.compile(r"^\.github/workflows/[A-Za-z0-9_.\-/]+\.(?:yml|yaml)$")
_SOURCE_REF_RE = re.compile(r"^refs/(?:heads|tags)/[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
_GH_VERSION_RE = re.compile(r"^gh version ([0-9]+)\.([0-9]+)\.([0-9]+)(?:\s|$)")


class GitHubExecutionTripletError(ValueError):
    """A fail-closed, reason-coded triplet verification error."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = reason_code
        self.detail = detail
        suffix = f": {detail}" if detail else ""
        super().__init__(reason_code + suffix)


def _reject(reason_code: str, detail: str = "") -> None:
    raise GitHubExecutionTripletError(reason_code, detail)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes = b""


CommandRunner = Callable[[Sequence[str], int, int], CommandResult]


@dataclass(frozen=True)
class GitHubWorkflowTrustPolicy:
    """Evaluator-owned GitHub identities; never populate from a receipt file."""

    repository: str
    commit_sha: str
    source_ref: str
    freeze_workflow_path: str
    execute_workflow_path: str

    def validate(self) -> None:
        if not isinstance(self.repository, str) or not _REPOSITORY_RE.fullmatch(
            self.repository
        ) or self.repository.endswith(".git"):
            _reject("POLICY_REPOSITORY")
        if not isinstance(self.commit_sha, str) or not _COMMIT_RE.fullmatch(
            self.commit_sha
        ):
            _reject("POLICY_COMMIT")
        if (
            not isinstance(self.source_ref, str)
            or not _SOURCE_REF_RE.fullmatch(self.source_ref)
            or "//" in self.source_ref
            or ".." in self.source_ref
            or "@{" in self.source_ref
            or self.source_ref.endswith("/")
        ):
            _reject("POLICY_SOURCE_REF")
        for context, workflow in (
            ("freeze", self.freeze_workflow_path),
            ("execute", self.execute_workflow_path),
        ):
            if (
                not isinstance(workflow, str)
                or not _WORKFLOW_RE.fullmatch(workflow)
                or "//" in workflow
                or any(part in ("", ".", "..") for part in workflow.split("/"))
            ):
                _reject("POLICY_WORKFLOW", context)
        if self.freeze_workflow_path == self.execute_workflow_path:
            _reject("WORKFLOW_IDENTITIES_NOT_DISTINCT")

    @property
    def repository_uri(self) -> str:
        return "https://github.com/" + self.repository

    def certificate_identity(self, workflow_path: str) -> str:
        self.validate()
        if workflow_path not in (
            self.freeze_workflow_path,
            self.execute_workflow_path,
        ):
            _reject("UNTRUSTED_WORKFLOW_IDENTITY")
        return f"{self.repository_uri}/{workflow_path}@{self.source_ref}"


@dataclass(frozen=True)
class ReceiptArtifact:
    """Untrusted package locator: path, claimed digest, and expected run ID only."""

    archive_path: Path | str
    archive_sha256: str
    run_id: str

    def validate(self, context: str) -> None:
        if not isinstance(self.archive_path, (str, os.PathLike)):
            _reject("LOCATOR_ARCHIVE_PATH", context)
        if not isinstance(self.archive_sha256, str) or not _SHA256_RE.fullmatch(
            self.archive_sha256
        ):
            _reject("LOCATOR_ARCHIVE_DIGEST", context)
        if not isinstance(self.run_id, str) or not _RUN_ID_RE.fullmatch(self.run_id):
            _reject("LOCATOR_RUN_ID", context)


@dataclass(frozen=True)
class GitHubReceiptLocator:
    """Three per-package receipt subjects, with no GitHub trust configuration."""

    freeze: ReceiptArtifact
    primary: ReceiptArtifact
    repeat: ReceiptArtifact

    def validate(self) -> None:
        artifacts = (
            ("freeze", self.freeze),
            ("primary", self.primary),
            ("repeat", self.repeat),
        )
        for context, artifact in artifacts:
            if not isinstance(artifact, ReceiptArtifact):
                _reject("LOCATOR_SCHEMA", context)
            artifact.validate(context)
        if len({artifact.run_id for _, artifact in artifacts}) != 3:
            _reject("RUN_IDS_NOT_DISTINCT")
        if len({artifact.archive_sha256 for _, artifact in artifacts}) != 3:
            _reject("ARCHIVE_DIGESTS_NOT_DISTINCT")


@dataclass(frozen=True)
class ParsedGitHubAttestation:
    run_id: str
    run_invocation_uri: str
    subject_name: str
    subject_sha256: str
    transparency_log_timestamps: tuple[str, ...]
    transparency_log_values: tuple[datetime, ...]
    certificate_sha256: str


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
        raise GitHubExecutionTripletError("NON_CANONICAL_JSON") from exc


def _no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            _reject("DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def _load_json_bytes(raw: bytes, context: str) -> Any:
    if not isinstance(raw, bytes):
        _reject("RUNNER_CONTRACT", f"{context} output is not bytes")
    if not raw or len(raw) > MAX_CLI_OUTPUT_BYTES:
        _reject("CLI_JSON_SIZE", context)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_object)
    except GitHubExecutionTripletError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GitHubExecutionTripletError("INVALID_CLI_JSON", context) from exc


def _mapping(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _reject("CLI_JSON_SCHEMA", context)
    return value


def _required(value: Mapping[str, Any], fields: set[str], context: str) -> None:
    missing = sorted(fields - set(value))
    if missing:
        _reject("CLI_JSON_SCHEMA", f"{context} missing {','.join(missing)}")


def _parse_rfc3339(value: Any, context: str) -> tuple[str, datetime]:
    if not isinstance(value, str) or not value:
        _reject("TRANSPARENCY_LOG_TIMESTAMP_SCHEMA", context)
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise GitHubExecutionTripletError(
            "TRANSPARENCY_LOG_TIMESTAMP_SCHEMA", context
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        _reject("TRANSPARENCY_LOG_TIMESTAMP_SCHEMA", context)
    return value, parsed


def _path_digest(path_value: Path | str, context: str) -> tuple[Path, str]:
    path = Path(path_value).absolute()
    try:
        before = path.lstat()
    except OSError as exc:
        raise GitHubExecutionTripletError("ARCHIVE_PATH", context) from exc
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (
        path.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or getattr(before, "st_file_attributes", 0) & reparse_flag
    ):
        _reject("ARCHIVE_PATH", f"{context} must be a regular non-reparse file")
    if before.st_size <= 0 or before.st_size > MAX_ARCHIVE_BYTES:
        _reject("ARCHIVE_SIZE", context)
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        after = path.lstat()
    except OSError as exc:
        raise GitHubExecutionTripletError("ARCHIVE_READ", context) from exc
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        _reject("ARCHIVE_CHANGED_DURING_READ", context)
    return path, digest.hexdigest()


def resolve_gh_executable() -> str:
    """Resolve `gh` once and reject a checkout-local executable."""

    candidate = shutil.which("gh")
    if not isinstance(candidate, str) or not candidate:
        _reject("GH_EXECUTABLE_NOT_FOUND")
    try:
        executable = Path(candidate).resolve(strict=True)
        checkout = Path.cwd().resolve(strict=True)
    except OSError as exc:
        raise GitHubExecutionTripletError("GH_EXECUTABLE_RESOLUTION") from exc
    if not executable.is_file():
        _reject("GH_EXECUTABLE_RESOLUTION")
    try:
        executable.relative_to(checkout)
    except ValueError:
        pass
    else:
        _reject("GH_EXECUTABLE_UNTRUSTED_LOCATION")
    return str(executable)


def _default_runner(
    argv: Sequence[str], timeout_seconds: int, maximum_bytes: int
) -> CommandResult:
    if not isinstance(argv, (tuple, list)) or not argv or any(
        not isinstance(item, str) or not item for item in argv
    ):
        _reject("RUNNER_CONTRACT", "argv")
    if argv[0] != "gh":
        _reject("RUNNER_CONTRACT", "executable")
    resolved_argv = [resolve_gh_executable(), *argv[1:]]
    try:
        completed = subprocess.run(
            resolved_argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout_seconds,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        raise GitHubExecutionTripletError("GH_EXECUTION_FAILED") from exc
    if len(completed.stdout) > maximum_bytes or len(completed.stderr) > maximum_bytes:
        _reject("CLI_OUTPUT_SIZE")
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def _run_checked(
    runner: CommandRunner,
    argv: Sequence[str],
    *,
    reason_code: str,
) -> bytes:
    try:
        result = runner(tuple(argv), CLI_TIMEOUT_SECONDS, MAX_CLI_OUTPUT_BYTES)
    except GitHubExecutionTripletError:
        raise
    except Exception as exc:
        raise GitHubExecutionTripletError("RUNNER_FAILED") from exc
    if not isinstance(result, CommandResult):
        _reject("RUNNER_CONTRACT", "result")
    if (
        isinstance(result.returncode, bool)
        or not isinstance(result.returncode, int)
        or not isinstance(result.stdout, bytes)
        or not isinstance(result.stderr, bytes)
    ):
        _reject("RUNNER_CONTRACT", "result fields")
    if len(result.stdout) > MAX_CLI_OUTPUT_BYTES or len(result.stderr) > MAX_CLI_OUTPUT_BYTES:
        _reject("CLI_OUTPUT_SIZE")
    if result.returncode != 0:
        _reject(reason_code)
    return result.stdout


def _verify_gh_version(runner: CommandRunner) -> tuple[int, int, int]:
    raw = _run_checked(runner, ("gh", "--version"), reason_code="GH_VERSION_FAILED")
    try:
        first_line = raw.decode("utf-8").splitlines()[0]
    except (UnicodeDecodeError, IndexError) as exc:
        raise GitHubExecutionTripletError("GH_VERSION_SCHEMA") from exc
    match = _GH_VERSION_RE.match(first_line)
    if match is None:
        _reject("GH_VERSION_SCHEMA")
    version = tuple(int(item) for item in match.groups())
    if version < MINIMUM_GH_VERSION:
        _reject("GH_VERSION_TOO_OLD")
    return version


def build_gh_verify_argv(
    archive_path: Path | str,
    policy: GitHubWorkflowTrustPolicy,
    workflow_path: str,
) -> tuple[str, ...]:
    """Build a policy-pinned online verification command (never a local bundle)."""

    policy.validate()
    identity = policy.certificate_identity(workflow_path)
    return (
        "gh",
        "attestation",
        "verify",
        str(Path(archive_path).absolute()),
        "--repo",
        policy.repository,
        "--hostname",
        "github.com",
        "--cert-identity",
        identity,
        "--cert-oidc-issuer",
        OIDC_ISSUER,
        "--predicate-type",
        PREDICATE_TYPE,
        "--source-digest",
        policy.commit_sha,
        "--signer-digest",
        policy.commit_sha,
        "--source-ref",
        policy.source_ref,
        "--deny-self-hosted-runners",
        "--digest-alg",
        "sha256",
        "--format",
        "json",
    )


def _parse_timestamps(value: Any) -> tuple[tuple[str, ...], tuple[datetime, ...]]:
    if not isinstance(value, list) or not value:
        _reject("TRANSPARENCY_LOG_RECORDS_MISSING")
    parsed: list[tuple[str, datetime]] = []
    for index, raw_timestamp in enumerate(value):
        timestamp = _mapping(raw_timestamp, f"verifiedTimestamps[{index}]")
        _required(timestamp, {"type"}, f"verifiedTimestamps[{index}]")
        if timestamp.get("type") != "Tlog":
            continue
        if set(timestamp) != {"type", "uri", "timestamp"}:
            _reject(
                "TRANSPARENCY_LOG_RECORD_SCHEMA",
                f"verifiedTimestamps[{index}]",
            )
        if timestamp.get("uri") != REKOR_TLOG_URI:
            _reject(
                "TRANSPARENCY_LOG_URI",
                f"verifiedTimestamps[{index}]",
            )
        item = _parse_rfc3339(
            timestamp.get("timestamp"), f"verifiedTimestamps[{index}]"
        )
        parsed.append(item)
    if not parsed:
        _reject("TRANSPARENCY_LOG_MISSING")
    unique = {text: value for text, value in parsed}
    ordered = sorted(unique.items(), key=lambda item: item[1])
    return tuple(item[0] for item in ordered), tuple(item[1] for item in ordered)


def _parse_subject(
    statement_value: Any, expected_sha256: str, context: str
) -> tuple[str, str]:
    statement = _mapping(statement_value, f"{context}.statement")
    _required(statement, {"_type", "predicateType", "subject", "predicate"}, "statement")
    if statement.get("_type") != STATEMENT_TYPE or statement.get(
        "predicateType"
    ) != PREDICATE_TYPE:
        _reject("STATEMENT_POLICY", context)
    _mapping(statement.get("predicate"), f"{context}.statement.predicate")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        _reject("SUBJECT_COUNT", context)
    subject = _mapping(subjects[0], f"{context}.statement.subject[0]")
    _required(subject, {"name", "digest"}, f"{context}.statement.subject[0]")
    name = subject.get("name")
    if not isinstance(name, str) or not name or "\x00" in name:
        _reject("SUBJECT_SCHEMA", context)
    digest = _mapping(subject.get("digest"), f"{context}.statement.subject[0].digest")
    if set(digest) != {"sha256"} or digest.get("sha256") != expected_sha256:
        _reject("SUBJECT_DIGEST_MISMATCH", context)
    return name, expected_sha256


def _parse_certificate(
    certificate_value: Any,
    policy: GitHubWorkflowTrustPolicy,
    workflow_path: str,
    context: str,
) -> tuple[str, str, str]:
    certificate = _mapping(certificate_value, f"{context}.signature.certificate")
    required = {
        "subjectAlternativeName",
        "issuer",
        "githubWorkflowTrigger",
        "githubWorkflowSHA",
        "githubWorkflowRepository",
        "githubWorkflowRef",
        "buildSignerURI",
        "buildSignerDigest",
        "runnerEnvironment",
        "sourceRepositoryURI",
        "sourceRepositoryDigest",
        "sourceRepositoryRef",
        "sourceRepositoryVisibilityAtSigning",
        "buildConfigURI",
        "buildConfigDigest",
        "buildTrigger",
        "runInvocationURI",
    }
    _required(certificate, required, f"{context}.signature.certificate")
    identity = policy.certificate_identity(workflow_path)
    expected = {
        "subjectAlternativeName": identity,
        "issuer": OIDC_ISSUER,
        "githubWorkflowTrigger": "workflow_dispatch",
        "githubWorkflowSHA": policy.commit_sha,
        "githubWorkflowRepository": policy.repository,
        "githubWorkflowRef": policy.source_ref,
        "buildSignerURI": identity,
        "buildSignerDigest": policy.commit_sha,
        "runnerEnvironment": "github-hosted",
        "sourceRepositoryURI": policy.repository_uri,
        "sourceRepositoryDigest": policy.commit_sha,
        "sourceRepositoryRef": policy.source_ref,
        "sourceRepositoryVisibilityAtSigning": "public",
        "buildConfigURI": identity,
        "buildConfigDigest": policy.commit_sha,
        "buildTrigger": "workflow_dispatch",
    }
    for field, expected_value in expected.items():
        if certificate.get(field) != expected_value:
            _reject("CERTIFICATE_POLICY", f"{context}.{field}")
    invocation_uri = certificate.get("runInvocationURI")
    if not isinstance(invocation_uri, str):
        _reject("RUN_INVOCATION_URI", context)
    expression = re.compile(
        r"^"
        + re.escape(policy.repository_uri)
        + r"/actions/runs/([1-9][0-9]{0,19})/attempts/1$"
    )
    match = expression.fullmatch(invocation_uri)
    if match is None:
        _reject("RUN_INVOCATION_URI", context)
    certificate_sha256 = hashlib.sha256(_canonical_bytes(certificate)).hexdigest()
    return match.group(1), invocation_uri, certificate_sha256


def parse_gh_attestation_output(
    raw_json: bytes,
    policy: GitHubWorkflowTrustPolicy,
    workflow_path: str,
    expected_subject_sha256: str,
    expected_run_id: str,
    *,
    context: str,
) -> ParsedGitHubAttestation:
    """Parse one run selected by exact ID after enforcing certificate policy."""

    policy.validate()
    policy.certificate_identity(workflow_path)
    if not _SHA256_RE.fullmatch(expected_subject_sha256):
        _reject("LOCATOR_ARCHIVE_DIGEST", context)
    if not _RUN_ID_RE.fullmatch(expected_run_id):
        _reject("LOCATOR_RUN_ID", context)
    value = _load_json_bytes(raw_json, context)
    if not isinstance(value, list) or not value:
        _reject("ATTESTATION_RESULT_COUNT", context)
    parsed: list[ParsedGitHubAttestation] = []
    for index, raw_entry in enumerate(value):
        entry_context = f"{context}[{index}]"
        entry = _mapping(raw_entry, entry_context)
        _required(entry, {"attestation", "verificationResult"}, entry_context)
        _mapping(entry.get("attestation"), f"{entry_context}.attestation")
        result = _mapping(
            entry.get("verificationResult"), f"{entry_context}.verificationResult"
        )
        _required(
            result,
            {"signature", "verifiedTimestamps", "statement"},
            f"{entry_context}.verificationResult",
        )
        signature = _mapping(result.get("signature"), f"{entry_context}.signature")
        _required(signature, {"certificate"}, f"{entry_context}.signature")
        run_id, run_uri, certificate_sha256 = _parse_certificate(
            signature.get("certificate"), policy, workflow_path, entry_context
        )
        timestamps, timestamp_values = _parse_timestamps(
            result.get("verifiedTimestamps")
        )
        subject_name, subject_sha256 = _parse_subject(
            result.get("statement"), expected_subject_sha256, entry_context
        )
        parsed.append(
            ParsedGitHubAttestation(
                run_id=run_id,
                run_invocation_uri=run_uri,
                subject_name=subject_name,
                subject_sha256=subject_sha256,
                transparency_log_timestamps=timestamps,
                transparency_log_values=timestamp_values,
                certificate_sha256=certificate_sha256,
            )
        )
    selected = [item for item in parsed if item.run_id == expected_run_id]
    if len(selected) != 1:
        _reject("RUN_ATTESTATION_COUNT", context)
    return selected[0]


def _validate_internal_result(
    result: Any, locator: GitHubReceiptLocator
) -> Mapping[str, Any]:
    if not isinstance(result, dict):
        _reject("INTERNAL_RESULT_SCHEMA")
    required_true = (
        "internal_execution_evidence_verified",
        "semantic_roots_equal",
        "archive_digests_distinct",
        "execution_nonces_distinct",
        "execution_times_distinct",
        "primary_finished_before_repeat_started",
    )
    if any(result.get(field) is not True for field in required_true):
        _reject("INTERNAL_RESULT_INCOMPLETE")
    roots = result.get("semantic_roots")
    if not isinstance(roots, dict) or not roots:
        _reject("INTERNAL_RESULT_SCHEMA", "semantic_roots")
    freeze = _mapping(result.get("freeze"), "internal.freeze")
    primary = _mapping(result.get("primary"), "internal.primary")
    repeat = _mapping(result.get("repeat"), "internal.repeat")
    if freeze.get("archive_sha256") != locator.freeze.archive_sha256:
        _reject("INTERNAL_DIGEST_MISMATCH", "freeze")
    if primary.get("archive_sha256") != locator.primary.archive_sha256:
        _reject("INTERNAL_DIGEST_MISMATCH", "primary")
    if repeat.get("archive_sha256") != locator.repeat.archive_sha256:
        _reject("INTERNAL_DIGEST_MISMATCH", "repeat")
    if freeze.get("external_subject_digest_checked") is not True:
        _reject("INTERNAL_RESULT_INCOMPLETE", "freeze digest")
    for context, run in (("primary", primary), ("repeat", repeat)):
        if (
            run.get("external_subject_digest_checked") is not True
            or run.get("external_freeze_subject_digest_checked") is not True
        ):
            _reject("INTERNAL_RESULT_INCOMPLETE", f"{context} digest")
    return result


def verify_github_execution_triplet(
    locator: GitHubReceiptLocator,
    workflow_policy: GitHubWorkflowTrustPolicy,
    archive_policy: trusted_execution_archive.ExecutionArchivePolicy,
    *,
    runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Authenticate all three subjects and recompute both execution archives.

    Invalid policy, bytes, attestations, timing, or internal evidence raises a
    :class:`GitHubExecutionTripletError`.  A valid injected-runner result is
    explicitly test-only and remains unverified.
    """

    if not isinstance(locator, GitHubReceiptLocator):
        _reject("LOCATOR_SCHEMA")
    if not isinstance(workflow_policy, GitHubWorkflowTrustPolicy):
        _reject("POLICY_SCHEMA")
    locator.validate()
    workflow_policy.validate()
    try:
        archive_policy.validate()
    except trusted_execution_archive.ExecutionArchiveVerificationError as exc:
        raise GitHubExecutionTripletError(
            "INTERNAL_POLICY_REJECTED", exc.reason_code
        ) from exc
    artifacts = (
        ("freeze", locator.freeze, workflow_policy.freeze_workflow_path),
        ("primary", locator.primary, workflow_policy.execute_workflow_path),
        ("repeat", locator.repeat, workflow_policy.execute_workflow_path),
    )
    snapshots: dict[str, tuple[Path, str]] = {}
    for context, artifact, _ in artifacts:
        path, digest = _path_digest(artifact.archive_path, context)
        if digest != artifact.archive_sha256:
            _reject("ARCHIVE_DIGEST_MISMATCH", context)
        snapshots[context] = (path, digest)
    if len({path for path, _ in snapshots.values()}) != 3:
        _reject("ARCHIVE_PATHS_NOT_DISTINCT")

    using_builtin_runner = runner is None
    selected_runner = _default_runner if runner is None else runner
    gh_version = _verify_gh_version(selected_runner)
    attestations: dict[str, ParsedGitHubAttestation] = {}
    for context, artifact, workflow_path in artifacts:
        path = snapshots[context][0]
        raw = _run_checked(
            selected_runner,
            build_gh_verify_argv(path, workflow_policy, workflow_path),
            reason_code="GH_ATTESTATION_VERIFY_FAILED",
        )
        attestations[context] = parse_gh_attestation_output(
            raw,
            workflow_policy,
            workflow_path,
            artifact.archive_sha256,
            artifact.run_id,
            context=context,
        )

    for context, artifact, _ in artifacts:
        _, digest_after = _path_digest(snapshots[context][0], context)
        if digest_after != artifact.archive_sha256:
            _reject("ARCHIVE_CHANGED_DURING_VERIFICATION", context)
    if len({item.run_id for item in attestations.values()}) != 3:
        _reject("RUN_IDS_NOT_DISTINCT")
    if len({item.subject_sha256 for item in attestations.values()}) != 3:
        _reject("ARCHIVE_DIGESTS_NOT_DISTINCT")
    freeze_latest = max(attestations["freeze"].transparency_log_values)
    primary_earliest = min(attestations["primary"].transparency_log_values)
    primary_latest = max(attestations["primary"].transparency_log_values)
    repeat_earliest = min(attestations["repeat"].transparency_log_values)
    if not (
        freeze_latest < primary_earliest
        and primary_latest < repeat_earliest
    ):
        _reject("TRANSPARENCY_LOG_CHRONOLOGY")

    try:
        internal_raw = trusted_execution_archive.verify_execution_archive_pair(
            snapshots["freeze"][0],
            snapshots["primary"][0],
            snapshots["repeat"][0],
            archive_policy,
            expected_freeze_sha256=locator.freeze.archive_sha256,
            expected_primary_sha256=locator.primary.archive_sha256,
            expected_repeat_sha256=locator.repeat.archive_sha256,
        )
    except trusted_execution_archive.ExecutionArchiveVerificationError as exc:
        raise GitHubExecutionTripletError(
            "INTERNAL_ARCHIVE_REJECTED", exc.reason_code
        ) from exc
    internal = _validate_internal_result(internal_raw, locator)

    def public_attestation(item: ParsedGitHubAttestation) -> dict[str, Any]:
        return {
            "run_id": item.run_id,
            "run_invocation_uri": item.run_invocation_uri,
            "archive_sha256": item.subject_sha256,
            "certificate_sha256": item.certificate_sha256,
            "transparency_log_timestamps": list(
                item.transparency_log_timestamps
            ),
        }

    live_authenticated = using_builtin_runner
    reason_codes: list[str] = [] if live_authenticated else ["TEST_RUNNER_INJECTED"]
    return {
        "adapter_id": ADAPTER_ID,
        "verified": live_authenticated,
        "live_authenticated": live_authenticated,
        "attestation_policy_satisfied": True,
        "internal_execution_evidence_verified": True,
        "transparency_log_order_verified": True,
        "transparency_log_strict_order": "freeze<primary<repeat",
        "test_runner_injected": not using_builtin_runner,
        "built_in_cli_invoked": using_builtin_runner,
        "schema_observed_by_builtin_cli": using_builtin_runner,
        "reason_codes": reason_codes,
        "gh_version": ".".join(str(item) for item in gh_version),
        "repository": workflow_policy.repository,
        "commit_sha": workflow_policy.commit_sha,
        "source_ref": workflow_policy.source_ref,
        "workflows": {
            "freeze": workflow_policy.freeze_workflow_path,
            "execute": workflow_policy.execute_workflow_path,
        },
        "receipts": {
            "freeze": public_attestation(attestations["freeze"]),
            "primary": public_attestation(attestations["primary"]),
            "repeat": public_attestation(attestations["repeat"]),
        },
        "semantic_roots": internal["semantic_roots"],
        "internal": dict(internal),
    }


__all__ = [
    "ADAPTER_ID",
    "CommandResult",
    "GitHubExecutionTripletError",
    "GitHubReceiptLocator",
    "GitHubWorkflowTrustPolicy",
    "ParsedGitHubAttestation",
    "ReceiptArtifact",
    "build_gh_verify_argv",
    "parse_gh_attestation_output",
    "verify_github_execution_triplet",
]
