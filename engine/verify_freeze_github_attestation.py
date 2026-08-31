"""Authenticate a downloaded freeze before any frozen byte is executed.

This is the pre-execution external half of the trusted-freeze boundary.  It
hashes the exact local subject, invokes the built-in GitHub CLI with a pinned
workflow policy, parses the authenticated certificate through
``trusted_github_execution_triplet``, and hashes the subject again.  Internal
ZIP/profile verification and payload materialization remain the next separate
steps.

The callable accepts an injected runner only for tests.  Such a result is
always labelled test-only and can never satisfy the live pre-execution gate.
The CLI exposes no runner injection and always uses the subprocess path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from trusted_github_execution_triplet import (
    CommandResult,
    GitHubExecutionTripletError,
    GitHubWorkflowTrustPolicy,
    ReceiptArtifact,
    build_gh_verify_argv,
    parse_gh_attestation_output,
    resolve_gh_executable,
)


SCHEMA = "csp_pre_execution_freeze_attestation_v1"
ADAPTER_ID = "github_cli_pre_execution_freeze_attestation_v1"
FREEZE_WORKFLOW_PATH = ".github/workflows/freeze.yml"
EXECUTE_WORKFLOW_PATH = ".github/workflows/execute.yml"
MINIMUM_GH_VERSION = (2, 97, 0)
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_CLI_OUTPUT_BYTES = 8 * 1024 * 1024
CLI_TIMEOUT_SECONDS = 120
_GH_VERSION_RE = re.compile(r"^gh version ([0-9]+)\.([0-9]+)\.([0-9]+)(?:\s|$)")


class FreezeGitHubAttestationError(ValueError):
    """A fail-closed, reason-coded pre-execution authentication error."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = reason_code
        self.detail = detail
        super().__init__(reason_code + (f": {detail}" if detail else ""))


def _reject(reason_code: str, detail: str = "") -> None:
    raise FreezeGitHubAttestationError(reason_code, detail)


CommandRunner = Callable[[Sequence[str], int, int], CommandResult]


@dataclass(frozen=True)
class _FileSnapshot:
    path: Path
    sha256: str
    identity: tuple[int, int, int, int, int, int]


def _snapshot_file(path_value: Path | str) -> _FileSnapshot:
    if not isinstance(path_value, (str, os.PathLike)):
        _reject("ARCHIVE_PATH")
    try:
        path = Path(path_value).absolute()
        before = path.lstat()
    except (OSError, TypeError, ValueError) as exc:
        raise FreezeGitHubAttestationError("ARCHIVE_PATH") from exc
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    before_attributes = getattr(before, "st_file_attributes", 0)
    if (
        path.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or before_attributes & reparse_flag
    ):
        _reject("ARCHIVE_PATH", "regular non-reparse file required")
    if before.st_size <= 0 or before.st_size > MAX_ARCHIVE_BYTES:
        _reject("ARCHIVE_SIZE")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        after = path.lstat()
    except OSError as exc:
        raise FreezeGitHubAttestationError("ARCHIVE_READ") from exc
    after_attributes = getattr(after, "st_file_attributes", 0)
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before_attributes,
    )
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after_attributes,
    )
    if before_identity != after_identity:
        _reject("ARCHIVE_CHANGED_DURING_READ")
    return _FileSnapshot(path, digest.hexdigest(), after_identity)


def _default_runner(
    argv: Sequence[str], timeout_seconds: int, maximum_bytes: int
) -> CommandResult:
    if not isinstance(argv, (tuple, list)) or not argv or any(
        not isinstance(item, str) or not item for item in argv
    ):
        _reject("RUNNER_CONTRACT", "argv")
    if argv[0] != "gh":
        _reject("RUNNER_CONTRACT", "executable")
    try:
        resolved_argv = [resolve_gh_executable(), *argv[1:]]
    except GitHubExecutionTripletError as exc:
        raise FreezeGitHubAttestationError(exc.reason_code, exc.detail) from exc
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
        raise FreezeGitHubAttestationError("GH_EXECUTION_FAILED") from exc
    if len(completed.stdout) > maximum_bytes or len(completed.stderr) > maximum_bytes:
        _reject("CLI_OUTPUT_SIZE")
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def _run_checked(
    runner: CommandRunner, argv: Sequence[str], *, reason_code: str
) -> bytes:
    try:
        result = runner(tuple(argv), CLI_TIMEOUT_SECONDS, MAX_CLI_OUTPUT_BYTES)
    except FreezeGitHubAttestationError:
        raise
    except Exception as exc:
        raise FreezeGitHubAttestationError("RUNNER_FAILED") from exc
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
        line = raw.decode("utf-8").splitlines()[0]
    except (UnicodeDecodeError, IndexError) as exc:
        raise FreezeGitHubAttestationError("GH_VERSION_SCHEMA") from exc
    match = _GH_VERSION_RE.match(line)
    if match is None:
        _reject("GH_VERSION_SCHEMA")
    version = tuple(int(value) for value in match.groups())
    if version < MINIMUM_GH_VERSION:
        _reject("GH_VERSION_TOO_OLD")
    return version


def verify_freeze_github_attestation(
    freeze_archive: Path | str,
    *,
    expected_freeze_sha256: str,
    expected_run_id: str,
    workflow_policy: GitHubWorkflowTrustPolicy,
    runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Authenticate one exact freeze subject before execution.

    A caller-supplied runner is a test double.  It may prove parser/policy
    behavior but never produces a live-authenticated result.
    """

    if not isinstance(workflow_policy, GitHubWorkflowTrustPolicy):
        _reject("POLICY_SCHEMA")
    try:
        workflow_policy.validate()
        ReceiptArtifact(
            archive_path=freeze_archive,
            archive_sha256=expected_freeze_sha256,
            run_id=expected_run_id,
        ).validate("freeze")
    except GitHubExecutionTripletError as exc:
        raise FreezeGitHubAttestationError(exc.reason_code, exc.detail) from exc
    if workflow_policy.freeze_workflow_path != FREEZE_WORKFLOW_PATH:
        _reject("FREEZE_WORKFLOW_NOT_FIXED")
    if workflow_policy.execute_workflow_path != EXECUTE_WORKFLOW_PATH:
        _reject("EXECUTE_WORKFLOW_NOT_FIXED")

    before = _snapshot_file(freeze_archive)
    if before.sha256 != expected_freeze_sha256:
        _reject("ARCHIVE_DIGEST_MISMATCH", "before gh verification")
    using_builtin_runner = runner is None
    selected_runner = _default_runner if runner is None else runner
    version = _verify_gh_version(selected_runner)
    raw = _run_checked(
        selected_runner,
        build_gh_verify_argv(
            before.path,
            workflow_policy,
            FREEZE_WORKFLOW_PATH,
        ),
        reason_code="GH_ATTESTATION_VERIFY_FAILED",
    )
    try:
        parsed = parse_gh_attestation_output(
            raw,
            workflow_policy,
            FREEZE_WORKFLOW_PATH,
            expected_freeze_sha256,
            expected_run_id,
            context="freeze",
        )
    except GitHubExecutionTripletError as exc:
        raise FreezeGitHubAttestationError(exc.reason_code, exc.detail) from exc
    after = _snapshot_file(before.path)
    if after.sha256 != expected_freeze_sha256:
        _reject("ARCHIVE_CHANGED_DURING_VERIFICATION", "digest")
    if after.identity != before.identity:
        _reject("ARCHIVE_CHANGED_DURING_VERIFICATION", "identity")

    live_authenticated = using_builtin_runner
    return {
        "schema": SCHEMA,
        "adapter_id": ADAPTER_ID,
        "status": "VERIFIED" if live_authenticated else "TEST_ONLY_POLICY_SATISFIED",
        "verified": live_authenticated,
        "live_authenticated": live_authenticated,
        "pre_execution_gate_satisfied": live_authenticated,
        "attestation_policy_satisfied": True,
        "archive_hash_before_verified": True,
        "archive_hash_after_verified": True,
        "transparency_log_verified": True,
        "test_runner_injected": not using_builtin_runner,
        "built_in_cli_invoked": using_builtin_runner,
        "reason_codes": [] if live_authenticated else ["TEST_RUNNER_INJECTED"],
        "gh_version": ".".join(str(value) for value in version),
        "repository": workflow_policy.repository,
        "commit_sha": workflow_policy.commit_sha,
        "source_ref": workflow_policy.source_ref,
        "workflow_identity": workflow_policy.certificate_identity(
            FREEZE_WORKFLOW_PATH
        ),
        "run_id": parsed.run_id,
        "run_invocation_uri": parsed.run_invocation_uri,
        "archive_sha256": parsed.subject_sha256,
        "certificate_sha256": parsed.certificate_sha256,
        "transparency_log_timestamps": list(
            parsed.transparency_log_timestamps
        ),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-archive", type=Path, required=True)
    parser.add_argument("--expected-freeze-sha256", required=True)
    parser.add_argument("--expected-run-id", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--source-ref", required=True)
    return parser


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    policy = GitHubWorkflowTrustPolicy(
        repository=args.repository,
        commit_sha=args.commit_sha,
        source_ref=args.source_ref,
        freeze_workflow_path=FREEZE_WORKFLOW_PATH,
        execute_workflow_path=EXECUTE_WORKFLOW_PATH,
    )
    try:
        result = verify_freeze_github_attestation(
            args.freeze_archive,
            expected_freeze_sha256=args.expected_freeze_sha256,
            expected_run_id=args.expected_run_id,
            workflow_policy=policy,
        )
    except (FreezeGitHubAttestationError, GitHubExecutionTripletError) as exc:
        print(
            _canonical_json(
                {
                    "schema": SCHEMA,
                    "status": "REJECTED",
                    "verified": False,
                    "live_authenticated": False,
                    "pre_execution_gate_satisfied": False,
                    "reason_code": getattr(exc, "reason_code", "VERIFICATION_FAILED"),
                }
            )
        )
        return 2
    print(_canonical_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ADAPTER_ID",
    "EXECUTE_WORKFLOW_PATH",
    "FREEZE_WORKFLOW_PATH",
    "FreezeGitHubAttestationError",
    "SCHEMA",
    "main",
    "verify_freeze_github_attestation",
]
