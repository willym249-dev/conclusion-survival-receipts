"""Verify, stage, execute, and archive one frozen trusted job.

This bootstrap is intended to run from an evaluator-reviewed, commit-pinned
checkout.  It verifies the complete freeze archive before any frozen Python
byte is executed, materializes only the registered payload projection, runs
the fixed profile command without a shell, and builds a local execution
evidence archive.  Provider authentication remains a separate GitHub/Sigstore
step; this command never labels its own output externally attested.
"""

from __future__ import annotations

import argparse
import json
import os
import platform as platform_module
import re
import stat
import subprocess
import sys
import sysconfig
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from build_trusted_execution_archive import (
    EvidenceArchiveBuildError,
    build_execution_archive,
    compute_gate_binding,
)
from trusted_execution_archive import (
    DEFAULT_COMMAND,
    ExecutionArchivePolicy,
    ExecutionArchiveVerificationError,
    get_job_profile_contract,
    materialize_verified_freeze_payload,
)


BOOTSTRAP_SCHEMA = "csp_verified_execution_bootstrap_v1"
MAX_RUN_SECONDS = 300
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _minimal_child_environment() -> dict[str, str]:
    """Return the complete allowlisted environment for frozen Python code.

    The caller can contain GitHub credentials, cloud tokens, proxy settings,
    user profiles, and tool configuration.  None of those values are needed
    by the stdlib-only frozen runner.  Windows requires its installation root
    in the child environment for normal process/runtime operation, so that is
    the only inherited host datum.
    """

    environment: dict[str, str] = {}
    if os.name == "nt":
        system_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR")
        if (
            not isinstance(system_root, str)
            or not system_root
            or len(system_root) > 1024
            or "\x00" in system_root
            or "\r" in system_root
            or "\n" in system_root
            or not Path(system_root).is_absolute()
        ):
            raise ExecutionArchiveVerificationError("CHILD_ENVIRONMENT")
        environment["SYSTEMROOT"] = system_root
        environment["WINDIR"] = system_root
    return environment


def execute_verified_freeze(
    freeze_archive: Path,
    output_zip: Path,
    *,
    expected_freeze_sha256: str,
    job_profile: str,
    package_id: str,
    ledger_holdout_id: str,
    workflow_commit_sha: str,
    execution_nonce_hex: str,
    work_parent: Path,
) -> dict[str, str]:
    """Run one verified freeze and return a local-only archive receipt."""

    if not _SHA256_RE.fullmatch(expected_freeze_sha256):
        raise ExecutionArchiveVerificationError("EXPECTED_ARCHIVE_DIGEST")
    profile_record = get_job_profile_contract(job_profile)
    contract = profile_record["contract"]
    policy = ExecutionArchivePolicy(
        job_profile=job_profile,
        package_id=package_id,
        ledger_holdout_id=ledger_holdout_id,
        workflow_commit_sha=workflow_commit_sha,
        protocol_sha256=contract["protocol"]["sha256"],
        python_version=contract["runtime"]["python_version"],
    )
    policy.validate()

    parent = Path(work_parent).absolute()
    try:
        parent_status = parent.lstat()
    except OSError as exc:
        raise ExecutionArchiveVerificationError("WORK_PARENT") from exc
    is_junction = getattr(parent, "is_junction", None)
    if (
        not stat.S_ISDIR(parent_status.st_mode)
        or stat.S_ISLNK(parent_status.st_mode)
        or (callable(is_junction) and is_junction())
        or getattr(parent_status, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    ):
        raise ExecutionArchiveVerificationError("WORK_PARENT")
    output_zip = Path(output_zip).absolute()
    if output_zip.parent.resolve() != parent.resolve():
        raise ExecutionArchiveVerificationError("OUTPUT_LOCATION")

    with tempfile.TemporaryDirectory(prefix="verified-execution-", dir=parent) as name:
        work_root = Path(name)
        staged = work_root / "freeze"
        materialize_verified_freeze_payload(
            freeze_archive,
            staged,
            policy,
            expected_archive_sha256=expected_freeze_sha256,
        )
        environment = _minimal_child_environment()
        argv = [sys.executable, *DEFAULT_COMMAND[1:]]
        started_at = _utc_now()
        completed = subprocess.run(
            argv,
            cwd=work_root,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=MAX_RUN_SECONDS,
            env=environment,
            check=False,
        )
        finished_at = _utc_now()
        if completed.returncode != 0:
            raise ExecutionArchiveVerificationError(
                "FROZEN_PROCESS_FAILED", str(completed.returncode)
            )

        pack_dir = work_root / "output"
        anchor_path = work_root / "output.anchor.json"
        gate_binding = compute_gate_binding(
            pack_dir,
            anchor_path,
            package_id=package_id,
            ledger_holdout_id=ledger_holdout_id,
        )
        result = build_execution_archive(
            pack_dir,
            Path(freeze_archive),
            anchor_path,
            output_zip,
            job_profile=job_profile,
            package_id=package_id,
            ledger_holdout_id=ledger_holdout_id,
            expected_gate_binding=gate_binding,
            execution_nonce_hex=execution_nonce_hex,
            python_implementation=platform_module.python_implementation(),
            python_version="Python " + platform_module.python_version(),
            platform=sys.platform,
            machine=sysconfig.get_platform(),
            process_exit_code=completed.returncode,
            started_at=started_at,
            finished_at=finished_at,
            stdout_bytes=completed.stdout,
            stderr_bytes=completed.stderr,
        )
    return {
        "schema": BOOTSTRAP_SCHEMA,
        "status": "BUILT_LOCAL_ONLY_NOT_ATTESTED",
        "archive_path": str(result.archive_path),
        "archive_sha256": result.archive_sha256,
        "execution_holdout_id": result.execution_holdout_id,
        "profile_contract_sha256": result.profile_contract_sha256,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-archive", type=Path, required=True)
    parser.add_argument("--expected-freeze-sha256", required=True)
    parser.add_argument("--output-zip", type=Path, required=True)
    # The evaluator-owned registry, not caller input, decides which profile
    # identifiers are accepted.  Adding another job therefore requires a
    # reviewed code release but no unsafe caller-supplied command surface.
    parser.add_argument("--job-profile", required=True)
    parser.add_argument("--package-id", required=True)
    parser.add_argument("--ledger-holdout-id", required=True)
    parser.add_argument("--workflow-commit-sha", required=True)
    parser.add_argument("--execution-nonce-hex", required=True)
    parser.add_argument("--work-parent", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = execute_verified_freeze(
            args.freeze_archive,
            args.output_zip,
            expected_freeze_sha256=args.expected_freeze_sha256,
            job_profile=args.job_profile,
            package_id=args.package_id,
            ledger_holdout_id=args.ledger_holdout_id,
            workflow_commit_sha=args.workflow_commit_sha,
            execution_nonce_hex=args.execution_nonce_hex,
            work_parent=args.work_parent,
        )
    except (
        EvidenceArchiveBuildError,
        ExecutionArchiveVerificationError,
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:
        reason = getattr(exc, "reason_code", "BOOTSTRAP_FAILED")
        print(json.dumps({"schema": BOOTSTRAP_SCHEMA, "status": "REJECTED", "reason_code": reason}, sort_keys=True))
        return 2
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
