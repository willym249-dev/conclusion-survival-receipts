"""Run one frozen Conclusion Survival Pack job without network or shell use.

This is the executable named by the trusted-execution receipt.  It consumes
only the exact payload layout, checks the stdlib-only runtime locks, and
invokes the frozen customer-pack compiler.  Its bytes must already have been
verified and materialized by the pinned trusted bootstrap; a running frozen
file cannot authenticate itself.  It does not create attestations or claim
that a local invocation is trusted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import sysconfig
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


RUNNER_SCHEMA = "csp_frozen_runner_v1"
LOCK_SCHEMA = "csp_dependency_lock_v1"
RUNTIME_LOCK_SCHEMA = "csp_runtime_lock_v1"
CLAIM_REQUEST_SCHEMA = "trusted_job_request_v1"
JOB_PROFILE_ID = "conclusion_survival_pack_v1"
MAX_JSON_BYTES = 1024 * 1024
MAX_RUN_SECONDS = 300
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

EXPECTED_FROZEN_FILES = {
    "claim_request/request.json",
    "implementation/engine/conclusion_survival.py",
    "implementation/engine/quality_orchestrator.py",
    "implementation/engine/run_customer_pack.py",
    "implementation/requirements.lock",
    "implementation/runtime-lock.json",
    "implementation/tools/run_frozen_holdout.py",
    "input/ai1_response.json",
    "input/ai2_response.json",
    "input/claims.json",
    "input/codebook.json",
    "input/responses.csv",
}


class FrozenRunError(ValueError):
    """A reason-coded frozen-run rejection."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = reason_code
        super().__init__(reason_code + (f": {detail}" if detail else ""))


def _reject(reason_code: str, detail: str = "") -> None:
    raise FrozenRunError(reason_code, detail)


def _is_link_or_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and is_junction():
            return True
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError as exc:
        raise FrozenRunError("PATH_INSPECTION_FAILED", str(path)) from exc
    return bool(attributes & 0x400)


def _inspect_tree(root: Path) -> dict[str, Path]:
    if not root.is_dir() or _is_link_or_reparse(root):
        _reject("FROZEN_ROOT_INVALID")
    result: dict[str, Path] = {}
    # os.walk does not follow directory links here.  Inspect every listed
    # directory entry before descent so a symlink/junction/reparse point is
    # rejected rather than silently skipped or traversed by pathlib globbing.
    for current, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        for name in list(directory_names):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if _is_link_or_reparse(path):
                _reject("LINK_OR_REPARSE_REJECTED", relative)
            if not path.is_dir():
                _reject("NON_DIRECTORY_ENTRY", relative)
        for name in file_names:
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if _is_link_or_reparse(path):
                _reject("LINK_OR_REPARSE_REJECTED", relative)
            if not path.is_file():
                _reject("NON_REGULAR_FILE", relative)
            result[relative] = path
    if set(result) != EXPECTED_FROZEN_FILES:
        extra = sorted(set(result) - EXPECTED_FROZEN_FILES)
        missing = sorted(EXPECTED_FROZEN_FILES - set(result))
        _reject("FROZEN_ALLOWLIST_MISMATCH", f"extra={extra}; missing={missing}")
    return result


def _load_json_object(path: Path, context: str) -> dict[str, Any]:
    raw = path.read_bytes()
    if not raw or len(raw) > MAX_JSON_BYTES:
        _reject("JSON_SIZE", context)

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                _reject("DUPLICATE_JSON_KEY", context)
            result[key] = value
        return result

    def no_constants(value: str) -> None:
        _reject("NONFINITE_JSON", f"{context}.{value}")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants,
        )
    except FrozenRunError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FrozenRunError("INVALID_JSON", context) from exc
    if not isinstance(value, dict):
        _reject("JSON_OBJECT_REQUIRED", context)
    return value


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _verify_runtime_lock(path: Path) -> None:
    lock = _load_json_object(path, "runtime lock")
    if set(lock) != {
        "schema",
        "dependency_mode",
        "third_party_packages",
    }:
        _reject("RUNTIME_LOCK_SCHEMA")
    expected = {
        "schema": LOCK_SCHEMA,
        "dependency_mode": "stdlib_only",
        "third_party_packages": [],
    }
    if lock != expected:
        _reject("RUNTIME_LOCK_MISMATCH")


def _verify_host_runtime_lock(path: Path) -> None:
    lock = _load_json_object(path, "host runtime lock")
    if set(lock) != {
        "schema",
        "runner_label",
        "python_implementation",
        "python_version",
        "platform",
        "machine",
        "dependency_mode",
    }:
        _reject("HOST_RUNTIME_LOCK_SCHEMA")
    expected = {
        "schema": RUNTIME_LOCK_SCHEMA,
        "runner_label": "windows-2025",
        "python_implementation": platform.python_implementation(),
        "python_version": platform.python_version(),
        "platform": sys.platform,
        # This is a pure in-process lookup. platform.machine() may invoke a
        # shell on Windows, which is outside this runner's trust boundary.
        "machine": sysconfig.get_platform(),
        "dependency_mode": "stdlib_only",
    }
    if lock != expected:
        _reject("HOST_RUNTIME_LOCK_MISMATCH")


def _parse_utc(value: Any) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        _reject("CLAIM_REQUEST_TIME")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise FrozenRunError("CLAIM_REQUEST_TIME") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        _reject("CLAIM_REQUEST_TIME")


def _verify_claim_request(path: Path, claims_path: Path) -> None:
    request = _load_json_object(path, "claim request")
    if set(request) != {
        "schema",
        "job_profile",
        "profile_contract_sha256",
        "package_id",
        "ledger_holdout_id",
        "claims_sha256",
        "requested_at",
    }:
        _reject("CLAIM_REQUEST_SCHEMA")
    if request.get("schema") != CLAIM_REQUEST_SCHEMA:
        _reject("CLAIM_REQUEST_SCHEMA")
    if request.get("job_profile") != JOB_PROFILE_ID:
        _reject("CLAIM_REQUEST_PROFILE")
    profile_digest = request.get("profile_contract_sha256")
    if not isinstance(profile_digest, str) or not _SHA256_RE.fullmatch(profile_digest):
        _reject("CLAIM_REQUEST_PROFILE_DIGEST")
    if not _SAFE_ID_RE.fullmatch(request.get("package_id", "")):
        _reject("CLAIM_REQUEST_PACKAGE_ID")
    if not _SAFE_ID_RE.fullmatch(request.get("ledger_holdout_id", "")):
        _reject("CLAIM_REQUEST_LEDGER_ID")
    digest = request.get("claims_sha256")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest) or digest != _sha256(claims_path):
        _reject("CLAIM_REQUEST_CLAIMS_MISMATCH")
    _parse_utc(request.get("requested_at"))


def _minimal_child_environment() -> dict[str, str]:
    """Return an exact environment allowlist for the customer-pack child."""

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
            _reject("CHILD_ENVIRONMENT")
        environment["SYSTEMROOT"] = system_root
        environment["WINDIR"] = system_root
    return environment


def run_frozen_holdout(frozen_root: Path) -> int:
    """Validate and execute one exact frozen profile; return child exit code."""

    # Inspect the lexical root before any resolution. Resolving first would
    # erase evidence that the caller supplied a root symlink or junction.
    root = frozen_root.absolute()
    if not root.exists() or _is_link_or_reparse(root):
        _reject("FROZEN_ROOT_INVALID")
    files = _inspect_tree(root)
    _verify_runtime_lock(files["implementation/requirements.lock"])
    _verify_host_runtime_lock(files["implementation/runtime-lock.json"])
    _verify_claim_request(
        files["claim_request/request.json"],
        files["input/claims.json"],
    )

    work_root = Path.cwd().absolute()
    if not work_root.is_dir() or _is_link_or_reparse(work_root):
        _reject("WORK_ROOT_INVALID")
    output_dir = work_root / "output"
    output_anchor = work_root / "output.anchor.json"
    for candidate in (output_dir, output_anchor):
        if candidate.is_symlink():
            _reject("OUTPUT_EXISTS")
        try:
            candidate.lstat()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise FrozenRunError("OUTPUT_PATH_INSPECTION_FAILED") from exc
        else:
            _reject("OUTPUT_EXISTS")
    runner = files["implementation/engine/run_customer_pack.py"]
    argv = [
        sys.executable,
        "-E",
        "-S",
        "-s",
        "-B",
        str(runner),
        "--responses",
        str(files["input/responses.csv"]),
        "--codebook",
        str(files["input/codebook.json"]),
        "--claims",
        str(files["input/claims.json"]),
        "--ai1-response",
        str(files["input/ai1_response.json"]),
        "--ai2-response",
        str(files["input/ai2_response.json"]),
        "--output-dir",
        str(output_dir),
    ]
    environment = _minimal_child_environment()
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=MAX_RUN_SECONDS,
            env=environment,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FrozenRunError("CHILD_EXECUTION_FAILED") from exc
    sys.stdout.buffer.write(completed.stdout)
    sys.stderr.buffer.write(completed.stderr)
    return completed.returncode


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv != ["--frozen", "freeze"]:
        print(json.dumps({"schema": RUNNER_SCHEMA, "status": "REJECTED", "reason_code": "COMMAND_MISMATCH"}, sort_keys=True))
        return 2
    args = _build_parser().parse_args(raw_argv)
    try:
        return run_frozen_holdout(args.frozen)
    except (FrozenRunError, OSError) as exc:
        reason = exc.reason_code if isinstance(exc, FrozenRunError) else "FILESYSTEM_ERROR"
        print(json.dumps({"schema": RUNNER_SCHEMA, "status": "REJECTED", "reason_code": reason}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
