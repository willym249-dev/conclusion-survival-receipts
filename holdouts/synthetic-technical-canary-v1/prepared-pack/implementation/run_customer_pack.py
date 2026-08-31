"""Atomically compile accepted reviews and generate a customer conclusion pack.

The command does not call a model. It requires already completed, independently
provenanced AI1 and AI2 artifacts, validates them with ``quality_orchestrator``,
runs the deterministic conclusion engine, hashes the complete audit bundle, and
publishes the directory only after every stage succeeds. It also ships the
exact local implementation sources and emits a sibling digest anchor that the
owner can record outside the bundle for tamper evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Sequence

from conclusion_survival import (
    MODULE_SOURCE_SHA256_AT_IMPORT as CONCLUSION_SOURCE_SHA256_AT_IMPORT,
    IntakeError,
    write_pack,
)
from quality_orchestrator import (
    MODULE_SOURCE_SHA256_AT_IMPORT as ORCHESTRATOR_SOURCE_SHA256_AT_IMPORT,
    OrchestrationError,
    run_orchestration,
)


CUSTOMER_RUNNER_VERSION = "0.2.2"
ANCHOR_VERSION = "0.1.0"
IMPLEMENTATION_FILE_NAMES = (
    "conclusion_survival.py",
    "quality_orchestrator.py",
    "run_customer_pack.py",
)
MODULE_SOURCE_SHA256_AT_IMPORT = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
EXPECTED_IMPLEMENTATION_HASHES = {
    "conclusion_survival.py": CONCLUSION_SOURCE_SHA256_AT_IMPORT,
    "quality_orchestrator.py": ORCHESTRATOR_SOURCE_SHA256_AT_IMPORT,
    "run_customer_pack.py": MODULE_SOURCE_SHA256_AT_IMPORT,
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_inventory(root: Path) -> dict[str, dict[str, Any]]:
    inventory: dict[str, dict[str, Any]] = {}
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        if relative == "customer_pack_manifest.json":
            continue
        inventory[relative] = {"bytes": path.stat().st_size, "sha256": _sha256(path)}
    return inventory


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()


def _snapshot_loaded_implementation(engine_dir: Path) -> dict[str, bytes]:
    snapshots: dict[str, bytes] = {}
    for name in IMPLEMENTATION_FILE_NAMES:
        payload = (engine_dir / name).read_bytes()
        if hashlib.sha256(payload).hexdigest() != EXPECTED_IMPLEMENTATION_HASHES[name]:
            raise OrchestrationError("IMPLEMENTATION_DRIFT", f"{name} differs from its import-time source")
        snapshots[name] = payload
    return snapshots


def _verify_unchanged_implementation(engine_dir: Path, snapshots: dict[str, bytes]) -> None:
    for name, payload in snapshots.items():
        if (engine_dir / name).read_bytes() != payload:
            raise OrchestrationError("IMPLEMENTATION_DRIFT", f"{name} changed during execution")


def _verify_hashed_outputs(root: Path, outputs: dict[str, Any], context: str) -> None:
    if not isinstance(outputs, dict) or not outputs:
        raise OrchestrationError("MANIFEST_INVALID", f"{context}.outputs")
    root = root.resolve()
    names = {key: value for key, value in outputs.items() if not key.endswith("_sha256")}
    for key, name in names.items():
        digest_key = key + "_sha256"
        if digest_key not in outputs or not isinstance(name, str) or Path(name).name != name:
            raise OrchestrationError("MANIFEST_INVALID", f"{context}.{key}")
        path = (root / name).resolve()
        if path.parent != root or not path.is_file() or _sha256(path) != outputs[digest_key]:
            raise OrchestrationError("ARTIFACT_HASH_MISMATCH", f"{context}.{key}")


def _verify_conclusion_outputs(root: Path, manifest: dict[str, Any]) -> None:
    outputs = manifest.get("outputs")
    hashes = manifest.get("output_hashes")
    if not isinstance(outputs, dict) or not isinstance(hashes, dict):
        raise OrchestrationError("MANIFEST_INVALID", "conclusion outputs")
    expected = {
        key: outputs[key]
        for key in ("annotated_responses", "conclusion_results", "decision_receipt")
    }
    expected.update(hashes)
    _verify_hashed_outputs(root, expected, "conclusion")


def run_customer_pack(
    responses_path: Path,
    codebook_path: Path,
    claims_path: Path,
    ai1_response_path: Path,
    ai2_response_path: Path,
    final_output_dir: Path,
) -> dict[str, Any]:
    """Create a tamper-evident audit pack, or leave no owned outputs on failure."""

    final_output_dir = final_output_dir.resolve()
    parent = final_output_dir.parent
    anchor_path = parent / f"{final_output_dir.name}.anchor.json"
    if final_output_dir.exists() or anchor_path.exists():
        raise OrchestrationError("OUTPUT_EXISTS", "final customer pack or anchor already exists")
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{final_output_dir.name}.staging-", dir=str(parent))
    )
    published = False
    anchor_created = False
    try:
        engine_dir = Path(__file__).resolve().parent
        implementation_snapshots = _snapshot_loaded_implementation(engine_dir)
        implementation_dir = staging / "implementation"
        implementation_dir.mkdir(parents=True, exist_ok=False)
        for name in IMPLEMENTATION_FILE_NAMES:
            (implementation_dir / name).write_bytes(implementation_snapshots[name])
        orchestration_dir = staging / "orchestration"
        conclusion_dir = staging / "conclusion_pack"
        orchestration_manifest = run_orchestration(
            responses_path,
            codebook_path,
            claims_path,
            ai1_response_path,
            ai2_response_path,
            orchestration_dir,
        )
        _verify_hashed_outputs(
            orchestration_dir,
            orchestration_manifest.get("outputs", {}),
            "orchestration",
        )
        recorded_orchestration_manifest = json.loads(
            (orchestration_dir / "orchestration_manifest.json").read_text(encoding="utf-8")
        )
        if recorded_orchestration_manifest != orchestration_manifest:
            raise OrchestrationError("MANIFEST_INVALID", "orchestration manifest differs from return value")
        claims_snapshot = orchestration_dir / orchestration_manifest["outputs"]["source_claims"]
        production_input = orchestration_dir / orchestration_manifest["outputs"]["production_input"]
        conclusion_manifest = write_pack(
            production_input,
            claims_snapshot,
            conclusion_dir,
        )
        if conclusion_manifest["claims_sha256"] != orchestration_manifest["source_input_hashes"]["claims_sha256"]:
            raise OrchestrationError("SNAPSHOT_MISMATCH", "executed claims differ from reviewed source snapshot")
        if conclusion_manifest["survey_sha256"] != orchestration_manifest["outputs"]["production_input_sha256"]:
            raise OrchestrationError("SNAPSHOT_MISMATCH", "executed production input differs from accepted compilation")
        _verify_hashed_outputs(
            orchestration_dir,
            orchestration_manifest["outputs"],
            "orchestration",
        )
        _verify_conclusion_outputs(conclusion_dir, conclusion_manifest)
        _verify_unchanged_implementation(engine_dir, implementation_snapshots)
        for name, payload in implementation_snapshots.items():
            if (implementation_dir / name).read_bytes() != payload:
                raise OrchestrationError("IMPLEMENTATION_DRIFT", f"bundled {name} changed")
        artifacts = _artifact_inventory(staging)
        manifest = {
            "customer_runner_version": CUSTOMER_RUNNER_VERSION,
            "status": "COMPLETE",
            "response_count": conclusion_manifest["response_count"],
            "claim_count": conclusion_manifest["claim_count"],
            "review_projection_hashes": orchestration_manifest["review_projection_hashes"],
            "review_projection_sha256": orchestration_manifest["review_projection_sha256"],
            "source_input_hashes": orchestration_manifest["source_input_hashes"],
            "full_normalized_bundle_sha256": orchestration_manifest["full_normalized_bundle_sha256"],
            "review_artifacts": orchestration_manifest["review_artifacts"],
            "artifacts": artifacts,
            "execution_boundary": {
                "live_model_invoked": False,
                "review_artifacts_supplied_externally": True,
                "review_provenance_external_authenticity_verified": False,
                "individual_human_or_ai_identity_inferred": False,
                "source_input_files_copied_into_pack": True,
                "data_inputs_self_contained_for_engine_rerun": True,
            },
            "commercial_boundary": (
                "A completed technical audit artifact is not a paid pilot, customer "
                "acceptance, revenue, or proof of market demand."
            ),
            "manifest_note": "Every other file is hashed; this manifest does not self-hash.",
        }
        manifest_path = staging / "customer_pack_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        _verify_unchanged_implementation(engine_dir, implementation_snapshots)
        if _artifact_inventory(staging) != artifacts:
            raise OrchestrationError("ARTIFACT_HASH_MISMATCH", "staging artifacts changed before publication")
        anchor = {
            "anchor_version": ANCHOR_VERSION,
            "customer_pack_manifest_sha256": _sha256(manifest_path),
            "artifact_inventory_sha256": _canonical_sha256(manifest["artifacts"]),
            "recording_instruction": (
                "Record this anchor outside the delivered pack. A local sibling anchor alone "
                "does not prove third-party timestamping or immutability."
            ),
        }
        os.replace(staging, final_output_dir)
        published = True
        try:
            with anchor_path.open("x", encoding="utf-8", newline="\n") as handle:
                anchor_created = True
                handle.write(json.dumps(anchor, indent=2, sort_keys=True) + "\n")
        except Exception:
            if anchor_created and anchor_path.exists():
                anchor_path.unlink()
            shutil.rmtree(final_output_dir)
            published = False
            raise
        return manifest
    finally:
        if not published and staging.exists():
            # `staging` is created by this function under the resolved final
            # parent; never remove a caller-supplied directory.
            shutil.rmtree(staging)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--responses", type=Path, required=True)
    parser.add_argument("--codebook", type=Path, required=True)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--ai1-response", type=Path, required=True)
    parser.add_argument("--ai2-response", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        manifest = run_customer_pack(
            args.responses,
            args.codebook,
            args.claims,
            args.ai1_response,
            args.ai2_response,
            args.output_dir,
        )
    except (OrchestrationError, IntakeError) as exc:
        reason = exc.reason_code if isinstance(exc, OrchestrationError) else "CONCLUSION_REJECTED"
        print(json.dumps({"status": "REJECTED", "reason_code": reason}, sort_keys=True))
        return 2
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
