# Trusted Freeze and Separate-Execution Protocol

Protocol implementation version: `0.1.2-draft`

Receipt schemas: `csp_trusted_freeze_v2`, `csp_trusted_execution_v2`, and
`csp_execution_environment_v2`

Current status: **INTERNAL BUILDER, BYTE VERIFIER, MATERIALIZER, AND FROZEN
RUNNER IMPLEMENTED AND LOCALLY TESTED; ONE PUBLIC SYNTHETIC
FREEZE/PRIMARY/REPEAT TRIPLET VERIFIED FOR THE PREVIOUS PROTOCOL RELEASE;
EVERY NEW PROTOCOL DIGEST STILL REQUIRES ITS OWN FRESH TRIPLET**.
The local implementation can build deterministic evidence archives, reject
unsafe archives, recompute their receipts and roots, materialize a verified
payload-only staging tree, and run the registered profile through the frozen
dispatcher. Those checks do not authenticate GitHub, Sigstore, a workflow
identity, a hosted runner, or a separate external invocation. Local evidence
must never be described as attested evidence. Protocol release `0.1.1-draft`
was exercised by the public synthetic triplet at GitHub runs `33440182849`,
`33440656141`, and `33440782012`; the separately preserved live receipt is
the release-specific evidence. That technical canary is not customer,
provider-review, generic-holdout, demand, payment, deployment, or revenue
proof, and it does not authenticate a later protocol digest by inheritance.

## Purpose and trust boundary

Two byte-identical output directories do not prove that a program executed
twice. Complete proof under this protocol requires both layers:

1. GitHub CLI and Sigstore evidence authenticate the exact archive subject,
   public repository, certificate workflow identity, pinned source/signer
   commit, source ref, GitHub-hosted runner, run, and gh-verified Rekor
   transparency-log timestamp.
2. `engine/trusted_execution_archive.py` reads the real subject bytes and
   recomputes the exact allowlist, approved implementation hashes, roots,
   identity binding, receipts, output binding, and two-run equivalence.

Neither layer substitutes for the other. A valid local archive is not an
attestation, and a successful `gh attestation verify` exit is not proof that
the internal receipts are truthful.

## Owner gates

Nothing here authorizes creating or making a GitHub repository public;
committing or pushing a workflow; uploading any holdout, customer material, or
evidence archive; dispatching a workflow; publishing an attestation or
artifact; adding credentials; spending money; contacting a source; accepting
customer data; or delivering a customer result.

Before an external trial, the owner must approve the dedicated public receipt
repository, the exact sanitized bytes GitHub will process, the full 40-hex
commit and protected ref, the exact `freeze.yml` and `execute.yml` bytes and
certificate identities, every action pinned to a full commit digest, and the
public metadata exposure. Direct identifiers, open text, protected attributes,
private customer material, owner keys, and secrets are forbidden. Until those
approvals and real receipts exist, the external gate remains blocked.

## Immutable evaluator-owned job profiles

The executable surface comes from a private evaluator-owned registry in
`engine/trusted_execution_archive.py`. A caller cannot provide a command,
allowlist, implementation digest, runtime target, or dependency policy.

Only this profile is registered:

```text
conclusion_survival_pack_v1
```

Its `csp_job_profile_contract_v1` digest binds the receipt schemas, tree-hash
schema, exact implementation/input/request/output allowlists, approved
implementation SHA-256 values, dependency/runtime locks, exact command,
protocol path/version/digest, runner label, Python implementation/version,
platform, machine, and dependency mode.

A future job requires an evaluator code release adding a new fixed profile,
handler and request validation, output and gate binding, approved byte hashes,
adversarial tests, and independent review. It must receive a new contract
digest. A locator, environment variable, workflow input, or caller-controlled
JSON may not extend the registry.

## Required external state

1. The evaluator requires GitHub CLI `2.97.0` or newer.
2. The receipt repository must be public, dedicated, and owner-approved.
3. One owner-approved exact source ref must select reviewed `freeze.yml` and
   `execute.yml` at one accepted commit. A branch ref should be protected. A
   tag ref is acceptable only when evaluator policy separately pins both the
   full commit digest and exact tag ref; moving the tag cannot change the
   accepted commit.
4. Every action must use a full 40-hex commit digest; mutable tags are invalid.
5. Both workflows must use `windows-2025`, minimum permissions, and
   GitHub-hosted runners. Self-hosted runners are forbidden.
6. The accepted repository, certificate identities, commit, and ref are
   evaluator-owned policy, never evidence-locator fields.
7. The registered runtime is CPython `3.12.10` on `win32` / `win-amd64` with
   committed stdlib-only dependency and runtime locks.

## Safe archives and canonical tree hashing

The verifier reads real regular, non-reparse archive files and hashes their
exact bytes. It rejects absolute or drive-qualified paths, `..`, backslashes,
alternate-data-stream syntax, non-NFC spelling, duplicate or case-fold
collisions, file/directory collisions, symlinks, junctions, devices,
encryption, unsupported compression, oversized content, and excessive
compression ratios.

For every file under a selected tree prefix, it records exactly `path`,
`bytes`, and `sha256`, sorts records by the UTF-8 bytes of `path`, canonicalizes
the array as UTF-8 JSON with sorted object keys and no insignificant
whitespace, and hashes those bytes. ZIP timestamps, member order, compression,
and filesystem metadata are excluded from tree roots. The exact ZIP SHA-256 is
the external subject.

## Pre-execution trusted job request

The freeze contains canonical `claim_request/request.json` with exactly:

```json
{
  "schema": "trusted_job_request_v1",
  "job_profile": "conclusion_survival_pack_v1",
  "profile_contract_sha256": "<registered profile contract sha256>",
  "package_id": "<package id>",
  "ledger_holdout_id": "<ledger campaign holdout id>",
  "claims_sha256": "<sha256 of input/claims.json>",
  "requested_at": "<RFC3339 UTC>"
}
```

No extra or missing key is accepted. Profile, contract, package, ledger
campaign, and claim digest must match policy and frozen bytes. `requested_at`
must be no later than `freeze_receipt.json.created_at`.

## Freeze archive and receipt

The freeze workflow uses trusted pinned-checkout code on a fresh hosted VM and
does not execute the customer-pack program. It collects the registered
implementation, sanitized inputs, request, exact protocol, and canonical
implementation/input/request inventories; verifies locks and approved code
hashes; creates a fresh 32-byte nonce; builds `freeze.evidence.zip`; and attests
that exact subject.

The v2 identity is:

```text
execution_holdout_id = "h_" + SHA256(
  UTF8("CSP-HOLDOUT-v2") || 0x00 ||
  canonical_json({
    "job_profile": job_profile,
    "profile_contract_sha256": profile_contract_sha256,
    "package_id": package_id,
    "ledger_holdout_id": ledger_holdout_id
  }) || 0x00 ||
  bytes(nonce_hex) || bytes(implementation_tree_sha256) ||
  bytes(input_tree_sha256) || bytes(protocol_sha256) ||
  bytes(claim_request_tree_sha256)
)
```

Each `bytes(...)` decodes 64 lowercase hexadecimal characters. The exact
`freeze_receipt.json` key set is:

```json
{
  "schema": "csp_trusted_freeze_v2",
  "job_profile": "conclusion_survival_pack_v1",
  "profile_contract_sha256": "<sha256>",
  "package_id": "<package id>",
  "ledger_holdout_id": "<ledger campaign holdout id>",
  "execution_holdout_id": "h_<sha256>",
  "nonce_hex": "<64 lowercase hex>",
  "implementation_tree_sha256": "<sha256>",
  "input_tree_sha256": "<sha256>",
  "protocol_sha256": "<sha256>",
  "claim_request_tree_sha256": "<sha256>",
  "dependency_lock_sha256": "<sha256>",
  "runtime_lock_sha256": "<sha256>",
  "workflow_commit_sha": "<40 lowercase hex>",
  "created_at": "<RFC3339 UTC>"
}
```

Every value is recomputed from actual archive bytes and fixed policy.

## Raw archive versus payload-only staging

`freeze.evidence.zip` is the full raw evidence object. It contains payload plus
the freeze receipt, protocol, and three inventories. It is retained unchanged
and embedded byte-for-byte inside each execution archive.

The execution-time directory named `freeze` is a new payload-only projection
containing exactly the registered files beneath `freeze/implementation/`,
`freeze/input/`, and `freeze/claim_request/`. Receipts, inventories, protocol
metadata, and all other raw members are not staged.

Ordering is mandatory:

1. Trusted code from the pinned checkout verifies the raw freeze subject's
   GitHub/Sigstore evidence against evaluator-owned repository, workflow,
   commit, ref, hosted-runner, and digest policy.
2. The pinned-checkout internal verifier validates the entire raw ZIP and its
   receipt against the registered profile and expected subject digest.
3. Pinned-checkout `materialize_verified_freeze_payload(...)` re-verifies the
   bytes and writes only the allowlisted payload to a fresh absent,
   non-reparse destination.
4. Only then may any byte under `freeze/implementation` execute.

Running an archive-supplied verifier or dispatcher before these steps, or
extracting the full raw ZIP directly to `freeze`, invalidates the evidence.

## Exact frozen execution

The only accepted command is:

```text
python -E -S -s -B freeze/implementation/tools/run_frozen_holdout.py --frozen freeze
```

The receipt stores this exact argument vector:

```json
["python", "-E", "-S", "-s", "-B", "freeze/implementation/tools/run_frozen_holdout.py", "--frozen", "freeze"]
```

It is not a shell string. The dispatcher rejects any other CLI shape,
unexpected or missing staged files, links/reparse points, a mismatched copy of
itself, lock mismatch, invalid trusted request, or existing output. It launches
the compiler without a shell under Python startup isolation. Both the trusted
bootstrap and frozen dispatcher construct a fresh minimal environment; they do
not inherit GitHub, OIDC, repository, token, credential, proxy, user-profile,
or arbitrary caller variables. Only required operating-system bootstrap values
and fixed deterministic Python controls are passed to child processes. A local
invocation does not create external evidence.

The exact `-E -S -s -B` flag sequence shown above remains part of the
evaluator-owned command and profile digest. Substituting `-I -B`, omitting a
flag, reordering the vector, changing the interpreter token, or adding an
argument is a command mismatch even if Python would otherwise run.

## Execution archive receipts

Each independent run preserves the raw freeze, implementation/input/request,
exact output, protocol, binary stdout/stderr, and both receipts in
`run.evidence.zip`. `run_receipt.json` has exactly:

```json
{
  "schema": "csp_trusted_execution_v2",
  "job_profile": "conclusion_survival_pack_v1",
  "profile_contract_sha256": "<sha256>",
  "package_id": "<package id>",
  "ledger_holdout_id": "<ledger campaign holdout id>",
  "execution_holdout_id": "h_<sha256>",
  "freeze_artifact_sha256": "<sha256 of raw freeze ZIP>",
  "implementation_tree_sha256": "<sha256>",
  "input_tree_sha256": "<sha256>",
  "protocol_sha256": "<sha256>",
  "claim_request_tree_sha256": "<sha256>",
  "output_tree_sha256": "<sha256>",
  "dependency_lock_sha256": "<sha256>",
  "runtime_lock_sha256": "<sha256>",
  "execution_nonce_hex": "<64 lowercase hex>",
  "command": ["python", "-E", "-S", "-s", "-B", "freeze/implementation/tools/run_frozen_holdout.py", "--frozen", "freeze"],
  "python_version": "Python 3.12.10",
  "process_exit_code": 0,
  "started_at": "<RFC3339 UTC>",
  "finished_at": "<RFC3339 UTC>",
  "gate_binding": {
    "package_id": "<package id>",
    "ledger_holdout_id": "<ledger campaign holdout id>",
    "manifest_sha256": "<sha256>",
    "result_sha256": "<sha256>",
    "anchor_sha256": "<sha256>",
    "source_bundle_sha256": "<sha256>",
    "source_input_hashes": {
      "responses_sha256": "<sha256>",
      "codebook_sha256": "<sha256>",
      "claims_sha256": "<sha256>"
    },
    "artifact_inventory_sha256": "<sha256>"
  }
}
```

The gate binding is recomputed from the actual manifest, result, anchor,
normalized source bundle, frozen inputs, and artifact inventory. The output
manifest must exactly describe actual allowlisted output bytes, and its three
implementation copies must equal the approved frozen implementation.

`environment_receipt.json` has exactly:

```json
{
  "schema": "csp_execution_environment_v2",
  "job_profile": "conclusion_survival_pack_v1",
  "profile_contract_sha256": "<sha256>",
  "package_id": "<package id>",
  "ledger_holdout_id": "<ledger campaign holdout id>",
  "execution_nonce_hex": "<64 lowercase hex>",
  "command": ["python", "-E", "-S", "-s", "-B", "freeze/implementation/tools/run_frozen_holdout.py", "--frozen", "freeze"],
  "python_implementation": "CPython",
  "python_version": "Python 3.12.10",
  "platform": "win32",
  "machine": "win-amd64",
  "dependency_lock_sha256": "<sha256>",
  "runtime_lock_sha256": "<sha256>",
  "process_exit_code": 0,
  "started_at": "<RFC3339 UTC>",
  "finished_at": "<RFC3339 UTC>"
}
```

The environment and run receipts must agree on all overlapping fields. Freeze
time precedes run start; run start precedes finish.

## Two-run rule

The owner or approved custodian dispatches `execute.yml` twice as two separate
runs against the same attested freeze. A matrix, two jobs in one run, a rerun
attempt, two local directories, or a copy does not qualify.

The verifier requires distinct freeze/primary/repeat archive paths and
subjects; different run archive digests, execution nonces, timestamps, and
numeric run IDs; attempt `1`; `workflow_dispatch`; exact certificate
identities; one pinned repository/commit/ref policy; hosted runners; exact
gh-verified Rekor transparency-log witnesses in the strict full sequence
freeze, then primary, then repeat; identical recomputed profile, identity,
raw-freeze digest, semantic roots, locks, command, runtime, and gate binding;
primary finish before repeat start; and nonces distinct from the freeze and
one another. Missing or mismatched evidence blocks the gate. A local timestamp
or caller-supplied `verified` field is not evidence.

## Live-observed Rekor chronology contract

The live GitHub CLI JSON schema observed for a verified subject exposes
chronology under each `verificationResult.verifiedTimestamps` array as a Rekor
transparency-log record:

```json
{
  "type": "Tlog",
  "uri": "https://rekor.sigstore.dev",
  "timestamp": "<RFC3339 instant>"
}
```

The observed output did **not** contain a record whose type was
`TimestampAuthority`. The protocol therefore does not require, infer, or claim
an RFC 3161 timestamp-authority witness. It also does not relabel a Rekor log
time as a timestamp-authority time.

Chronology verification is fail-closed:

1. `verifiedTimestamps` must be a nonempty array obtained from the successful
   built-in `gh attestation verify --format json` result for the exact subject.
2. Every record used as a chronology witness must have case-sensitive type
   exactly `Tlog`, URI exactly `https://rekor.sigstore.dev`, and a nonempty
   syntactically valid timezone-aware RFC3339 `timestamp`. Prefix matches,
   alternate hosts, a trailing slash, query/fragment text, missing timezone,
   naive local time, malformed text, and caller-supplied substitutes are
   rejected. Unknown timestamp types cannot substitute for the required Rekor
   witness.
3. Each freeze, primary, and repeat subject must have at least one qualifying
   Rekor witness. Timestamps are parsed as instants and compared in UTC; no
   lexical string comparison is permitted.
4. With multiple qualifying records, use the conservative bounds. The latest
   freeze Rekor time must be strictly earlier than the earliest primary Rekor
   time, and the latest primary Rekor time must be strictly earlier than the
   earliest repeat Rekor time:

   ```text
   max(freeze_tlog_times) < min(primary_tlog_times)
   max(primary_tlog_times) < min(repeat_tlog_times)
   ```

   Equality at either boundary blocks the gate. In particular, timestamps that
   resolve to the same second fail even if the workflows may actually have run
   sequentially; the verifier does not invent sub-second order. The separately
   recomputed internal receipts must also show primary completion strictly
   before repeat start.
5. A missing exact record, empty array, wrong type or URI, invalid RFC3339
   value, ambiguous ordering, or non-strict order is a verification failure;
   there is no fallback to workflow wall-clock fields, receipt-written times,
   artifact upload times, run URLs, unverified predicate values, or local file
   timestamps.

This Rekor evidence supports only transparency-log inclusion chronology for the
verified subject. It is not an independent RFC 3161 time-stamp token, does not
prove the exact moment computation began or ended, does not prove that no
earlier private or unlogged execution occurred, and does not prevent a bad
freeze-selection process by itself. The rule trusts GitHub CLI's signature and
bundle verification, Sigstore/Rekor verification, the pinned trust policy, and
the availability and behavior of the named Rekor service. Coarse timestamp
precision can produce equal instants; the strict inequality deliberately
blocks rather than guessing the real order.

## External verification command contract

Trusted checkout code runs the equivalent of:

```powershell
gh attestation verify .\run.evidence.zip -R OWNER/REPO `
  --cert-identity "https://github.com/OWNER/REPO/.github/workflows/execute.yml@PINNED_SOURCE_REF" `
  --predicate-type "https://slsa.dev/provenance/v1" `
  --source-digest PINNED_COMMIT_SHA `
  --signer-digest PINNED_COMMIT_SHA `
  --source-ref PINNED_SOURCE_REF `
  --deny-self-hosted-runners `
  --format json
```

The freeze uses the separately pinned `freeze.yml` identity. Evaluator policy
supplies repository, workflows, commit, and ref. An evidence locator may supply
only archive paths, subject digests, and run IDs. Shell exit zero is
insufficient: the parser validates certificate and predicate facts, then the
internal verifier checks the exact subject bytes. Its chronology parser uses
only the exact Rekor `Tlog` records defined above; the absence of an RFC 3161
`TimestampAuthority` record is not filled with a synthetic or local value.

Offline preservation may retain the Sigstore bundle and trusted root for
GitHub CLI bundle/custom-root verification. That does not by itself check
current revocation, repository, or account state.

## What successful evidence proves

If every internal and external check passes, the evidence supports only that
two distinct GitHub-hosted workflow invocations produced byte-bound,
semantically identical evidence under the accepted pinned profile, workflow,
commit, and ref.

It does not prove CPU perfection; method or AI correctness; benign dependencies,
actions, workflow, or runner; absence of discarded alternate freezes; that a
customer exists, paid, received a deliverable, or reordered; or demand,
deployment, revenue, regulatory approval, or commercial success. The workflow
and profile registry remain part of the trusted computing base. Record every
freeze identity before execution and consume or explicitly burn every recorded
freeze to reduce cherry-picking.

## Privacy and cost boundary

Public attestations expose repository/workflow names, commit/ref, run URL,
artifact digest, and time. Artifacts may be downloadable under repository and
retention settings. A nonce prevents simple digest guessing but does not make
plaintext private; the hosted runner receives what it executes. Only
owner-approved sanitized non-PII evidence may use this route. Encryption at
rest does not hide execution plaintext. Private-repository behavior and cost
require separate review and approval.

## Primary references

- GitHub, Artifact attestations: <https://docs.github.com/en/actions/concepts/security/artifact-attestations>
- GitHub CLI, `gh attestation verify`: <https://cli.github.com/manual/gh_attestation_verify>
- GitHub, Offline attestation verification: <https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline>
- GitHub, GitHub-hosted runners: <https://docs.github.com/en/actions/reference/runners/github-hosted-runners>
- GitHub CLI security advisory: <https://github.com/cli/cli/security/advisories/GHSA-mm27-mwq9-fr5g>
- Sigstore security model: <https://docs.sigstore.dev/about/security/>
- Sigstore bundle format: <https://docs.sigstore.dev/about/bundle/>
