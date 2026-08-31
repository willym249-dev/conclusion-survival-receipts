# Live trusted-execution receipt

Status: **VERIFIED PUBLIC SYNTHETIC TECHNICAL CANARY UNDER
`0.1.2-draft`**

Verified on 2026-08-31 with the built-in GitHub CLI 2.97.0. This is one
fresh freeze/primary/repeat proof for the exact public source bytes and policy
pins below. The artifacts, GitHub/Sigstore identities, strict Rekor order, and
internal execution evidence all passed. This is technical infrastructure
proof only. It is not customer, provider-authenticated review, generic unseen
holdout, market-demand, commercial, deployment, payment, or revenue proof.

## Immutable source identity

- Repository: https://github.com/willym249-dev/conclusion-survival-receipts
- Proof commit:
  [`7baa981281e13edece8bdccc095d377cd7465ebe`](https://github.com/willym249-dev/conclusion-survival-receipts/commit/7baa981281e13edece8bdccc095d377cd7465ebe)
- Source ref: `refs/tags/receipt-v3-7baa9812`
- Protocol `0.1.2-draft` permits an exact tag ref only when evaluator policy
  separately pins both that ref and the full commit digest. Moving the tag
  cannot change the accepted commit.
- Freeze workflow: `.github/workflows/freeze.yml`
- Execute workflow: `.github/workflows/execute.yml`
- Protocol: `0.1.2-draft`
- Protocol SHA-256:
  `237b5e4d834d9ba0d146fab6461aac7f4f367c292cf71db7089dfe1540ca60f1`
- Profile-contract SHA-256:
  `ca8dc064a79e323da0cfa9f154551dd72db3da937239f2e50f75e888c5f4ff8e`
- Package: `synthetic-technical-canary-v1`
- Campaign: `technical-canary-20260831-v1`
- Canonical request: 396 bytes, no trailing newline, SHA-256
  `4fd065e6c01a3c42986ed45e9dec7788444e6fb1c9e0f478912cfc3f4a71376a`

## Authenticated subjects

| Role | GitHub run | Inner ZIP SHA-256 | Certificate-metadata SHA-256 | Rekor timestamp |
|---|---:|---|---|---|
| Freeze | [33444757528](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33444757528) | `bdee8738836ba482ebca4fbda6ee147bb85315ceeaff56e0adda73379cc1569d` | `aebc2feb6d89b2e021cb05cf808bf25e8babe7ba3ea9fe7c51ad21d8a0a5bde2` | `2026-08-31T18:08:26-04:00` |
| Primary | [33445004962](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33445004962) | `fed1c209c0a33f0bc8c003ad2a97989dbd51a707f61dc092c9c26639d2ea9cba` | `5111047e378bb7c7ebe87884929cf27726c8f8ee46882892f1ab2a05fd644726` | `2026-08-31T18:11:45-04:00` |
| Repeat | [33445594374](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33445594374) | `068c8685a35050fb65caab6d594737b67c4fed12d29c5c5eafc6aefa0467ae9a` | `0e4b941846f21f42a8aae4db6e9e1e4b935c6bc8157b7cbe5abc469f9bc091b3` | `2026-08-31T18:19:04-04:00` |

“Inner ZIP” means the exact attested subject extracted from GitHub's outer
artifact wrapper.

The verifier used no injected runner. It resolved the GitHub CLI to an
absolute executable outside the checkout, rehashed each subject before and
after verification, and checked repository, exact commit, tag ref, workflow
identity, hosted runner, event, run ID and attempt, subject digest, OIDC
issuer, provenance type, and verified transparency-log record. Rekor order was
strict:

```text
freeze < primary < repeat
```

GitHub CLI documents `verifiedTimestamps` as verified transparency-log or
timestamp-authority evidence:
https://cli.github.com/manual/gh_attestation_verify

The table's certificate value is the verifier's digest of its canonical
22-field parsed certificate metadata, not a raw DER-certificate digest. The
corresponding raw DER SHA-256 values are freeze
`6923f3033b7c45900ca99a5008b681caa46965f0a8f9d45cf328e49266728ba4`,
primary
`2f8e4ed01e66d2ece29adb781006c257a3b30df0bbdf9690e316315eae03f454`,
and repeat
`d6c157938e47fe0dfad420d4060360d7c19409c065e5dcf7f61dce7b20a69765`.

## Recomputed internal evidence

- `verified=true`
- `live_authenticated=true`
- `attestation_policy_satisfied=true`
- `internal_execution_evidence_verified=true`
- `transparency_log_order_verified=true`
- `transparency_log_strict_order="freeze<primary<repeat"`
- `semantic_roots_equal=true`
- `primary_finished_before_repeat_started=true`
- Distinct archive digests, execution nonces, execution timestamps, and GitHub
  run IDs: true
- Execution holdout ID:
  `h_6c76f7af9b38e711934e7eebd2c2c087b83e4c85aa92d5f61bc0f496b20b1228`
- Primary internal execution:
  `2026-08-31T22:11:30.322045Z` to `2026-08-31T22:11:30.634865Z`
- Repeat internal execution:
  `2026-08-31T22:18:51.829236Z` to `2026-08-31T22:18:52.100386Z`

The three archives bind the same frozen inputs, implementation, request,
protocol, dependency/runtime locks, command, gate binding, and output semantic
roots. The primary and repeat nonces differ.

## Preserved verification material

The repository's `receipts/receipt-v3-7baa9812/` directory preserves the three
exact subject ZIPs, their downloaded signed-attestation bundles, the matching
trusted-root snapshot, and the complete machine-readable verifier result.

- Machine result: 27,669 bytes, SHA-256
  `a52a37b2d9fc32c662340d082ffd2b46eb2b19e6122be0387393468857bc2221`
- Trusted-root snapshot: 34,634 bytes, SHA-256
  `65ca537f6ed8a47fd0e560c421baa1f6c1efb8b25fc200d8c5c02c0e92eb2b9c`
- Freeze bundle SHA-256:
  `341e2ae6dd447fd0db883a52e45f8562152f26e002d2d78d953e6752b39fa5df`
- Primary bundle SHA-256:
  `48ba342e4d8d5e6c9d6e3a5c2606777c546a261c526701f950a38923f9c3f5f4`
- Repeat bundle SHA-256:
  `a32f132cfd833a8bc1c8ecf65f43e818c3ca8487b81c6518125163d90db04411`

The initial fully offline bundle checks could not construct valid Sigstore
verifiers without a trust-root file. Supplying the preserved matching trusted
root with `--custom-trusted-root` made all three offline checks pass and
returned the same exact Rekor records. That saved root is reproducibility
material, not a self-authenticating trust anchor merely because it is stored
beside the bundles. A verifier must obtain trust in the root independently or
use the GitHub CLI's official built-in trust path. The original built-in live
verification passed independently against GitHub.

## Frozen status and v2 history

The `0.1.2-draft` protocol bytes at the proof tag were necessarily frozen
before the v3 workflows ran, so their pre-run status says that every new
protocol digest still requires a fresh triplet. This receipt records that the
required fresh v3 triplet subsequently passed; it does not modify the tagged
proof bytes.

The earlier v2 triplet at commit
`4bcbcf17c5324a902f78d115f2f532b21c638f8c`, tag
`receipt-v2-4bcbcf17`, and runs `33440182849`, `33440656141`, and
`33440782012` remains only a verified cryptographic/execution canary with a
frozen v2 ref-policy deviation. Protocol `0.1.1-draft` required a protected
branch while that triplet used an exact commit-pinned tag. It is not counted as
full protocol compliance. Earlier run `33437496686` is a superseded schema
probe, not passing evidence.

## Verification and limits

- Full local regression before the v3 run: 270 tests passed, 0 failed, with 3
  expected Windows symlink-privilege skips.
- Independent audit of the proof commit found 32 regular files and no
  symlinks, submodules, credentials, private user paths, personal contact data,
  customer records, free-text responses, demographics, payment data, or
  customer/private human identifiers. The public repository-owner handle is
  retained as required provenance.
- A post-proof publication manifest records the eight evidence paths, sizes,
  and SHA-256 values. The evidence directory and this updated receipt were
  published after the immutable proof commit and are not falsely represented
  as input to the attested v3 workflows.
- GitHub emitted only a non-failing Node 20 deprecation annotation because
  pinned actions were forced onto Node 24.
- The two included AI review records are deterministic offline fixtures, not
  authenticated OpenAI or Anthropic responses.
- Generic unseen-holdout progress: `0/10`.
- Provider-authenticated review pairs for this canary: `0`.
- Customers: `0`. Payments: `0`. Revenue: `$0`.
- No customer-facing deployment, buyer-demand result, or commercial claim is
  established.
