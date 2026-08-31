# Live trusted-execution receipt

Status: **VERIFIED CRYPTOGRAPHIC/EXECUTION CANARY WITH A FROZEN V2
REF-POLICY DEVIATION**

Verified on 2026-08-31 with the built-in GitHub CLI 2.97.0. This receipt is
for one public, wholly synthetic technical canary. Its artifacts, workflow
identities, strict Rekor order, and internal execution evidence were verified.
It is not full `0.1.1-draft` protocol compliance because that frozen release
required a protected branch while this triplet used an exact commit-pinned tag.
It is not customer, provider-authenticated review, generic holdout,
market-demand, commercial, deployment, payment, or revenue proof.

## Immutable source identity

- Repository: https://github.com/willym249-dev/conclusion-survival-receipts
- Commit: [`4bcbcf17c5324a902f78d115f2f532b21c638f8c`](https://github.com/willym249-dev/conclusion-survival-receipts/commit/4bcbcf17c5324a902f78d115f2f532b21c638f8c)
- Source ref: `refs/tags/receipt-v2-4bcbcf17`
- Freeze workflow: `.github/workflows/freeze.yml`
- Execute workflow: `.github/workflows/execute.yml`
- Protocol SHA-256: `702b50f8ede9395e18f4451e7a733fae0b67ae0c4792cdc56a17b265d51d9f13`
- Profile-contract SHA-256: `41991368436cda9f0989e39817c2c0eb4ad38af8a37f43439f6b8aa392e587b2`
- Package: `synthetic-technical-canary-v1`
- Campaign: `technical-canary-20260831-v1`

## Authenticated subjects

| Role | GitHub run | Inner ZIP SHA-256 | Certificate SHA-256 | Rekor timestamp |
|---|---:|---|---|---|
| Freeze | [33440182849](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33440182849) | `300460b2ae3b94285e8f15a20979f61aa661fa271fb83e384dd47233b261a6f8` | `47d52381064a2fa260891523591980d2427a947da0cd50749478b77f04b84c67` | `2026-08-31T17:13:19-04:00` |
| Primary | [33440656141](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33440656141) | `88ed9ff1464caf3ddd8287dbd389ce8e132d004e1d1ef388343073797938fd55` | `c88eb1bd3bccbc4a6445827d8d16443bc4e44b4504999cc8a653db63301613a0` | `2026-08-31T17:18:59-04:00` |
| Repeat | [33440782012](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33440782012) | `08798d19d08ca2a6d511220815ebeac6f3f21e20c9e0b1a593e5e8b6bf3c1d9e` | `c18fc790e84ce60284c55a8944ad6078621504dd61af97012dc015ba7e5d3bb4` | `2026-08-31T17:20:36-04:00` |

The verifier used no injected runner. Each subject was rehashed before and
after `gh attestation verify --format json`; repository, exact commit, tag ref,
workflow identity, hosted runner, event, run ID, attempt, subject digest, OIDC
issuer, provenance type, and Rekor record were checked. Rekor order was strict:

```text
freeze < primary < repeat
```

GitHub CLI documents `verifiedTimestamps` as verified transparency-log or
timestamp-authority evidence:
https://cli.github.com/manual/gh_attestation_verify

## Recomputed internal evidence

- `verified=true`
- `live_authenticated=true`
- `attestation_policy_satisfied=true`
- `internal_execution_evidence_verified=true`
- `transparency_log_order_verified=true`
- `semantic_roots_equal=true`
- `primary_finished_before_repeat_started=true`
- Distinct archive digests, execution nonces, execution timestamps, and GitHub
  run IDs: true
- Execution holdout ID:
  `h_8e486e1642bde27dfffc66cbf7940fda5baeabe080b4b4d214a6eed0b98ff566`
- Primary internal execution:
  `2026-08-31T21:18:47.457983Z` to `2026-08-31T21:18:47.697897Z`
- Repeat internal execution:
  `2026-08-31T21:20:15.493919Z` to `2026-08-31T21:20:15.744141Z`

The three archives bind the same frozen input, implementation, request,
protocol, dependency/runtime locks, command, gate binding, and output semantic
roots. The primary and repeat nonces differ.

## Frozen protocol status note

The `0.1.1-draft` protocol bytes inside this triplet were frozen before the
workflows ran, so their top-of-file status still says that no live triplet
existed. Those bytes cannot be edited without invalidating their bound digest.
This receipt supersedes only that pre-run status statement; it does not rewrite
the frozen normative rules or erase the ref-policy deviation. Protocol
`0.1.2-draft` corrects the status and branch/tag wording, has a different
digest, and requires a fresh triplet before it can be called live-verified.

## Verification and boundaries

- Full local regression before publication: 268 tests passed, 0 failed, 3
  expected Windows symlink-privilege skips.
- Independent public-tree audit at the verified v2 commit: exactly 31 regular
  tracked files; no symlinks,
  submodules, credentials, private user paths, personal contact data, customer
  records, free-text responses, demographics, payment data, or customer/private
  human identifiers. The public repository-owner handle is retained as required
  provenance. The request is canonical 396-byte JSON with no trailing newline.
- GitHub emitted a non-failing Node 20 deprecation annotation because pinned
  actions were forced onto Node 24.
- Earlier run [33437496686](https://github.com/willym249-dev/conclusion-survival-receipts/actions/runs/33437496686)
  is retained only as a superseded live-schema probe. It is not part of this
  verified triplet.
- The two included AI review records are deterministic offline fixtures, not
  authenticated OpenAI or Anthropic responses.
- Generic unseen-holdout progress remains `0/10`.
- Customers: `0`. Payments: `0`. Revenue: `$0`.
- No customer-facing deployment or market-demand claim is established.
