# Reverify the v3 subjects

These commands require GitHub CLI 2.97.0 or newer. Run them from this
directory. They pin the same repository, full source/signer commit, exact tag
ref, workflow certificate identity, OIDC issuer, predicate type, hosted-runner
policy, and SHA-256 algorithm used by the live verifier.

The included `trusted_root.jsonl` is a reproducibility snapshot, not a trust
anchor merely because it sits beside the bundles. Authenticate its recorded
SHA-256 independently before relying on it, acquire a trusted root through an
official channel, or perform the normal online GitHub CLI verification without
`--bundle` and `--custom-trusted-root`.

## Freeze

```powershell
gh attestation verify .\subjects\freeze.evidence.zip `
  --repo willym249-dev/conclusion-survival-receipts `
  --hostname github.com `
  --cert-identity "https://github.com/willym249-dev/conclusion-survival-receipts/.github/workflows/freeze.yml@refs/tags/receipt-v3-7baa9812" `
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" `
  --predicate-type "https://slsa.dev/provenance/v1" `
  --source-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --signer-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --source-ref refs/tags/receipt-v3-7baa9812 `
  --deny-self-hosted-runners --digest-alg sha256 --format json `
  --bundle .\bundles\freeze.attestation.jsonl `
  --custom-trusted-root .\trusted_root.jsonl
```

## Primary

```powershell
gh attestation verify .\subjects\primary.run.evidence.zip `
  --repo willym249-dev/conclusion-survival-receipts `
  --hostname github.com `
  --cert-identity "https://github.com/willym249-dev/conclusion-survival-receipts/.github/workflows/execute.yml@refs/tags/receipt-v3-7baa9812" `
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" `
  --predicate-type "https://slsa.dev/provenance/v1" `
  --source-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --signer-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --source-ref refs/tags/receipt-v3-7baa9812 `
  --deny-self-hosted-runners --digest-alg sha256 --format json `
  --bundle .\bundles\primary.attestation.jsonl `
  --custom-trusted-root .\trusted_root.jsonl
```

## Repeat

```powershell
gh attestation verify .\subjects\repeat.run.evidence.zip `
  --repo willym249-dev/conclusion-survival-receipts `
  --hostname github.com `
  --cert-identity "https://github.com/willym249-dev/conclusion-survival-receipts/.github/workflows/execute.yml@refs/tags/receipt-v3-7baa9812" `
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" `
  --predicate-type "https://slsa.dev/provenance/v1" `
  --source-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --signer-digest 7baa981281e13edece8bdccc095d377cd7465ebe `
  --source-ref refs/tags/receipt-v3-7baa9812 `
  --deny-self-hosted-runners --digest-alg sha256 --format json `
  --bundle .\bundles\repeat.attestation.jsonl `
  --custom-trusted-root .\trusted_root.jsonl
```

Each command should exit 0 and emit verified JSON. The complete independent
policy and internal archive-recomputation result is preserved in
`LIVE_TRIPLET_VERIFICATION.json`; a successful standalone bundle check does
not by itself re-run every internal policy assertion.
