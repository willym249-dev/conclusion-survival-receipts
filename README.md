# Conclusion Survival trusted-execution receipts

> **PUBLIC SYNTHETIC TECHNICAL CANARY — NOT CUSTOMER, UNSEEN HOLDOUT,
> PROVIDER-AUTHENTICATED REVIEW, COMMERCIAL, OR REVENUE EVIDENCE.**

This repository tests a narrow claim: a sanitized package can be frozen once,
executed independently twice, and verified against commit-pinned GitHub
workflow attestations plus recomputed internal archive evidence.

The included package has 40 wholly synthetic rows, opaque generated response
IDs, numeric quality fields, and an A/B category. It contains no customer
records, free text, demographics, addresses, credentials, payment data, or
direct identifiers. Its two review records are deterministic offline fixtures,
not authenticated model-provider responses.

## Fixed canary identity

- Package: `synthetic-technical-canary-v1`
- Campaign: `technical-canary-20260831-v1`
- Job profile: `conclusion_survival_pack_v1`
- Profile contract SHA-256:
  `ca8dc064a79e323da0cfa9f154551dd72db3da937239f2e50f75e888c5f4ff8e`
- Protocol SHA-256:
  `237b5e4d834d9ba0d146fab6461aac7f4f367c292cf71db7089dfe1540ca60f1`

The [live receipt](LIVE_EXECUTION_RECEIPT.md) records the fresh, fully verified
v3 synthetic triplet for the exact protocol/profile digests above. The proof
source remains pinned at commit
`7baa981281e13edece8bdccc095d377cd7465ebe` and tag
`receipt-v3-7baa9812`; the later evidence-publication commit does not move or
rewrite that tag. The historical v2 triplet and its frozen ref-policy deviation
remain disclosed separately in the receipt.

## Proof order

1. `freeze.yml` binds the sanitized package, request, implementation, locks,
   protocol, exact commit, nonce, and timestamp into `freeze.evidence.zip`.
2. `execute.yml` downloads that inner ZIP and authenticates its exact public
   GitHub attestation before any frozen byte is materialized or executed.
3. Frozen execution runs without checkout credentials, OIDC permission, or
   attestation-write permission and receives a minimal child environment.
4. A separate non-executing job attests the exact inner run ZIP.
5. The independent verifier accepts only one freeze, one primary run, and one
   later repeat run from the same repository, commit, tag ref, and fixed
   workflow identities, with distinct run IDs, digests, nonces, and timestamps.

A successful triplet proves the technical receipt path for these exact bytes.
The preserved subjects, signed bundles, trusted root, and machine result are
under `receipts/receipt-v3-7baa9812/`. It does not prove a customer need,
buyer demand, product readiness, a generic holdout pass, delivery, payment,
deployment, profit, or revenue.
