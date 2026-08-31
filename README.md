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
  `dad25e7784ba7450ec754d0f3738fac96414407493c1fa130d4e0b5402fb69e7`
- Protocol SHA-256:
  `38599aee28725f52d370a0e9f2e6a779a0e1a8f042f889ef07cdb4a1e3e82e95`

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
It does not prove a customer need, buyer demand, product readiness, a generic
holdout pass, delivery, payment, deployment, profit, or revenue.
