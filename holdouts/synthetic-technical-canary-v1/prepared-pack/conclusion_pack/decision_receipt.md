# Conclusion Survival Receipt

Responses analyzed: 40
Engine version: 0.2.2

This receipt does not label any respondent as human or AI. It tests whether supplied conclusions survive transparent response-quality scenarios.

| Conclusion | Verdict | Inclusive | Range | Smallest complete risk-band exclusion that flips it |
|---|---:|---:|---:|---:|
| Concept A is preferred by a majority | FLIPS | 0.500 | 0.500-0.667 | 10 |

## Scenario definitions

- Inclusive: retain every response.
- Moderate: exclude rows with transparent quality-risk score of 0.65 or higher.
- Conservative: exclude rows with transparent quality-risk score of 0.35 or higher.

All original rows remain in `annotated_responses.csv`; exclusions are scenario views, not silent deletion.
