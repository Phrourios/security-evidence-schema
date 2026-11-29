# Changelog

## 1.0, 2026-11-28

First version.

- Record schema `sef-1.0.schema.json`: identity, analysis, subject (artifact or pair), findings,
  evidence, limitations, reproduction, details.
- Dataset manifest `dataset-1.0.schema.json`.
- Validator 0.1.0 with schema checks plus unique evidence ids, resolvable references, and the
  evidence requirement for `confirmed` and `likely` findings.
- Six example records, one per project domain.
- 11 tests, no network.

Known gaps:

- No export adapters yet (SARIF, CycloneDX, STIX). Each engine writes its own until one is shared.
- `details` fragments are not schema-checked. See `schemas/details/README.md`.
