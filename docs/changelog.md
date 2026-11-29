# Changelog

## 1.0, amended 2026-11-29

- The `$id` of `sef-1.0.schema.json` and `dataset-1.0.schema.json` moved from
  `https://soteriasecurity.tech/schemas/` to `https://phrourios.com/schemas/`, after the trade name
  change. No rule changed, and every record that validated before still validates.
- The `hardware-trust-device.json` example names a neutral host, `workstation-01`.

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
