# Changelog

## 1.0, amended 2026-12-23

- Wire contract unchanged: `schema_version` keeps the `^1\.[0-9]+$` pattern and
  `environment_hash` keeps the optional `sha256:` prefix. The validator dispatches by
  `schema_version` and reports a clear error for an unsupported major or a missing minor schema.
- `analysis.timestamp` carries an RFC 3339 pattern. The validator checks RFC 3339 date-times and ISO
  dates against a real calendar without a format extra package.
- Schema descriptions and the README name SPDX and OCSF, use `EG-REACH-001` as the rule example,
  and no longer point to a missing `docs/lab.md`.
- The README example is an ExploitGraph record with full SHA-256 digests. It documents the clean-run
  `no_finding` rule, the versioning guarantee, and when two records are comparable.
- The record example replaces the retired binary-diff example; the rule-validation example is
  neutral, and no example uses a local home path.
- Added `NOTICE` and `TRADEMARK.md`.
- Validator 1.0.0: exit code `2` for a missing or unreadable file and an unrecognized document
  (with valid `--json` output), `canonical_bytes()` and `record_sha256()` implementing RFC 8785
  JCS over SHA-256, and `validate_record()` / `validate_manifest()` API functions.
- Added `pyproject.toml` for the `phrour-sef` package (`force-include` schemas, `sef-validate`);
  `validators/validate.py` is the CLI shim.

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
