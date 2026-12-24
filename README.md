<!-- phrourios:header:start -->
<p align="center"><img src="assets/banner.svg" alt="security-evidence-schema banner" width="100%"></p>

<p align="center">
  <img alt="Status: 1.0.0" src="https://img.shields.io/badge/status-1.0.0-4FD6CF">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB">
  <img alt="Telemetry: none" src="https://img.shields.io/badge/telemetry-none-4FD6CF">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-6F7C80">
</p>
<!-- phrourios:header:end -->



# Security Evidence Format

One record that ties a finding to its artifact, its evidence, its limits, and the command that
reproduces it.

Version: 1.0 (schema 1.0, validator 1.0.0). License: Apache-2.0.

<!-- phrourios:glance:start -->
## At a glance

| | |
| --- | --- |
| Input | A SEF 1.0 record or dataset manifest |
| Output | Valid or invalid, with the error list; canonical SHA-256 of a record |
| Engine | `phrour_sef` 1.0.0 (`sef-validate` CLI) |
| License | Apache-2.0 |
<!-- phrourios:glance:end -->

## Why

Security tools print a verdict. SEF records the engine, version, artifact hash, evidence, skipped
checks and reproduction command so a second person can check that verdict. A record states what
the run saw and what remains unknown.

SEF carries pointers and provenance; the domain formats keep their own fields. SARIF, CycloneDX,
SPDX, STIX, Sigma, YARA and OCSF stay the formats for their domains.

<!-- phrourios:getting-started:start -->
## Getting started

Producing a SEF record needs no dependency. Validation requires Python 3.11 or later and
`jsonschema`.

```bash
python3 -m pip install jsonschema
python3 validators/validate.py examples/*.json
```

The validator ships as the `phrour-sef` package, with the `sef-validate` command and the
`phrour_sef` module (`validate_record()`, `validate_manifest()`, `canonical_bytes()`,
`record_sha256()`):

```bash
python3 -m pip install phrour-sef
sef-validate examples/*.json
```

Pass `--json` for machine-readable output, or `--schema {sef,dataset}` to force a schema instead of
detecting it. Exit codes: `0` every file valid, `1` validation error, `2` usage error, unreadable
input, unrecognized document or missing dependency. Run the test suite with
`python3 -m pip install pytest` and `python3 -m pytest -q tests`.

The Python API takes parsed JSON objects and returns lists of error strings; an empty list means
valid:

```python
from phrour_sef import canonical_bytes, record_sha256, validate_manifest, validate_record

errors = validate_record(record)      # list[str], empty means valid
errors = validate_manifest(manifest)  # list[str], empty means valid
payload = canonical_bytes(record)     # RFC 8785 canonical JSON as UTF-8 bytes
digest = record_sha256(record)        # 64 lowercase hex characters
```

<!-- phrourios:getting-started:end -->

## The record

```json
{
  "schema_version": "1.0",
  "record_id": "exploitgraph-assess-8f4c2e19a0b3",
  "project": "exploitgraph",
  "analysis": {
    "engine": "exploitgraph-assess",
    "engine_version": "0.4.0",
    "timestamp": "2026-12-15T21:00:00Z",
    "config": {
      "matching": "ecosystem-aware-package-and-osv-version-range",
      "reachability": "package-level"
    }
  },
  "subject": {
    "type": "sbom",
    "name": "sbom.cdx.json",
    "format": "CycloneDX-1.5",
    "sha256": "94f5e8c103a742b9d0165c8e3f21a47089bcde0123456789abcdef0123456789"
  },
  "findings": [
    {
      "rule_id": "EG-REACH-001",
      "title": "Vulnerable package is in a service inventory",
      "severity": "high",
      "confidence": 0.4,
      "status": "requires_review",
      "evidence": ["ev-0001", "ev-0002"]
    }
  ],
  "evidence": [
    {
      "id": "ev-0001",
      "type": "artifact",
      "location": "examples/sbom.cdx.json",
      "description": "CycloneDX SBOM read offline.",
      "sha256": "94f5e8c103a742b9d0165c8e3f21a47089bcde0123456789abcdef0123456789"
    },
    {
      "id": "ev-0002",
      "type": "package",
      "location": "pkg:pypi/requests@2.31.0",
      "description": "GHSA-9wx4-h78v-vm56: requests 2.31.0; services: api"
    }
  ],
  "limitations": [
    "Reachability is package-level, not function-level: no exploit attempt was made."
  ],
  "reproduction": {
    "command": "exploit-graph assess --sbom examples/sbom.cdx.json --osv examples/osv.json --services examples/services.json --record assess.sef.json"
  }
}
```

A zero-finding run cannot write `"findings": []`. It records one item with `"status": "no_finding"`
and states in `limitations` what the run skipped or could not see.

## Rules the validator enforces

### Schema

The JSON Schema enforces types, enumerations, SHA-256 digests, the RFC 3339 timestamp shape,
required fields, closed objects (`additionalProperties: false`), a `1.x` `schema_version`, and at
least one entry in both `findings` and `limitations` (`minItems: 1`). The validator rejects a record
without a limitation because a clean run does not prove safety.

`analysis.environment_hash` and the dataset `environment_hash` accept an optional `sha256:`
prefix. Every other digest field is bare 64 lowercase hex. The validator checks each timestamp and
date against a real calendar using the Python standard library.

### Cross-field checks

The validator adds three checks the schema cannot express:

1. Evidence ids are unique within a record.
2. Every evidence id cited by a finding exists in `evidence`.
3. A finding with status `confirmed` or `likely` cites at least one evidence id.

Use the weakest status the evidence supports. Severity measures impact if the finding is true;
confidence measures evidence strength. See [`docs/spec.md`](docs/spec.md) for each status.

## Security and privacy

- Do not put tokens, keys, passwords or live malware in a record.
- Keep personal paths, client host names and other identifiers out of `path`, `location`,
  `excerpt` and `details`. Use a neutral label such as `workstation-01`.
- Treat any field as readable by anyone who gets the record. Redact before writing.
- The validator makes no network call and collects no telemetry. Producing a record and computing
  its canonical hash need the Python standard library; validation needs bare `jsonschema`.
- The canonical hash identifies record content. Sign or attest a record with your own key when
  authenticity matters.

## Conformance

A record conforms to SEF 1.0 when it passes the schema and semantic checks against
[`schemas/sef-1.0.schema.json`](schemas/sef-1.0.schema.json) with exit code `0`. A producing tool
conforms when it writes such records and names its engine and version. A consumer conforms when it
validates before use and claims no more than the findings, evidence and limitations support.

```bash
sef-validate record.json
```

## Consuming a record

- Read `findings` for the answer. Status and confidence bound the claim.
- Read `evidence` for the support. Each cited id resolves to one item in `evidence`.
- Read `limitations` before you trust a negative result. It states what the run skipped.
- Compare `analysis.engine_version` and `analysis.config` before comparing two runs. For host,
  network or bench runs, also require `analysis.environment_hash` to match.
- Compute a record's digest as the lowercase hex SHA-256 of its UTF-8 RFC 8785 canonical JSON
  (`phrour_sef.record_sha256()` in Python). The digest stays the same when key order, whitespace or
  number spelling change; a hash of file bytes changes with formatting.

## Versioning

`schema_version` is `MAJOR.MINOR`. MINOR adds optional fields only; every `1.0` record remains
valid under every later `1.x` schema. MAJOR changes meaning, removes a field, or makes an optional
field required. Consumers pin major version `1`, ignore unknown optional fields, and reject unknown
majors.

A record validates against a `1.x` schema at or above its minor version. Each minor version has
its own schema file, and the validator dispatches by `schema_version`. It rejects a record whose
minor version has no schema file. A validator outside `phrour-sef` must select
`schemas/sef-<schema_version>.schema.json` matching `schema_version` and reject unknown minor
versions.

## Files

| Path | What it is |
| --- | --- |
| `schemas/sef-1.0.schema.json` | The record schema, JSON Schema 2020-12 |
| `schemas/dataset-1.0.schema.json` | Dataset manifest schema |
| `examples/` | One record per project domain, all valid |
| `validators/validate.py` | CLI shim for a checkout or vendored copy |
| `phrour_sef/` | Python package: validator, canonical hash helpers, CLI entry point |
| `tests/` | Validator tests, no network |
| `docs/spec.md` | Field reference, status meanings, redaction rules, canonical hash |
| `docs/changelog.md` | Version history |

## Not in scope

- Long-term storage or indexing. Records are files.
- A server, a database, or a message queue.
- Analysis logic. The validator checks shape and internal references, nothing more.
- Domain models. Use the standards listed above.
- Signatures and key management. Use your own signing policy or an attestation format such as
  in-toto around the record.
<!-- phrourios:standards:start -->
## Standards and references

- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), Static analysis results.
- [CycloneDX](https://cyclonedx.org/), Bill of materials.
- [SPDX](https://spdx.dev/), Software Package Data Exchange.
- [STIX and TAXII](https://oasis-open.github.io/cti-documentation/), Cyber threat intelligence.
- [Sigma](https://sigmahq.io/), Detection rule format.
- [YARA](https://virustotal.github.io/yara/), Pattern matching for files and processes.
- [OCSF](https://schema.ocsf.io/), Open Cybersecurity Schema Framework for events and detection findings.
- [in-toto](https://in-toto.io/), Supply chain attestations.
<!-- phrourios:standards:end -->

<!-- phrourios:footer:start -->
## Part of Phrourios Security

Phrourios Security builds security operations you can prove. This project is part of the
[Phrourios portfolio](https://github.com/Phrourios). Every result carries evidence, limits and a reproduction command.
<!-- phrourios:footer:end -->

## License

Apache-2.0, Soteria Solutions LLC. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Names and
marks: [`TRADEMARK.md`](TRADEMARK.md).

## Contact

- Project contact: [contact@phrourios.com](mailto:contact@phrourios.com).
- Security issues: see [SECURITY.md](SECURITY.md), or email
  [security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
