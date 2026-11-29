<!-- phrourios:header:start -->
<p align="center"><img src="assets/banner.svg" alt="security-evidence-schema banner" width="100%"></p>

<p align="center">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-4FD6CF">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB">
  <img alt="SEF 1.0" src="https://img.shields.io/badge/SEF-1.0-4FD6CF">
  <img alt="Status: schema_1.0" src="https://img.shields.io/badge/status-schema_1.0-6F7C80">
</p>
<!-- phrourios:header:end -->



# Security Evidence Format

One record that ties a finding to its artifact, its evidence, its limits, and the command that
reproduces it.

Version: 1.0 (schema 1.0, validator 0.1.0). License: Apache-2.0.

<!-- phrourios:glance:start -->
## At a glance

| | |
| --- | --- |
| Input | A SEF 1.0 record or dataset manifest |
| Output | Valid or invalid, with the error list |
| Engine | `validators/validate.py` 0.1.0 |
| License | Apache-2.0 |
<!-- phrourios:glance:end -->

## Why

Security tools usually print a verdict. A verdict is not checkable. SEF makes the check possible:
every record names the engine and version, the artifact hash, the evidence, what the run did not
test, and how to repeat it.

SEF is an envelope, not a replacement. SARIF, CycloneDX, SPDX, STIX, Sigma, and YARA stay the
formats for their domains. A SEF record carries the pointer and the provenance.

<!-- phrourios:getting-started:start -->
## Getting started

The validator requires Python 3.11 or later and `jsonschema`.

```bash
python3 -m pip install jsonschema pytest
python3 validators/validate.py examples/*.json
```

<!-- phrourios:getting-started:end -->

Exit codes: `0` valid, `1` invalid, `2` usage error or missing dependency. Producing a record needs
no dependency; validation needs `jsonschema`.

## The record

```json
{
  "schema_version": "1.0",
  "record_id": "patchscope-demo-0001",
  "project": "patchscope",
  "analysis": {
    "engine": "patchscope-diff",
    "engine_version": "0.1.0",
    "timestamp": "2026-11-28T21:00:00Z",
    "environment_hash": "da77...ed99"
  },
  "subject": {
    "type": "artifact-pair",
    "components": [
      { "role": "before", "sha256": "94f5..." },
      { "role": "after",  "sha256": "d466..." }
    ]
  },
  "findings": [
    {
      "rule_id": "PS-CHANGE-001",
      "title": "Bounds check added in parse_header",
      "severity": "medium",
      "confidence": 0.7,
      "status": "requires_review",
      "evidence": ["ev-0001"]
    }
  ],
  "evidence": [
    { "id": "ev-0001", "type": "binary_offset", "location": "0x1200", "description": "..." }
  ],
  "limitations": ["No crafted input was run; the fix is a hypothesis."],
  "reproduction": { "command": "patchscope diff a b --json" }
}
```

## Rules the validator enforces

The JSON Schema enforces types, enumerations, hash formats, timestamps, and required fields. The
validator adds three checks the schema cannot express:

1. Evidence ids are unique.
2. Every evidence id cited by a finding exists.
3. A finding with status `confirmed` or `likely` cites at least one evidence id.

A record with a finding needs at least one limitation. A record without a limitation is rejected:
a clean run is not proof of safety.

## Files

| Path | What it is |
| --- | --- |
| `schemas/sef-1.0.schema.json` | The record schema, JSON Schema 2020-12 |
| `schemas/dataset-1.0.schema.json` | Dataset manifest schema |
| `examples/` | One record per project domain, all valid |
| `validators/validate.py` | Schema plus semantic checks, `--json` output |
| `tests/` | Validator tests, no network |
| `docs/spec.md` | Field reference |
| `docs/changelog.md` | Version history |

## Versioning

`schema_version` is `MAJOR.MINOR`. MINOR adds optional fields. MAJOR changes meaning, removes a
field, or makes an optional field required. Consumers pin a major version and reject unknown
majors.

## Consuming a record

Read `findings` for the answer, `evidence` for the support, `limitations` for the boundary, and
`analysis.engine_version` before comparing two runs. Two records are only comparable when the
engine version and the environment hash are recorded.

## Not in scope

- Long-term storage or indexing. Records are files.
- A server, a database, or a message queue.
- Domain models. Use the standards listed above.
<!-- phrourios:standards:start -->
## Standards and references

- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), Static analysis results.
- [CycloneDX](https://cyclonedx.org/), Bill of materials.
- [SPDX](https://spdx.dev/), Software package data exchange.
- [STIX and TAXII](https://oasis-open.github.io/cti-documentation/), Cyber threat intelligence.
- [in-toto](https://in-toto.io/), Supply chain attestations.
<!-- phrourios:standards:end -->

<!-- phrourios:footer:start -->
## Part of Phrourios Security

Phrourios Security builds security operations you can prove. This project is part of the
[Phrourios portfolio](https://github.com/Phrourios). Every result carries evidence, limits and a reproduction command.
<!-- phrourios:footer:end -->

## License

Apache-2.0. See `LICENSE`.

## Contact

- Project contact: [contact@phrourios.com](mailto:contact@phrourios.com).
- Security issues: see [SECURITY.md](SECURITY.md), or email
  [security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
