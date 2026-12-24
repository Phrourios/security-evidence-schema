# Contributing to the Security Evidence Format

The contract stays small on purpose. A change that grows it needs a consumer and a reason.

## Setup
Requires Python 3.11 or later. Validation needs `jsonschema`; producing a record needs nothing.

```bash
python3 -m pip install jsonschema pytest
python3 -m pytest -q tests
python3 -m unittest discover -s tests
python3 validators/validate.py examples/*.json
```

The suite passes offline in about one second, and both runners run the same tests. No network in
tests: use the examples and fixtures. The package builds with `python3 -m pip install -e .`.

## Change rules
- The schema is a contract. A breaking change bumps MAJOR, updates every example, and edits
  `docs/changelog.md` in the same commit. An optional addition bumps MINOR.
- Every example must validate. Every new rejection rule needs a test that fails without it.
- No dependency beyond `jsonschema`, no service, no database, no network call.
- Do not model a domain here. SARIF, CycloneDX, SPDX, STIX, Sigma, YARA and OCSF already do.

## Evidence rule
A record without limitations is rejected, because a clean run is not proof of safety. A `confirmed`
or `likely` finding cites at least one evidence id. Keep validator checks and `docs/spec.md` in step.

## Scope
This repository owns the record format, artifact identity, the dataset manifest, the validator and
the canonical record hash. It owns no analysis logic.

## Commits and proposals
Imperative subject under 72 characters, body explains why. No `Co-Authored-By`, no "Generated with",
no tool attribution. Propose a schema change with an issue that names the consumer, the field, and
whether it is required.
