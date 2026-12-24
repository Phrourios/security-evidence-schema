# SEF agent rules

This repository is small on purpose.

## Rules

- The schema is a contract. A breaking change bumps MAJOR, updates every example, and is announced
  in `docs/changelog.md` in the same commit.
- Optional additions bump MINOR.
- Every example must validate. Every new rejection rule needs a test that fails without it.
- Do not add a dependency to the validator beyond `jsonschema`. Do not add a service, a database, or
  a network call.
- Do not model a domain here. SARIF, CycloneDX, SPDX, STIX, Sigma, YARA and OCSF already do. A
  fragment under `schemas/details/` needs a second consumer first.
- Keep the test suite offline and under two seconds.

## Checks

```bash
python3 -m pytest -q tests
python3 -m unittest discover -s tests
python3 validators/validate.py examples/*.json
```
