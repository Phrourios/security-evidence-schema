# Security Evidence Format roadmap

Status: 1.0 (schema 1.0, validator 1.0.0), 2026-12-23.

The repository ships SEF 1.0. The work now is to freeze the contract and prove every project that
emits SEF validates a record against it.

## Now

The 1.0 schema, the dataset manifest schema, the validator and seven example files are in place.

Checks:

```bash
python3 -m pytest -q tests
python3 -m unittest discover -s tests
python3 validators/validate.py examples/*.json
```

- The test suite passes offline in about one second, under both runners.
- Every example validates and the command exits `0`.
- An invalid record exits `1`, and a usage error exits `2`.
- HardwareTrust produces a record from its own code that this validator accepts.

## Next

Weeks 1 and 2, 2026-11-29 to 2026-12-12: contract freeze and first consumers.

Work:

- Write the 1.0 status and the stability promise into `docs/changelog.md` and `README.md`.
- Ask each project to emit 1.0 from its own code, not from a handwritten example.
- Add a per-project check so a broken record fails the workspace run.
- Record which fields each project uses, in one table, so a required field has a named consumer.

Check: every project that emits a record has a command in its README that writes it, and the
validator accepts the result. A project whose example is still handwritten is not done. The test
suite stays under two seconds and keeps one dependency.

## Later

Trigger: a second project needs a domain payload that another project also reads.

- A `details` fragment under `schemas/details/`, with a schema and a test.
- Export adapters for SARIF and CycloneDX, written by the engines that emit them, not hosted here.
- One consumer outside this workspace that validates its records against the published schema.
- A stable 1.0 tag and a short migration note for anyone on a draft.

## Open decisions

1. Test runner. Recommended: keep both working. The root check uses `unittest discover` and the
   project uses `pytest`; both currently pass, so neither breaks the other.
2. Packaging. Resolved: ship `phrour-sef` with `pyproject.toml` (Hatchling `force-include` and
   `importlib.resources`); `validators/validate.py` is a CLI shim and the schemas stay at
   `schemas/`.
3. Freeze date for 1.0. Recommended: end of week 2, 2026-12-12, so the active projects build on one
   shape for the rest of the program.
4. Who owns the fragments. Recommended: the consuming project proposes, this repository ratifies,
   and no fragment lands without two consumers.

## Not scheduled

- A server, database, index or record store.
- A hosted validation API.
- Domain models for SARIF, CycloneDX, SPDX, STIX, Sigma, YARA or OCSF.
- A schema for malware samples, firmware images or datasets beyond the manifest.
- A general-purpose report renderer.
