# Domain fragments

Schemas here extend `details` for one domain, and only when a second project needs to read that
domain's payload.

Until then, a project puts whatever it needs under `details` and documents it in its own project
documentation. SEF does not model domains: SARIF, CycloneDX, SPDX, STIX, Sigma, YARA and OCSF
already do.

Adding a fragment:

1. Name it `<domain>-1.0.schema.json`.
2. Reference it from the record schema only if the payload is required for interoperability.
3. Bump SEF MINOR. Update `docs/spec.md` and `docs/changelog.md`.

There are no fragments in 1.0.
