# Security Evidence Format

One record that ties a finding to its artifact, its evidence, its limits, and the command that
repeats the run.

Status: 1.0 (schema 1.0, validator 1.0.0), 2026-12-23. Stable contract for the workspace.

## 1. The gap

Most security tools print a verdict. A verdict is not checkable. It does not say which engine and
version produced it, which artifact bytes were read, what evidence supports the claim, or what the
run skipped. A second person cannot repeat it, and an automated consumer cannot compare two runs.

Format sprawl makes this worse. Every engine invents its own JSON, so one project's finding cannot
feed another project's analysis without a custom parser. The domain formats that already exist,
SARIF, CycloneDX, SPDX, STIX, Sigma, YARA and OCSF, each model one domain. None of them is the envelope
that carries identity, provenance, evidence and limits for a security finding as such.

SEF is that envelope. It carries the pointer and the provenance. It does not re-model a domain.

## 2. The research question

What is the smallest record that ties a finding to its evidence, so a second engine can re-check it
without a shared service, a database, or a proprietary format?

The word that decides the design is smallest. Every required field is a cost paid by every producer.
A field that only one project needs belongs in `details`, or in the domain format that already
models it.

## 3. Horizons

### Now

- Record schema 1.0 with identity, analysis, subject, findings, evidence, limitations, reproduction,
  an optional `details` payload, and a dataset manifest schema.
- A validator that runs schema checks, built-in date and timestamp checks, plus three semantic
  rules: evidence ids are unique, every cited id exists, and a `confirmed` or `likely` finding
  cites at least one. It also exposes a canonical RFC 8785 record hash.
- Seven example files, one per project domain plus the dataset manifest, all valid, and offline
  tests with one dependency (`jsonschema`).

### 12 months

- Every project emits SEF 1.0 from its own code path, with its engine name and version recorded.
- The validator stays one package and one dependency. A second dependency needs a written reason.
- An export adapter for SARIF and one for CycloneDX, written by the engines that need them. This
  repository does not host a conversion service.
- A `details` fragment arrives only after a second consumer reads that domain payload. Until then
  `schemas/details/README.md` stays the answer: there are no fragments in 1.0.
- One consumer outside this workspace validates its records against the published schema.

### Long term

- SEF stays a file format: a record is a file a person can open, hash and mail.
- Two independent engines exchange records and a reader checks one engine's finding with the other.
  The schema stays small enough to read in one sitting, and 1.x stays backward compatible.

## 4. What SEF will never do

- No server, database, message queue, index or long-term storage. Records are files.
- No analysis logic. The validator checks a record's shape and its internal references, nothing more.
- No domain model. SARIF, CycloneDX, SPDX, STIX, Sigma, YARA and OCSF keep their domains; SEF
  cites them.
- No network call in the validator or in record production.
- No second dependency beyond `jsonschema`, and no Node runtime. No required field that exists for
  one project's convenience.

## 5. Principles

1. The schema is a contract. A breaking change bumps MAJOR, updates every example, and lands in
   `docs/changelog.md` in the same commit.
2. Evidence before prose. A finding cites evidence, or it is marked `unverified` and says what would
   confirm it.
3. State the unknown. A record without a limitation is rejected, because a clean run is not proof of
   safety.
4. One dependency, offline. The validator must run on a laptop with no install beyond Python and
   `jsonschema`. The implementation lives in `phrour_sef`; `validators/validate.py` is a CLI shim
   for checkouts and vendored copies.
5. Grow by MINOR, and only when a consumer asks. Optional additions first; required fields last.

## 6. Success measures

- The test suite passes offline in under 2 seconds. Checked 2026-12-23.
- Every file in `examples/` validates with one command and exit `0`. Checked 2026-11-28.
- A `confirmed` finding with no evidence is rejected. Covered by a test that fails without the rule.
- No required field is added inside 1.0.x. Measurable per change by reading the schema diff.
- A record from a project outside this workspace validates without a schema change. Not yet
  measurable; no outside consumer exists.
- Every project emits 1.0 from its own code. Today one project, HardwareTrust, is confirmed; the
  other examples are handwritten records. Not yet met.

## 7. Dependencies and hand-offs

Depends on Python 3.11 or later and `jsonschema` for validation. Producing a record needs no
dependency, only the documented shape. A breaking change reaches every consumer in the same week.

Provides:

- The record shape every project emits, and the validator that gates a release.
- A dataset manifest shape for shared benchmark datasets.
- The interoperability claim the portfolio rests on: one project's evidence can be checked by
  another without a shared service.

## 8. Risks

1. Scope creep into domain modelling, which would duplicate SARIF and CycloneDX and slow every
   producer. The mitigation is the `details` rule and the "no fragments without a second consumer"
   gate.
2. A breaking change forced by one project mid-program. The mitigation is the MAJOR rule and a
   same-week consumer update, named in the changelog.
3. The validator drifting from the schema, so a record passes one and fails the other. The mitigation
   is one schema source, tests that exercise both, and no rule that only the prose states.
