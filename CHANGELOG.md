# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Canonical RFC 8785 record hashing (`canonical_bytes()`, `record_sha256()`) and the
  `validate_record()` / `validate_manifest()` API.
- `NOTICE`, `TRADEMARK.md`, and the `phrour-sef` package metadata with the `sef-validate` command.

### Changed

- Schema `$id` values use `https://phrourios.com/schemas/`.
- The hardware-trust example uses a neutral host name.
- The 1.0 schema and validator preserve the 1.0 wire contract; the validator dispatches by
  `schema_version` and rejects unsupported versions clearly.
- Validator 1.0.0 adds built-in date and timestamp checks, exit code `2` for unreadable or
  unrecognized input, RFC 8785 canonical hashing, and a `validators/validate.py` CLI shim over
  the `phrour_sef` package.
- README and specs document the clean-run `no_finding` rule, versioning, comparability, redaction,
  hash prefixes and the aligned domain-standards list.
- Replaced the retired record example with ExploitGraph and neutralized the rule-validation
  example; removed a local home path.

## [0.1.0] - 2026-11-29

### Added

- Initial public scaffold: SEF 1.0: one record that ties a finding to its artifact, evidence, limits and reproduction.
