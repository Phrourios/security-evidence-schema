# SEF 1.0 field reference

Reference for the record and the dataset manifest. For the reasoning, see `../README.md` and
`../VISION.md`.

## Record, top level

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schema_version` | string | yes | `MAJOR.MINOR` (`1.0` for this schema) |
| `record_id` | string | yes | `[a-z0-9][a-z0-9._-]{2,63}`, unique in a run |
| `project` | string | yes | lower case, 2 to 32 chars |
| `analysis` | object | yes | see below |
| `subject` | object | yes | artifact or pair, see below |
| `findings` | array | yes | 1 to 256 items; a clean run uses one `no_finding` item |
| `evidence` | array | yes | 0 to 1024 items, may be empty for a clean run |
| `limitations` | array of strings | yes | 1 to 64 items, each 8 to 500 chars |
| `reproduction` | object | yes | `command` required |
| `details` | object | no | project payload, never replaces a standard |

`schema_version` is `MAJOR.MINOR`. MINOR adds optional fields; every `1.0` record remains valid
under every later `1.x` schema. A record validates against a `1.x` schema at or above its minor
version; the validator rejects a record whose minor version has no shipped schema.

## analysis

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `engine` | string | yes | 2 to 64 chars |
| `engine_version` | string | yes | semver, for example `0.1.0` |
| `timestamp` | string | yes | RFC 3339 date-time, UTC; the valid calendar value is checked |
| `environment_hash` | string | no | 64 lowercase hex chars, optional `sha256:` prefix; required for comparable host, network or bench runs |
| `config` | object | no | options that change the result |

`analysis.environment_hash` and the dataset manifest `environment_hash` accept an optional
`sha256:` prefix. Every other digest field (`sha256`, `artifact_sha256`) is bare 64 lowercase hex.

## subject

An artifact:

| Field | Type | Required |
| --- | --- | --- |
| `type` | enum: `file`, `binary`, `firmware`, `skill`, `mcp-server`, `plugin`, `config`, `device`, `telemetry`, `sbom`, `capture`, `dataset` | yes |
| `sha256` | 64 lowercase hex chars | yes |
| `name` | string, 1 to 300 chars | no |
| `format` | string, up to 40 chars | no |
| `size_bytes` | integer, 0 or more | no |
| `path` | string, up to 500 chars | no |

A pair:

| Field | Type | Required |
| --- | --- | --- |
| `type` | `artifact-pair` | yes |
| `name` | string | no |
| `components` | 2 to 8 objects | yes |

Each component has `role` (`before`, `after`, `reference`, `variant`), `sha256`, and optional
`name`, `format`, `size_bytes`.

For a `device` subject, `sha256` is the hash of the collected evidence bundle, not of the machine.
Say so in `details`.

Never write a secret in a record. Do not put a personal path, a client host name, a token or a key
in `path`, `location`, `excerpt` or `details`. Use a neutral label such as `workstation-01`, and
keep the secret out of the record.

## findings

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `rule_id` | string | yes | `[A-Za-z0-9][A-Za-z0-9._:-]{1,63}`, for example `EG-REACH-001` |
| `title` | string | yes | 3 to 200 chars |
| `severity` | enum | yes | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | number | yes | 0 to 1 |
| `status` | enum | yes | `confirmed`, `likely`, `unverified`, `requires_review`, `no_finding`, `not_applicable` |
| `description` | string | no | up to 4000 chars |
| `evidence` | array of ids | no | each matches `ev-[0-9A-Za-z._-]{1,32}` |
| `mitre_attack` | array | no | `T1234` or `T1234.567` |
| `details` | object | no | project payload |

At least one finding item is required. A clean run emits one item with `status` `no_finding` and
states in `limitations` what was checked and what was not tested. Never emit `"findings": []`.

Severity is impact if the finding is true. Confidence is strength of the evidence. They are
separate on purpose. Choose the weakest status the evidence supports: a lead is `unverified`; a
human decision is `requires_review` before the finding is used.

### Status

| Status | Meaning |
| --- | --- |
| `confirmed` | The evidence directly shows the finding. Must cite evidence |
| `likely` | The evidence supports it; a validation step is named but not run. Must cite evidence |
| `unverified` | A lead. It may cite evidence |
| `requires_review` | A human decision is needed before the finding is used |
| `no_finding` | The check ran and found nothing. State what was checked |
| `not_applicable` | The check does not apply to this subject |

## evidence

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `id` | string | yes | `ev-` prefix, unique |
| `type` | enum | yes | see below |
| `location` | string | yes | offset, symbol, file:line, event id, URL |
| `description` | string | yes | 3 to 1000 chars |
| `sha256` | string | no | 64 lowercase hex chars, hash of the evidence artifact when one exists |
| `excerpt` | string | no | up to 2000 chars, no secrets |

Types: `artifact`, `binary_offset`, `function`, `symbol`, `string`, `rule`, `event`, `telemetry`,
`network`, `certificate`, `package`, `config`, `hash`, `capture`, `log`, `reference`.

## reproduction

| Field | Type | Required |
| --- | --- | --- |
| `command` | string | yes |
| `inputs` | array of strings | no |
| `expected_output` | string | no |
| `runtime_seconds` | number | no |
| `notes` | string | no |

The command must run against the cited inputs without network access. If it cannot, `notes` says
what is needed.

## Dataset manifest

| Field | Type | Required |
| --- | --- | --- |
| `dataset` | string, lower case | yes |
| `version` | semver | yes |
| `created` | date, `YYYY-MM-DD` | yes |
| `license` | string | yes |
| `description` | string | no |
| `cases` | array, at least 1 | yes |

Each case:

| Field | Type | Required |
| --- | --- | --- |
| `case_id` | `case-` prefix | yes |
| `kind` | `benign`, `synthetic-malicious`, `malicious`, `edge`, `unknown` | yes |
| `artifact_sha256` | 64 lowercase hex chars | yes |
| `artifact_ref` / `artifact_url` | string | no |
| `environment_hash` | 64 lowercase hex chars, optional `sha256:` prefix | no |
| `expected` | object with `detections` array | yes |
| `observed` | `record`, `detections`, `false_positives` | no |
| `reproduction` | `command`, `runtime_seconds` | no |
| `provenance` | `author`, `created`, `source`, `notes` | no |

`unknown` cases never count in a benchmark denominator.

## Validation

```bash
python3 validators/validate.py record.json
```

The validator checks the document against its schema, then checks that every timestamp and date is
a real RFC 3339 / ISO calendar value without a format extra package. It adds three cross-field
checks: evidence id uniqueness, resolvable evidence references, and the requirement that
`confirmed` and `likely` findings cite at least one evidence id.

Install `phrour-sef` to get the `sef-validate` command and the `phrour_sef` module. Exit codes:
`0` every file valid, `1` validation error, `2` usage error, unreadable input, unrecognized
document or missing dependency.

## Canonical record hash

For identity across tools and languages, hash the record content, not the file bytes:

1. Serialize the JSON value with RFC 8785 (JSON Canonicalization Scheme, JCS): sorted object keys
   by UTF-16 code unit, no whitespace, shortest string escapes, and ECMAScript number formatting.
2. Encode the canonical JSON as UTF-8.
3. Return the SHA-256 of those bytes as 64 lowercase hex characters.

The `phrour_sef` package exposes `canonical_bytes(document)` and `record_sha256(document)` for this
rule; `validators/validate.py` runs the same package CLI from a checkout or vendored copy. The hash
changes when the record content changes, not when key order, whitespace or number spelling changes.
JSON numbers are IEEE 754 doubles; integers above 2^53 cannot be hashed exactly and raise an error.
