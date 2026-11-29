# SEF 1.0 field reference

Reference for the record and the dataset manifest. For the reasoning, see `../README.md` and
`../../docs/architecture.md`.

## Record, top level

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schema_version` | string | yes | `1.MINOR` |
| `record_id` | string | yes | `[a-z0-9][a-z0-9._-]{2,63}`, unique in a run |
| `project` | string | yes | lower case, 2 to 32 chars |
| `analysis` | object | yes | see below |
| `subject` | object | yes | artifact or pair, see below |
| `findings` | array | yes | 1 to 256 items |
| `evidence` | array | yes | 0 to 1024 items, may be empty for a clean run |
| `limitations` | array of strings | yes | 1 to 64 items, each 8 to 500 chars |
| `reproduction` | object | yes | `command` required |
| `details` | object | no | project payload, never replaces a standard |

## analysis

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `engine` | string | yes | 2 to 64 chars |
| `engine_version` | string | yes | semver, for example `0.1.0` |
| `timestamp` | string | yes | RFC 3339 date-time, UTC |
| `environment_hash` | string | no | 64 hex chars, optional `sha256:` prefix |
| `config` | object | no | options that change the result |

## subject

An artifact:

| Field | Type | Required |
| --- | --- | --- |
| `type` | enum: `file`, `binary`, `firmware`, `skill`, `mcp-server`, `plugin`, `config`, `device`, `telemetry`, `sbom`, `capture`, `dataset` | yes |
| `sha256` | 64 hex chars | yes |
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

## findings

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `rule_id` | string | yes | `[A-Za-z0-9][A-Za-z0-9._:-]{1,63}`, for example `PS-CHANGE-001` |
| `title` | string | yes | 3 to 200 chars |
| `severity` | enum | yes | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | number | yes | 0 to 1 |
| `status` | enum | yes | `confirmed`, `likely`, `unverified`, `requires_review`, `no_finding`, `not_applicable` |
| `description` | string | no | up to 4000 chars |
| `evidence` | array of ids | no | each matches `ev-[0-9A-Za-z._-]{1,32}` |
| `mitre_attack` | array | no | `T1234` or `T1234.567` |
| `details` | object | no | project payload |

Severity is impact if true. Confidence is strength of evidence. They are separate on purpose.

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
| `sha256` | string | no | hash of the evidence artifact, when one exists |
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
| `created` | date | yes |
| `license` | string | yes |
| `description` | string | no |
| `cases` | array, at least 1 | yes |

Each case:

| Field | Type | Required |
| --- | --- | --- |
| `case_id` | `case-` prefix | yes |
| `kind` | `benign`, `synthetic-malicious`, `malicious`, `edge`, `unknown` | yes |
| `artifact_sha256` | 64 hex chars | yes |
| `artifact_ref` / `artifact_url` | string | no |
| `environment_hash` | 64 hex chars | no |
| `expected` | object with `detections` array | yes |
| `observed` | `record`, `detections`, `false_positives` | no |
| `reproduction` | `command`, `runtime_seconds` | no |
| `provenance` | `author`, `created`, `source`, `notes` | no |

`unknown` cases never count in a benchmark denominator.

## Validation

```bash
python3 validators/validate.py record.json
```

The schema check runs first. Then the validator checks evidence id uniqueness, evidence
references, and the evidence requirement for `confirmed` and `likely` findings.
