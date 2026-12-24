# Security policy

SEF ties a finding to its artifact, evidence, limits and reproduction command. Please report problems privately.

## Supported versions

The schema is at 1.0 and the validator at 1.0.0. Only the default branch receives fixes, and the
1.x schema line stays compatible.

## Report a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue or discussion.

If you cannot use GitHub, email security@phrourios.com with "SEF security" in the
subject. Phrourios Security, the project's steward, handles these reports.

Include the affected component and commit or version, reproduction steps, and the expected impact.

## What happens next

- Acknowledge the report: 3 business days.
- First assessment and severity: 10 business days.
- Fix or mitigation: 90 days.
- Public advisory: after a fix ships.

Reporters are credited unless they ask not to be.

## Scope

In scope: all code in this repository and its analysis path.
A record that the validator accepts but should reject is in scope. A canonical hash that disagrees
with RFC 8785 is in scope.

Out of scope: a record that is valid under the published schema but not to your liking; a finding
about a consumer that misreads a record.

## Safe harbor

Good-faith research on this repository and on your own deployments is welcome. Do not test against
third-party systems without written permission.
