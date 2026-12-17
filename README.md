# Fides

_Fides - helping you keep secrets secret_

Fides is a secret-scanning tool designed to sift through code repositories to identify secrets that have been accidentally committed.

Leveraging the powerful [YARA](https://yara.readthedocs.io/en/v4.1.1/index.html) language, a tool of choice among security professionals and malware analysts for building detection and classification tools.

## Features

- Scans recursively through all files in a repository
- Utilizes YARA rules for high accuracy and customization
- Can be easily integrated into CI/CD pipelines
- Reports what matched, not just that something did - rule, pattern, position and a redacted preview
- Annotates the offending lines in the GitHub UI when run as an Action
- Says whose credential it is, where it can: key ids, service account, project, host, bucket
- Optional JSON report (`--json report.json`) and table rows (`--records rows.jsonl`)

## What a Finding Looks Like

~~~
FAIL AWS Access Key ID                        config/settings.py:34:15
     rule AWS_KEY_ID | aws identifier | pattern $aws_access_key | importance high
     matched AKIA************MPLE (20 chars, redacted)
~~~

Each finding names the rule that fired (`AWS_KEY_ID`), the provider and kind of
credential, the specific pattern within the rule (`$aws_access_key`), and the
`file:line:column` of the match. The matched value is always redacted - Fides
never copies a live credential into a build log.

Rules with an `importance` of `medium` or lower are reported as `WARN`, are not
listed unless `--verbose` is set, and never fail the scan. Everything else is a
`FAIL`. A summary at the end counts what was scanned and groups the failures by
type.

## Rules

There is one rule per provider and kind of credential, such as `AWS_KEY_ID`,
`AWS_SECRET`, `GCP_SECRET` and `GITHUB_SECRET`, plus generic rules for formats
no single vendor owns: `PRIVATE_KEY`, `JWT`, `CONNECTION_STRING` and the
advisory `HIGH_ENTROPY_STRING`. Each rule's meta gives its `provider` and its
`kind`:

- `secret`: grants access on its own. Rotate it.
- `identifier`: names a credential without being one, such as an AWS access key
  id or a service account key id. A secret is rarely far away, and it is what
  ties a finding to an account. These rules end in `_KEY_ID`.

Fides matches each file once, then looks again at each line that had a hit, so
a rule that subtracts something (a digest, a documentation placeholder) does so
within the match it is about, never across the whole file.

## Whose Credential Is It?

Each finding carries the identifiers that say whose credential it is. Fides
never records the secret itself, only what is around it:

- **structure**: read from the credential or the document it sits in. An AWS
  access key id, the user and host of a connection string, and for anything in
  a Google service account key file, that file's key id, `client_email` and
  `project_id`. A match on one of these is exact.
- **context**: found in the five lines either side. Google Cloud project ids,
  service account emails, `gs://` and `s3://` buckets, AWS account ids from
  ARNs, and the variable the secret is assigned to. A match on one of these is a
  lead, not proof.

With `--verbose` they are listed under each finding:

~~~
FAIL Private Key                              keys/deployer.json:5:19
     rule PRIVATE_KEY | generic secret | pattern $PKCS8_private_key | importance high
     matched ----************---- (27 chars, redacted)
     identifies gcp_service_account_key_id 0123...4567 (structure)
     identifies gcp_service_account_email deployer@acme-prod-1234.iam.gserviceaccount.com (structure)
     identifies gcp_project_id acme-prod-1234 (structure)
~~~

## Reports

`--json report.json` writes the scan as one document. It is versioned by
`schema_version` (now `1`): a field is never renamed or given a new meaning
without bumping it. Alongside the findings it records when the scan ran, a hash
of the ruleset, and the repository, commit and ref, from GitHub Actions'
variables in a workflow and from git otherwise. A repository is always written
without credentials, and GitHub remotes as `owner/name`.

Each finding has an `id` that stays the same while the same leak stays in the
same file, even as lines around it move, so scans can be compared.

`--records rows.jsonl` writes the same scan as table rows, one per finding per
identifier, with the columns declared in [`record-schema.json`](record-schema.json).
A scan with no findings still writes one row. The line's context is left out of
the rows: a table is kept longer and read more widely than a build log.

## Known Public Credentials

Some credentials are structurally real but belong to nobody - AWS's documented
SigV4 example pair, Azurite's fixed emulator key. Any repo with a test that
exercises those vendors contains them.

Fides does not pretend it never saw them. `KNOWN_PUBLIC` (`importance = "ignored"`)
matches these values; the other rules still run against the line, and their
findings are downgraded to `SKIP` and tagged with the allowlist entry that
excused them:

~~~
SKIP AWS Access Key ID                        tests/unit/connectors/test_s3_filesystem.py:34:15
     rule AWS_KEY_ID | aws identifier | pattern $aws_access_key | importance high
     ignored by KNOWN_PUBLIC ($known_public_aws_example_id)
     matched AKIA************MPLE (20 chars, redacted)
~~~

The count always appears in the summary, even without `--verbose`:

~~~
  ignored        1 known public (KNOWN_PUBLIC ($known_public_aws_example_id))
~~~

This matters because a YARA pattern that dies never raises - it just stops
matching. Excluding these values inside a rule condition would make "we
recognised AWS's example key" and "`$aws_access_key` is broken and matches
nothing" produce identical output. Reporting the suppression keeps the two
distinguishable. Ignored findings do not fail the build and are not annotated
in the GitHub UI.

To allowlist a value in your own copy, add a string named `$known_public_*` to
`KNOWN_PUBLIC`.

## Installation

Fides is intended to be run as a [GitHub Action](https://github.com/marketplace/actions/fides-secret-scanner). Please refer to the GitHub Action configuration examples below to integrate Fides into your workflow.

## Example GitHub Action Configuration

~~~yaml
# fides.yaml

name: Fides - helping you keep secrets secret

on: [push, pull_request]

jobs:
  fides:
    runs-on: ubuntu-latest
    steps:
      - name: Execute Fides Action
        uses: joocer/fides@main
~~~

## Example Output

<img src="result-screen.png" width="1206px"/>

## License 

[Apache 2.0](https://github.com/joocer/fides/blob/main/LICENSE)