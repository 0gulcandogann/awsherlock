# Output contracts

What other programs can rely on. `awsherlock scan` and `awsherlock cicd` are the only commands that write for
them, see [In CI](reference.md#in-ci).

## Exit codes

| Code | Means |
| --- | --- |
| `0` | Everything was read. There can be findings, unless `--fail-on` was given |
| `1` | Something could not be read, or an error occurred. This comes before `3` |
| `2` | An option or value is not valid |
| `3` | There is a finding at the level of `--fail-on`, and everything was read |

A denied request or a missing fact never counts as passed.

## Versions

`schema_version` is an integer, and every artifact has its own.

| Artifact | From | Version |
| --- | --- | --- |
| Saved scan | `/save`, `--save-snapshot` | `2`. Version 1 is still read |
| Workflow findings | `awsherlock cicd` | `1`, `kind: workflow-scan` |
| Comparison of two scans | Used by `/diff` | `1`, or `2` with a [comparison of leads](lead-delta.md) |
| Leads | Used by `/leads` | `2`, `kind: investigation-leads` |
| Contextual investigations | Used by the page of a lead and the HTML report | `1`, see its [schema](contextual-investigations.md) |
| Accepted findings | `~/.awsherlock/accepted.json`, written by `/accept` | `1` |
| Notes of scans | `~/.awsherlock/timeline`, used by `/history` | `1` |
| Evidence of a lead | `/evidence` | `1`, see its [format](investigation-evidence-pack.md) |
| Identity view | Functions without a page yet | `1` |

The normal finding report JSON currently has `metadata`, `coverage`,
`findings` and `summary`, with optional `identities` and `suppressions`; it
has no top-level `schema_version`. SARIF export declares SARIF `2.1.0` in its
own format. Consumers should check the kind and version of the specific
artifact they read and handle unknown future versions explicitly.
