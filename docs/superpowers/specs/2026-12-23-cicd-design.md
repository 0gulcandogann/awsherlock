# AWSherlock CI/CD scanning (v0.9) design

Status: approved by the maintainer on 2026-12-23 and implemented.

## Why

A delivery pipeline is a way into an AWS account that needs no AWS password. Today
AWSherlock sees the role at the end of that path, but not the pipeline that enters it.
v0.9 answers one question: **who can start a pipeline, and what can that pipeline do in AWS?**

## What it reads

| Source | How | Needs |
| --- | --- | --- |
| GitHub Actions | Workflow files in a local folder: `.github/workflows/*.yml` | Nothing. No GitHub token, no network |
| AWS CodeBuild | `ListProjects`, `BatchGetProjects` | Read permission; opt-in service `codebuild` |
| AWS CodePipeline | `ListPipelines`, `GetPipeline` | Read permission; opt-in service `codepipeline` |

These AWS calls only read. GitHub's own settings, such as branch protection and
environment approvals, are not in the files and are reported as unknown.

## Use

```bash
awsherlock cicd .                                   # workflow files only, offline
awsherlock cicd . --profile production --regions eu-west-1   # and what they reach in AWS
awsherlock scan --services codebuild,codepipeline,iam --regions eu-west-1
```

In the screen: `/cicd`, or `/cicd path/to/repo`. The agent and MCP server get CodeBuild and
CodePipeline through `run_scan`, and a `scan_workflows` tool limited to the folder the user
named at the start.

```text
PIPELINES
  1  HIGH    deploy.yml can be started by anyone who opens a pull request
             .github/workflows/deploy.yml:14   AWSH-GHA-002
             enters role github-deploy, which has AdministratorAccess
```

## Checks

| ID | Finding | Severity |
| --- | --- | --- |
| AWSH-GHA-001 | Workflow signs in to AWS with long-lived access keys instead of a role | HIGH |
| AWSH-GHA-002 | `pull_request_target` or `workflow_run` checks out the pull request's code | HIGH |
| AWSH-GHA-003 | Text an outsider controls, such as a pull request title, goes straight into a script | HIGH, or MEDIUM without a privileged trigger |
| AWSH-GHA-004 | Third-party action is not pinned to a full commit SHA | MEDIUM |
| AWSH-GHA-005 | Workflow token has `write-all` permission | MEDIUM |
| AWSH-CB-001 | Pull requests start a build with no contributor filter and no comment approval | HIGH |
| AWSH-CB-002 | Plaintext environment variable whose name looks like a secret | HIGH |
| AWSH-CB-003 | Build results are public | MEDIUM |
| AWSH-CB-004 | Service role has AdministratorAccess or PowerUserAccess | HIGH |
| AWSH-CP-001 | Source still uses the older GitHub OAuth connection | MEDIUM |
| AWSH-CP-002 | Pipeline role has AdministratorAccess or PowerUserAccess | HIGH |

A CodeBuild contributor filter counts only when every alternative is anchored with `^` and
`$`. An unanchored ID also matches longer IDs.

Roles that trust GitHub too broadly are already reported by AWSH-IAM-010.

**New lead, `PIPELINE-ENTRY-BROAD-ROLE`:** an outsider may start the pipeline, and its role is
broad. It joins GHA-002, GHA-003 or CB-001 to the exact role. For GitHub Actions the workflow
must name the role ARN and the role must be in the same scan. A role ARN stored in a GitHub
secret or variable is unknown, never guessed.

## Rules

1. **Secrets never leave the collector.** `BatchGetProjects` returns plaintext environment
   values and the webhook secret. Only variable names and types are kept; values are never
   stored, logged, shown or sent to a model. Inline buildspecs are not kept.
2. Workflow files are untrusted input: safe YAML loading, a size limit, no execution, no
   following of links outside the folder.
3. The first `cicd .` works with no AWS account and no cost.
4. An unreadable file or denied call is incomplete coverage, never a pass.
5. Existing defaults do not change: both services are opt-in.

## Approaches considered

1. **Local workflow files plus AWS read APIs (chosen).** Free, private and testable offline.
2. **GitHub API with a token.** Would also read branch protection and environments, but needs
   a token with wide read access. A later addition, not a first step.
3. **Reuse an existing workflow linter.** Good at files, but cannot join a workflow to the AWS
   role it enters, which is the reason to do this in AWSherlock.

## Code

- `collectors/codebuild.py`, `collectors/codepipeline.py`, `rules/codebuild.py`,
  `rules/codepipeline.py`, registered like every other service.
- `workflows/`: file reading, normalized facts, rules. Workflow findings get their own small
  model with a file and line, because `Finding` requires an AWS account ID and a file has
  none. Saved snapshots stay AWS-only, so their format does not change.
- The lead is built when workflow findings and an AWS scan are both present.
- Relationships `RUNS_AS` (project or pipeline to role) and `USES` (pipeline to project) use
  the existing snapshot schema v2.
- PyYAML becomes a dependency.

## Testing

Synthetic workflow files and mocked AWS responses: insecure, secure, denied, malformed and
paginated cases. A test plants a secret value in every CodeBuild field and checks that it
appears in no snapshot, report, log or tool result. No live AWS or GitHub calls.

## Not in v0.9

GitLab, Jenkins, Bitbucket, CodeDeploy, GitHub API access, changing any pipeline, and
load or scaling data, which is v0.10.
