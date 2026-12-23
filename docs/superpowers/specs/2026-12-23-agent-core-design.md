# AWSherlock agent core (v0.7) design

Status: approved by the maintainer on 2026-12-23. Extended the same day at the maintainer's
request: it must also work with Kiro, Codex and Anthropic (see Two ways to use it).

## Why

After v0.6 the project's one goal is to become a harness: an agent that scans
CI/CD, measures load growth and scaling limits, and keeps AWS security at the
center. The CLI stays on PyPI and keeps working without the agent.

This document covers the first step only: an agent that answers questions with the
scanning AWSherlock already does. The maintainer chose "when I ask" over "on every
deploy" for the first version.

| Release | Adds |
| --- | --- |
| **v0.7 (this design)** | Agent core over the existing 11 services and 42 checks |
| v0.8 | CI/CD: GitHub Actions, CodePipeline, CodeBuild, and the AWS roles they enter |
| v0.9 | Load and scaling: CloudWatch trends, service quotas, auto scaling settings |

v0.8 and v0.9 get their own designs. Each should only add collectors and tools; if one
needs a change to the agent loop, this design failed at its main job.

## What the user sees

```text
$ awsherlock agent "Which role should I fix first?" --profile production --regions eu-west-1

  Scanning iam, lambda, ec2 in eu-west-1 ... done, 1 permission missing
  Reading lead LAMBDA-URL-BROAD-ROLE ... done

Fix webhook-role first. The function webhook-handler has a public URL with no
authentication [AWSH-LAMBDA-001], and it runs as this role, which has
AdministratorAccess [AWSH-LAMBDA-002].

Not checked: KMS key policies (AccessDenied). This says nothing about whether the URL
is actually reachable.

3 model turns · 18,240 tokens · 1 scan
```

- `awsherlock agent "question"` answers once and exits.
- `awsherlock agent` with no question opens a conversation. Follow-up questions reuse
  scans already made. `exit`, Ctrl+D or Ctrl+C ends it.
- `--snapshot FILE` answers from a saved snapshot. No AWS scanning happens; only the
  model is called.
- The agent answers in the language of the question.

## Two ways to use it

| Where the agent runs | How | Model |
| --- | --- | --- |
| In AWSherlock | `awsherlock agent` | Claude on Amazon Bedrock (default) or the Anthropic API (`--provider anthropic`) |
| In Kiro, Codex or another MCP client | `awsherlock mcp` | Whatever that client uses |

- **Providers.** Bedrock stays the default. AWSherlock never switches provider because it
  finds a key, since that would send findings to a different company without asking. The
  first line of a session names the destination. There is no option to type an API key;
  the Anthropic SDK reads its usual environment variable or sign-in.
- **MCP server.** Kiro and Codex are agents already, so they get the tools and not our loop.
  The server runs locally over stdio, exposes the same seven read-only tools with the same
  region limits, and is a separate extra, `awsherlock[mcp]`.
- The MCP server signs in to AWS at the first scan, not at startup. An expired sign-in is
  then a readable tool error, and signing in again does not need a restart.
- The citation check and the printed coverage gaps belong to `awsherlock agent`. In another
  client only the tool results carry the coverage status, and the documentation says so.
- There is no per-question scan limit over MCP, because the server cannot see questions. The
  client's own tool approval applies.
- `run_scan` takes `refresh`, so "I fixed it, check again" does not reuse an old scan.

## Approaches considered

1. **Own loop inside the CLI (chosen).** The Anthropic SDK's tool runner calls Python
   functions that wrap existing AWSherlock code. One command, nothing to host, and the
   behavior is ours to control. We own the limits and the prompt.
2. **MCP server only.** AWSherlock would expose tools and another application, such as
   Kiro or Codex, would be the agent. Least code, but AWSherlock would then be a plugin and
   not a harness. It is included as a second entrance, not as the only one.
3. **Hosted agent service.** It brings a sandbox, shell and file tools that a read-only
   scanner should not have, needs setup in the user's account, and does not fit a
   command installed with `pipx`.

## Rules that matter

1. **Read-only.** Tools call existing collectors only. There is no shell, file-write,
   generic AWS API or remediation tool. A manipulated model has nothing harmful to call.
2. **Rules find, the model explains.** Findings, severities and Leads come only from the
   existing deterministic code. The model cannot create or change one.
3. **Citations are checked by code.** The answer must cite check IDs. After each answer
   the CLI compares every cited check ID and Lead pattern with what the tools returned in
   this session. An ID that no scan reported is listed under "Not backed by a scan result".
   An ID the agent only looked up is listed as explained, not found.
4. **Gaps are always shown.** If a scan used for the answer was incomplete, the CLI itself
   prints the gap line. It does not depend on the model mentioning it.
5. **Collected text is data.** Resource names, tags and descriptions may contain
   instructions. They reach the model only inside JSON tool results, never in the system
   prompt. Model output passes through `terminal_text` before printing.
6. **Bounded.** Defaults per question: 15 model turns, 3 scans, 200,000 tokens. The token
   limit counts new input and output; input served from the cache is not counted. At the
   turn or token limit the agent stops and says so. At the scan limit further scans are
   refused and the agent answers from what it has. `--max-turns` changes the first.

## Model access

- Amazon Bedrock through `AnthropicBedrock` on the `bedrock-runtime` endpoint, using the
  user's normal AWS credentials. No separate API key.
- Default model: **Claude Opus 5.5**. The newer Opus 5.6 runs on Bedrock only when the
  account has turned on 30-day retention of prompts, and it has no EU inference profile.
  A security tool should not require either by default. `--model` accepts any Bedrock
  model or inference profile ID, including Opus 5.6.
- The default inference profile follows the model region: `eu.`, `us.`, `jp.` or `au.`
  where one exists, otherwise `global.`. Regional profiles cost 10% more and keep requests
  in that geography.
- `--model-profile` and `--model-region` let Bedrock run in a different account from the
  scanned one. Both default to the scan's values.
- Required permissions: `bedrock:InvokeModel` and
  `bedrock:InvokeModelWithResponseStream`. The scanning permissions do not change.
- **Refusals:** the model's safety filter can decline security questions. The SDK's
  client-side fallback retries on Claude Opus 4.8. If that also declines, the CLI says so
  and points to `awsherlock scan`, which needs no model.

**Privacy.** Findings, account IDs, ARNs and resource names are sent to the model through
the user's own Bedrock account. Secret values are never collected, so they cannot be
sent. The first line of every session states this. `scan` and all other commands never
call a model.

## Tools

| Tool | Returns | Wraps |
| --- | --- | --- |
| `run_scan(services, regions)` | Scan ID per scope, counts by severity, coverage status | `capture_snapshot`, `evaluate_snapshot` |
| `list_findings(scan_id, severity?, service?, offset?)` | Up to 50 short rows and the total | `Report.findings` |
| `get_finding(scan_id, index)` | One finding with evidence, risk, remediation and references | `Finding.to_dict` |
| `list_leads(scan_id)` | Lead IDs, patterns, priorities | `investigation_leads` |
| `get_investigation(scan_id, lead_id)` | Observed, inferred and unknown conditions, next steps | `build_investigations` |
| `get_coverage(scan_id)` | What could not be checked and why | `coverage_issue_rows` |
| `describe_check(check_id)` | What a check means and its limits | `describe_check` |

- `run_scan` accepts only registered service names and the regions the user passed. The
  model cannot widen the scan to another account or region.
- Each region is scanned as one scope that includes the requested global services (IAM and
  S3). `scan --regions` separates them, which would hide the link between a function and its
  role. IAM is therefore read once per region.
- With `--snapshot`, the file is already loaded as a scan and `run_scan` is not offered.
- Scans live in memory for the session. Nothing is written to disk.
- Every tool returns JSON with sorted keys and an explicit total when rows are omitted.
- An expected failure, such as an unknown scan ID, returns a short error to the model. An
  AWS denial is coverage data, not an error.

## Code layout

```text
src/awsherlock/agent/
  __init__.py
  session.py    scans held in memory, allowed scope, limits
  tools.py      the seven tools, no SDK import
  loop.py       Bedrock client, tool runner, limits, refusal handling
  prompt.py     fixed system prompt
  citations.py  compares cited IDs with tool results
  command.py    CLI options, conversation loop, printing
```

- The SDK is an optional extra: `pipx install "awsherlock[agent]"`, defined as
  `anthropic[bedrock]>=1.17,<2`. It adds 17 MB and has no conflict with current
  dependencies. Only `loop.py` imports it. Without the extra, `awsherlock agent` prints
  the install command and exits with code 1.
- `cli.py` already has 1,935 lines, so it only registers the command.
- History is append-only, and the prompt and tool list never change within a session. This
  keeps prompt caching effective. `bedrock-runtime` needs explicit cache breakpoints.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Answered |
| 1 | Not answered: missing extra, AWS or Bedrock error, refusal, or a limit was reached |
| 130 | Cancelled with Ctrl+C |

Findings do not change the exit code. `scan --fail-on` remains the tool for pipelines.

## Testing

- `tools.py`, `session.py` and `citations.py`: unit tests with the existing synthetic
  snapshots.
- `loop.py`: scripted model responses through a fake transport. Cases: normal answer,
  several tools in one turn, tool error, each limit, refusal with and without a working
  fallback, denied Bedrock access, Ctrl+C.
- A synthetic resource whose name contains instructions must not change scope or limits.
- Existing commands work, and import no SDK code, when the extra is not installed.
- CI never calls a model or AWS.
- **Not done:** ten fixed questions with a real model, checked by hand. The maintainer
  declined the cost on 2026-12-23, so the documentation says that no live model was used.

## Not in v0.7

CI/CD or CloudWatch data, running on every deploy, several accounts in one question,
fixing resources, saving conversations, a remote MCP server, and OpenAI models inside
`awsherlock agent`.

## Success

- A new user with Bedrock access gets a cited answer from one command.
- A finding that no scan produced is flagged under the answer in `awsherlock agent`.
- `awsherlock` without the extra installs and behaves exactly as v0.6 does.
