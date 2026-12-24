![AWSherlock](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/hero.gif)

Scan an account, see who can start your pipelines, find the load that is about to hit a limit,
and ask questions with the AI plan you already pay for. It only reads.

[![PyPI](https://img.shields.io/pypi/v/awsherlock?style=flat-square&color=7B0AD1)](https://pypi.org/project/awsherlock/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-1E142E?style=flat-square)](https://pypi.org/project/awsherlock/)
[![License MIT](https://img.shields.io/badge/license-MIT-E0661B?style=flat-square)](https://github.com/0gulcandogann/awsherlock/blob/main/LICENSE)

[Install](#install) · [What it finds](#what-it-finds) · [Load](#load-and-scaling) · [Ask](#ask-with-the-plan-you-already-have) · [Reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md)

## Install

```bash
pipx install awsherlock
awsherlock
```

The second line opens the harness. Everything is included: the screen, the scanner, the agent
and the MCP server. It needs Python 3.11 or newer. Already installed? `pipx upgrade awsherlock`;
from v0.13 on the screen tells you when there is a new version, and `/update` installs it.

No AWS account at hand? Clone this repository and type these in the screen, or
[scan a local emulator](https://github.com/0gulcandogann/awsherlock/blob/main/docs/emulator.md):

```text
/open examples/demo-investigation-snapshot.json
/load examples/demo-load.json
/cicd examples/insecure-pipeline
```

## What you can do

| In the screen | As a command | Answers |
| --- | --- | --- |
| `/scan` | `awsherlock scan` | What is misconfigured? |
| `/leads` | `awsherlock leads` | Which findings belong together and come first? |
| `/paths` | `awsherlock paths` | Which identity could make itself an administrator, and how? |
| `/fix 3` | `awsherlock fix` | How do I correct it? AWS commands and Terraform, which it never runs |
| `/diff` | `awsherlock diff` | What changed since the scan before? |
| `/cicd` | `awsherlock cicd .` | Who can start a pipeline, and which AWS role does it enter? |
| `/load` | `awsherlock load` | What is growing, close to a limit or unable to scale? |
| `/cis` | `awsherlock cis` | Where do I stand on the CIS AWS Foundations Benchmark? 13 of its requirements |
| `/report` | `awsherlock scan --output html` | One offline HTML file to share |
| Just ask | `awsherlock agent "..."` | "Which role should I fix first, and why?" |

The screen fills a wide terminal and has a light and a dark theme: type `/theme`.

## What it finds

A scan lists the riskiest settings first. Type a number to see the evidence and the fix.

![Findings from the demo account, ordered by severity](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/screen-findings.png)

| Area | What it looks for |
| --- | --- |
| **Identity** | `AdministratorAccess`, wildcard policies, roles too many can assume, console users without MFA, old or unused keys |
| **Public exposure** | Public S3 buckets, open Lambda URLs, SSH, RDP and database ports open to the internet, public RDS instances and snapshots |
| **Pipelines** | Pull requests that run with your secrets, text that becomes a script command, stored AWS keys, unapproved builds, plaintext secrets |
| **Workloads** | EC2 instances that allow IMDSv1, broad roles on Lambda and builds, deprecated runtimes |
| **Data** | Missing encryption, versioning and recovery, KMS keys and secrets that never rotate or are shared too widely |
| **Detection** | Gaps in CloudTrail, GuardDuty and S3 access logs |
| **AI on AWS** | Bedrock agents without a guardrail, missing invocation logs, AI workloads with broad roles |

That is 48 checks across 13 AWS services, plus five for GitHub Actions. A plain scan runs 29 of
them in seven services; the rest are [opt-in](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#choose-services). Every
finding comes with its evidence, the risk, what to do, and what was not verified.

### What to fix first

One finding rarely answers that. `/leads` joins the ones that belong together:

```text
HIGH  Lambda URL and broad execution-role policy signals are related

      example-webhook-handler   its URL needs no sign-in                  AWSH-LAMBDA-001
                                its role has a broad AWS managed policy   AWSH-LAMBDA-002
      example-webhook-role      the role it runs as
```

## Load and scaling

`/load` compares two weeks of CloudWatch metrics. It finds requests that are refused, limits that
are close and busy resources that cannot scale, and says when the same resource is also a
security risk.

![A function that refuses requests and is also a security risk, from demo data](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/screen-load.png)

## Ask with the plan you already have

Scanning needs no AI. Questions do, and no model is called until you choose one. Type `/model` to see
the AI plans that are signed in on your computer, and choose one by its number.

| Your plan | In the screen | As a command |
| --- | --- | --- |
| ChatGPT, through Codex | `/model codex` | `awsherlock agent --provider codex` |
| Kiro | `/model kiro` | `awsherlock agent --provider kiro` |
| Claude, in Claude Code itself | `/claude` | `awsherlock claude` |
| Amazon Bedrock, billed by use | `/model bedrock` | `awsherlock agent` |
| Anthropic API, billed by use | `/model anthropic` | `awsherlock agent --provider anthropic` |

Kiro, Codex and other MCP clients can also use the tools from their own window with
`awsherlock mcp`. See [the setup](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#in-kiro-and-codex).

## Safe to point at production

- **It only reads.** There is no command that changes AWS, and the AI has no tool for it either.
- **It shows its gaps.** A missing permission is reported as "not checked", never as "fine".
- **AI cannot invent findings.** They come from fixed checks. When AWSherlock shows an answer, it
  lists cited check IDs that no scan reported. Claude Code and other MCP clients write their own
  answers, so it cannot do that there.
- **Nothing leaves without your choice.** Only when you ask a question do account IDs, ARNs,
  resource names and evidence go to the model you picked. Secret values are never collected.
- **It updates only when you say so.** Once a day the screen asks PyPI for the newest version
  number and sends nothing about you. `AWSHERLOCK_NO_UPDATE_CHECK=1` turns that off.
- **It does not overclaim.** Findings are configuration signals, not proof of an attack.

Found a vulnerability in AWSherlock itself? See the
[security policy](https://github.com/0gulcandogann/awsherlock/blob/main/SECURITY.md).

## In scripts and CI

```bash
awsherlock scan --profile production --output json --fail-on high
awsherlock cicd . --fail-on high
awsherlock load --profile production --fail-on high
```

Piped output never opens the screen.

## Permissions and testing

`SecurityAudit` covers most checks. `/load` also needs `cloudwatch:GetMetricStatistics`. The
[reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#checks-and-permissions) lists every permission.

The tests run on Linux, Windows and macOS. Scans also ran against a local AWS emulator and one small
live AWS account, where IAM, S3, EC2, Lambda and KMS had something to read. Questions were answered
through Codex. Kiro has not been tested yet, so please
[report](https://github.com/0gulcandogann/awsherlock/issues) anything that looks wrong.

---

[Reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md) · [Architecture](https://github.com/0gulcandogann/awsherlock/blob/main/docs/architecture.md) · [Write a check](https://github.com/0gulcandogann/awsherlock/blob/main/docs/writing-checks.md) · [Contribute](https://github.com/0gulcandogann/awsherlock/blob/main/docs/contributing.md) · [Changelog](https://github.com/0gulcandogann/awsherlock/blob/main/docs/changelog.md) · [Security policy](https://github.com/0gulcandogann/awsherlock/blob/main/SECURITY.md)

MIT licensed. AWSherlock is not affiliated with or endorsed by AWS.
