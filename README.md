![AWSherlock](https://raw.githubusercontent.com/0gulcandogann/awsherlock/51dbff99fed93c7c16f82a632547acb9b9afeab6/awsherlock.png)

# AWSherlock

**A read-only AWS security harness for your terminal.** Scan an account, see who can start your
pipelines, find the load that is about to hit a limit, and ask questions with the AI plan you
already pay for.

[![Release](https://img.shields.io/github/v/release/0gulcandogann/awsherlock?style=flat-square&color=7B0AD1)](https://github.com/0gulcandogann/awsherlock/releases)
[![PyPI](https://img.shields.io/pypi/v/awsherlock?style=flat-square&color=E0661B)](https://pypi.org/project/awsherlock/)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
[![License MIT](https://img.shields.io/badge/license-MIT-64748B?style=flat-square)](https://github.com/0gulcandogann/awsherlock/blob/main/LICENSE)

![The AWSherlock screen: the opening page and a list of findings from demo data](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/harness-screen.png)

## Install

```bash
pipx install awsherlock
awsherlock
```

That is the whole harness: the screen, the scanner, the agent and the MCP server. `pip install
awsherlock` in a virtual environment works too. It needs Python 3.11 or newer.

Coming from an older version? `pipx upgrade awsherlock`. Every command you use in scripts and
CI still works the same way.

## Security first

A single finding rarely tells you what to fix today. AWSherlock joins the ones that belong
together. This is from the demo data:

```text
HIGH  Lambda URL and broad execution-role policy signals are related

      example-webhook-handler   its URL needs no sign-in                  AWSH-LAMBDA-001
                                its role has a broad AWS managed policy   AWSH-LAMBDA-002
      example-webhook-role      the role it runs as
```

Each finding alone is a line in a list. Together they are the first thing to look at.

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
them in seven services; the rest are [opt-in](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#choose-services). Every finding comes with its
evidence, the risk, what to do, and what was not verified.

## The rest of the harness

| In the screen | As a command | Answers |
| --- | --- | --- |
| `/scan` | `awsherlock scan` | What is misconfigured? |
| `/leads` | `awsherlock leads` | Which findings belong together and come first? |
| `/cicd` | `awsherlock cicd .` | Who can start a pipeline, and which AWS role does it enter? |
| `/load` | `awsherlock load` | What is growing, close to a limit or unable to scale? |
| `/report` | `awsherlock scan --output html` | One offline HTML file to share |
| Just ask | `awsherlock agent "..."` | "Which role should I fix first, and why?" |

Load is measured with security in mind: a function that runs out of capacity is marked when it
is also a risk.

![The load page: a throttled function that is also a security risk, from demo data](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/harness-load.png)

## Try it without an AWS account

Clone the repository, run `awsherlock` in it and type:

```text
/open examples/demo-investigation-snapshot.json
/load examples/demo-load.json
/cicd examples/insecure-pipeline
```

To try real scans without an account, [use a local emulator](https://github.com/0gulcandogann/awsherlock/blob/main/docs/emulator.md).

## Ask with the plan you already have

Scanning needs no AI. Questions do, and no model is called until you choose one.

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

## Permissions

`SecurityAudit` covers most checks. `awsherlock load` also needs
`cloudwatch:GetMetricStatistics`. The exact list per service is in
[checks and permissions](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#checks-and-permissions).

## How far it is tested

The test suite runs on Linux, Windows and macOS with fake AWS answers and demo data. The agent
answered one real question through Codex, and scans ran against a local AWS emulator. The harness
has not yet been run against a live AWS account, and Kiro support was written from its documentation. Please
[report](https://github.com/0gulcandogann/awsherlock/issues) anything that looks wrong.

## More

[Reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md) · [Architecture](https://github.com/0gulcandogann/awsherlock/blob/main/docs/architecture.md) · [Write a check](https://github.com/0gulcandogann/awsherlock/blob/main/docs/writing-checks.md) · [Contribute](https://github.com/0gulcandogann/awsherlock/blob/main/docs/contributing.md) · [Changelog](https://github.com/0gulcandogann/awsherlock/blob/main/docs/changelog.md)

## License

MIT. See [LICENSE](https://github.com/0gulcandogann/awsherlock/blob/main/LICENSE). AWSherlock is
not affiliated with or endorsed by AWS.
