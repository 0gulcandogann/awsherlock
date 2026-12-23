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

## What it does

| In the screen | As a command | Answers |
| --- | --- | --- |
| `/scan` | `awsherlock scan` | What is misconfigured? 48 checks across 13 AWS services |
| `/leads` | `awsherlock leads` | Which findings belong together and come first? |
| `/cicd` | `awsherlock cicd .` | Who can start a pipeline, and which AWS role does it enter? |
| `/load` | `awsherlock load` | What is growing, close to a limit or unable to scale? |
| `/report` | `awsherlock scan --output html` | One offline HTML file to share |
| Just ask | `awsherlock agent "..."` | "Which role should I fix first, and why?" |

The parts work together. A function that is running out of capacity is marked when it also has
a public URL or a role with `AdministratorAccess`.

![The load page: a throttled function that is also a security risk, from demo data](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/harness-load.png)

## Try it without an AWS account

Clone the repository, run `awsherlock` in it and type:

```text
/open examples/demo-investigation-snapshot.json
/load examples/demo-load.json
/cicd examples/insecure-pipeline
```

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

## What it will not do

- **Change anything in AWS.** It only reads, with the credentials you already have.
- **Hide gaps.** When a permission is missing, the report says what was not checked.
- **Let a model invent findings.** Findings come from fixed checks. In AWSherlock's own answers,
  check IDs that no scan reported are listed. In Claude Code, or your own MCP client, they are not.
- **Send data without your choice.** When you ask a question, account IDs, ARNs, resource names
  and evidence go to the model you chose. Secret values are never collected.
- **Prove an attack.** Findings are configuration signals, and load forecasts are estimates.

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
answered one real question through Codex. The harness has not yet been run against a live AWS
account, and Kiro support was written from its documentation. Please
[report](https://github.com/0gulcandogann/awsherlock/issues) anything that looks wrong.

## More

[Reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md) · [Architecture](https://github.com/0gulcandogann/awsherlock/blob/main/docs/architecture.md) · [Write a check](https://github.com/0gulcandogann/awsherlock/blob/main/docs/writing-checks.md) · [Contribute](https://github.com/0gulcandogann/awsherlock/blob/main/docs/contributing.md) · [Changelog](https://github.com/0gulcandogann/awsherlock/blob/main/docs/changelog.md)

## License

MIT. See [LICENSE](https://github.com/0gulcandogann/awsherlock/blob/main/LICENSE). AWSherlock is
not affiliated with or endorsed by AWS.
