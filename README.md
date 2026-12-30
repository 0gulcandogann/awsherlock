![AWSherlock](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/hero.gif)

AWSherlock is a read-only security tool for AWS that you work with in the terminal. It reads your GitHub
workflows, your AWS account and two weeks of CloudWatch metrics, and shows where problems from
different places meet in the same role.

![In the demo account, a workflow that runs a pull request's code and a function with a public URL both run as example-webhook-role, which has AdministratorAccess. The function also refused 16,060 requests in 7 days.](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/chain.png)

This is the account of `awsherlock --demo`, and `/role example-webhook-role` shows it on one page. Its deploy workflow runs the code of any pull request and
enters `example-webhook-role`, which is an administrator. A Lambda function with a public URL runs as the
same role, and it has started to turn requests away. In a list of findings these are separate lines.
Together they say that the role is the first thing to fix.

## Try it, without an AWS account

```bash
uvx awsherlock --demo
```

This needs only [uv](https://docs.astral.sh/uv/getting-started/installation/) and installs nothing for good. To
keep it, use [pipx](https://pipx.pypa.io) with Python 3.11 or newer:

```bash
pipx install awsherlock
awsherlock --demo
```

![The demo account: /demo says where to begin and lists eight findings, /leads joins those that belong together, /role shows two ways from outside into an administrator role, and /fix 1 writes the commands that correct it](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/demo.gif)

The account is invented. Look around in it with these:

```text
/leads
/role example-webhook-role
/fix 1
/cicd
/load
```

Type the number of a line to open it. You get the evidence, the risk, and what AWSherlock could not check.
The [walkthrough](https://github.com/0gulcandogann/awsherlock/blob/main/docs/walkthrough.md) tells the whole
story in ten minutes. It costs nothing, because the demo reaches neither AWS nor a model.

## Scan your own account

AWSherlock uses the profiles of the AWS CLI, or roles of
[Cervus](https://github.com/0gulcandogann/cervus), a beta that keeps your keys encrypted. Give it a user or
role with the AWS managed policies `SecurityAudit` and `CloudWatchReadOnlyAccess`, open it, choose the
profile with `/profile` and type `/scan`. Above the findings it says where to begin. If a permission is missing, the result says that this part was
not checked.

| Type | To see |
| --- | --- |
| `/scan` | Findings in IAM, S3, EC2, Lambda, Secrets Manager, CloudTrail and KMS. [Fifteen more services](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#choose-services) on request |
| `/leads` | Findings on one function, server or build that are worse together with its role |
| `/role NAME` | Everything that meets in one role: who can enter, what it may do, what runs as it and how busy that is |
| `/evidence 1` | The evidence of a lead in a folder of its own, with a page to hand on |
| `/paths` | Users, roles and groups that could make themselves an administrator |
| `/cicd` | Who can start your GitHub workflows, and the AWS role each one enters |
| `/load` | Refused requests, limits that are close, and resources that cannot scale |
| `/fix 3` | Commands that correct finding 3 |
| `/accept 3 public on purpose` | The list without a finding you live with for now. It comes back after 90 days |
| `/goal findings as a table by team` | Your model working by itself until the result is what you asked for |
| `/diff` | What is new and what is gone since the last scan |
| `/history` | How long each finding has been there, what is gone and what came back |
| `/resume` | Go on with an earlier session, as with `awsherlock --resume`. Kept only after you say yes |
| `/cis` | 28 requirements of the CIS AWS Foundations Benchmark 5.0.0 |
| `/report` | Everything in one HTML file that works offline |

Everything happens on the screen. Only for CI, two commands write JSON or SARIF. They exit with 3 if there is a
finding of high severity or above, and with 1 if something could not be read:

```bash
awsherlock scan --profile production --fail-on high > findings.json
awsherlock cicd . --fail-on high > pipelines.json
awsherlock cicd . --output sarif > pipelines.sarif
```

## Fixes you run yourself

AWSherlock never changes anything in AWS. `/fix` writes the commands with the names of your account,
tells you what may break, and includes the way back:

```text
/fix 3

AdministratorAccess is directly attached
example-webhook-role   AWSH-IAM-001

Careful  Attach a narrow policy first. Whatever uses this identity loses every
         permission that only this policy gave.

Check    aws iam list-attached-role-policies --role-name example-webhook-role
Change   aws iam attach-role-policy --role-name example-webhook-role \
           --policy-arn YOUR-POLICY-ARN
         aws iam detach-role-policy --role-name example-webhook-role \
           --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
Undo     aws iam attach-role-policy --role-name example-webhook-role \
           --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

This one is shortened. `/copy` puts the commands on your clipboard.

## Questions, with a plan you already pay for

You can ask things like "which role should I fix first?" in the screen. That is optional, and everything
above works without AI. `/model` lists what is signed in on your computer: a ChatGPT plan through Codex,
Kiro, or your own access to Amazon Bedrock or the Anthropic API. With a Claude plan, a question opens
Claude Code, and its answer comes back to the screen when you leave it. Other MCP clients can [use them too](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#in-kiro-and-codex).

The model looks at the findings but does not make them; those come from fixed checks. If an answer in
the screen cites a check that no scan reported, AWSherlock tells you. In other MCP clients it cannot.

When you ask, account IDs, resource names and evidence go to the model you chose. Without a question
nothing about your account is sent to anyone but AWS. Secret values are never collected.

## What it costs

AWSherlock is free, and so are most of its requests to AWS. A scan of a small account sends about 65 and a
`/load` about 90. AWS bills only those to S3, KMS and Secrets Manager, and CloudWatch after a million a
month. With December 2026 prices that is less than a hundredth of a cent, and about one cent for a scan of
500 buckets, 500 secrets and 200 keys.

What a finding recommends can cost money, for example logs or a NAT gateway. `/fix` then says how much, with
AWS's price page. Questions to a model count against your plan, or are billed by your provider.

## When another tool is the better choice

AWSherlock has 83 checks for AWS and 5 for GitHub Actions. If you need wide coverage or a compliance
audit, use [Prowler](https://github.com/prowler-cloud/prowler), which listed 662 checks and 50 frameworks
for AWS in December 2026. AWSherlock is for the question after that: which of these belong together, and
where do I start?

It only looks at settings and metrics. It does not attack anything, and a finding does not prove that
somebody could get in.

## What has been tested

The test suite runs on Linux, Windows and macOS. All 22 services were read on a live account, and what was
in use there agreed with the AWS CLI: IAM, S3, EC2, Lambda, KMS and API Gateway. The others, such as RDS,
DynamoDB, ECS and SQS, answered with empty lists there. Their checks are tested with an
[AWS emulator](https://github.com/0gulcandogann/awsherlock/blob/main/docs/emulator.md) or scripted answers.

`/accept` and `/history` were tried on the same live account. Accepted findings stayed out of the list after a
new scan, and the report and `/cis` still had them. Nothing was corrected there, so `/history` saw findings
disappear and come back in tests only. It has no leads either, so `/evidence` was tried on the emulator and the
demo data. The commands of `/fix` ran on the emulator only. Codex answered real questions about the demo data
and met a `/goal` there in one round; going on for more rounds was tried with stand-ins. Claude Code answered
one real question. Kiro is untested.

The checks of trust policies and of variables read 27 roles and 18 functions of the live account and agreed with
the AWS CLI. None had such a mistake there, so what they find was seen on the emulator only. `/role` showed the roles of
that account; none of them has strong rights.

If you use one of those services, a scan of yours is worth more than another test of ours. Is a result
wrong or missing? [Tell us](https://github.com/0gulcandogann/awsherlock/issues/new?template=wrong-result.yml),
it takes a minute.

## More

[Walkthrough](https://github.com/0gulcandogann/awsherlock/blob/main/docs/walkthrough.md) ·
[Reference](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md) ·
[All permissions](https://github.com/0gulcandogann/awsherlock/blob/main/docs/reference.md#checks-and-permissions) ·
[Architecture](https://github.com/0gulcandogann/awsherlock/blob/main/docs/architecture.md) ·
[Write a check](https://github.com/0gulcandogann/awsherlock/blob/main/docs/writing-checks.md) ·
[Contribute](https://github.com/0gulcandogann/awsherlock/blob/main/docs/contributing.md) ·
[Changelog](https://github.com/0gulcandogann/awsherlock/blob/main/docs/changelog.md) ·
[Report a vulnerability](https://github.com/0gulcandogann/awsherlock/blob/main/SECURITY.md)

The screen asks PyPI for the newest version number, at most every four hours. `AWSHERLOCK_NO_UPDATE_CHECK=1` turns that
off. To update, type `/update` or run `pipx upgrade awsherlock`.

MIT licensed. Not affiliated with or endorsed by AWS.
