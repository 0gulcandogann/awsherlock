# AWSherlock reference

Everything about the screen, the checks and the permissions. For a short introduction, start with the
[README](../README.md).

[Installation](#installation) · [First scan](#first-scan) · [Screen](#the-screen) · [Pipelines](#check-your-pipelines) · [Load](#measure-load-and-scaling) · [Questions](#ask-questions) · [In CI](#in-ci) · [Reports](#reports) · [Checks and permissions](#checks-and-permissions) · [Troubleshooting](#troubleshooting)

## Installation

Install Python 3.11 or newer. AWSherlock installs into an isolated environment so it can run from any directory without activating a virtual environment. Git is needed only for repository installation or the built-in GitHub updater.

### PyPI installation

[AWSherlock is available on PyPI](https://pypi.org/project/awsherlock/). With pipx installed, run:

```bash
pipx install awsherlock
awsherlock --version
awsherlock --help
```

Alternatively, install with pip in an activated virtual environment:

```bash
python -m pip install awsherlock
```

Git is not required for an index installation. Upgrade an index-based pipx installation with `pipx upgrade awsherlock`; use `python -m pip install --upgrade awsherlock` in a virtual environment. Or let AWSherlock do it: `/update` in the screen or `awsherlock --update`. See [updates](#update-or-remove).

Maintainers: see the [publishing guide](https://github.com/0gulcandogann/awsherlock/blob/main/docs/publishing.md) for package validation and GitHub Release steps.
Contributors: see [Contributing](contributing.md) and
[Writing a security check](writing-checks.md).

### Optional Kiro contributor aids

Kiro users can load `.kiro/steering/check-authoring.md` when changing checks,
copy the [new-check specification template](check-spec-template.md), and
select the read-only `awsherlock-security-reviewer` agent for a security review.
The IDE hook runs focused local tests after a rule or collector file save. In
Kiro CLI, run `python .kiro/scripts/check_rule_tests.py --path src/awsherlock/rules/rds.py`
explicitly for a changed file. The script runs the matching public regression
module when available and otherwise reports that only the synthetic scanner
smoke ran; the smoke alone is not validation of the changed rule. It does not
contact or modify AWS. The
steering complements the public contributor guides; maintainer-only planning
files are not part of
the published repository.

Kiro's `PostFileSave` event is currently IDE-only; CLI users run the focused
script manually. For a larger new check, use Kiro's requirements/design/tasks
Spec flow as a local planning aid, then follow the approved project scope.
See Kiro's [specs](https://kiro.dev/docs/specs/), [steering](https://kiro.dev/docs/steering/),
[hooks](https://kiro.dev/docs/hooks/) and
[custom agents](https://kiro.dev/docs/cli/custom-agents/creating/) documentation.

### Scanner CI

Pull requests and pushes to `main` run the separate scanner CI workflow. It
builds a wheel/source archive, installs the wheel in a fresh Python environment
on Linux, Windows and macOS, then runs the public non-browser regression suite,
synthetic EC2 secure/insecure/denied checks and installed offline CLI/JSON/HTML
smoke. A dedicated Linux/Python 3.13 job runs all browser-marked tests, including
the Investigation Graph, using Chrome. The checks use no AWS credentials or
real AWS calls. Tag-triggered package publishing remains a separate workflow.

### Windows

Open PowerShell:

```powershell
# Clone the repository
git clone https://github.com/0gulcandogann/awsherlock.git
cd awsherlock

# Install the command in an isolated environment
py -m pip install --user pipx
py -m pipx ensurepath
py -m pipx install .
```

Close and reopen your terminal, then check the installed command:

```powershell
awsherlock --version
awsherlock --help
```

Installation is per user and does not need administrator access. Running `awsherlock` without arguments also displays help and does not contact AWS.

### Linux and macOS

```bash
# Clone and install without sudo
git clone https://github.com/0gulcandogann/awsherlock.git
cd awsherlock
./install.sh
awsherlock --version
```

The installer creates a Python environment in `~/.local/share/awsherlock/venv` and links the command into `~/.local/bin`. It does not need sudo or change your system Python.

If the command is not found, add the bin directory to PATH:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Add that line to your shell configuration, such as `~/.bashrc` or `~/.zshrc`, to keep it for future terminals. The installer prints the PATH command for your chosen location. Set `PYTHON` to select a Python executable, or `AWSHERLOCK_INSTALL_ROOT` and `AWSHERLOCK_BIN_DIR` to choose other user-owned directories.

On systems that package Python's virtual-environment support separately, install it before running the script. For example, Debian and Ubuntu provide `python3-venv`.

## First scan

```bash
awsherlock
```

The screen opens. Choose a profile with `/profile` and type `/scan`.

AWSherlock uses the credentials of the AWS CLI and SDK: named profiles, environment variables, roles of
instances and containers, and IAM Identity Center. If you use Identity Center, sign in first with
`aws sso login --profile production`. Profiles that sign in with `aws login --profile production` work the
same way.

#### With Cervus

[Cervus](https://github.com/0gulcandogann/cervus) keeps access keys encrypted on your computer and hands out short-lived
credentials for a role. It is a beta by the author of AWSherlock and has no independent review yet. It runs on Linux, also
in WSL. There are builds for macOS that nobody has tried so far, and none for Windows. AWSherlock does not install it.

Without any sign-in `/scan` asks which way you want. With Cervus installed you choose a role by its number, or type
`/profile cervus:audit`. The choice is kept for the next start, unless `AWS_PROFILE` names another profile.

- **No secret passes through AWSherlock.** Cervus gets the terminal to ask for its passphrase or a yes, and it makes MFA
  codes itself. The AWS SDK then asks Cervus for credentials through the AWS profile `cervus`.
- **Your shell keeps its role.** AWSherlock opens a Cervus session of its own, which ends with the program.
- If the AWS profile `cervus` also has access keys, these would win, so AWSherlock stops and says so.
- A scan needs a role that only reads. If the one you chose has strong rights, the page says that after the scan.
- In CI there is no Cervus. Use a role of the runner.

The region comes from the profile or `AWS_DEFAULT_REGION`. `/region eu-west-1,us-east-1` chooses others. IAM
is global, and S3 buckets are read in their own regions. Other regions are not looked at.

Your identity needs permission to read, see [checks and permissions](#checks-and-permissions). AWSherlock
creates no roles and attaches no policies.

### Choose services

`/scan` reads the seven default services: `iam`, `s3`, `ec2`, `lambda`, `secretsmanager`, `cloudtrail` and
`kms`, and says which ones it did not read. `/scan all` reads all 26. Name some to read only those:
`/scan iam,ecs,sqs`. The menu lists them, and [More services](services.md) describes the newer ones. In CI it is `scan --services all`.

## Reading the results

Findings come in order of severity. A number opens one, with its evidence, the risk and what to do.
`/coverage` says what could not be checked, why, and which permission is missing.

Severity describes the reported configuration risk. Coverage tells you whether the scanner had enough information to evaluate the selected checks. Read both before drawing a conclusion from the results.

| Coverage | Meaning |
| --- | --- |
| `COMPLETE` | Applicable checks on known resources were evaluated. This is not a statement that the account is secure. |
| `PARTIAL` | Some checks ran, but other checks lacked facts or permissions. |
| `ACCESS_DENIED` | Permission denial prevented evaluation for this entry. |
| `ERROR` | Collection or evaluation failed. |
| `NOT_SCANNED` | Required facts were unavailable, or an organization account was not active. |

A failed resource listing can hide resources the scanner never learned about. The count of checks not scanned covers known resources only.

[In CI](#in-ci) the result is an exit code too:

| Exit code | Meaning |
| --- | --- |
| `0` | Evaluation completed. Findings may still exist. |
| `1` | Something could not be read, or an error occurred. |
| `2` | The command or its arguments were invalid. |
| `3` | A requested `--fail-on` threshold was met with complete coverage. |

> [!IMPORTANT]
> Exit code `0` does not mean there are no security findings. If a scan is partial, AWSherlock still writes the available report before returning `1`.

## The screen

`awsherlock` opens the place where everything happens: scans, findings, corrections and questions.

```bash
awsherlock
```

![The AWSherlock screen with a list of findings from demo data](https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/docs/assets/screen-findings.png)

`awsherlock --demo` begins in an invented account. `/leads`, `/role`, `/cicd`, `/load` and `/fix 3` work there without a path,
AWS is not asked, and nothing of it is kept unless you ask a model about it. `/scan` leaves it for your own account.

**Start here** stands above the findings of a scan. It names one thing in one sentence: something critical if there is
any, else the first lead, else the worst finding. What you accepted is left out. The sentence says what was read
and not that somebody can get in. `/fix` without a number then stands for it.

The first command turns the opening page into a conversation. After a minute without a key or the mouse the
particles stand still, which spares the processor. Set `TEXTUAL_ANIMATIONS=none` to
keep the particles still. On a wide terminal a column beside
it shows the account, the model and what is known so far.

| Type | To |
| --- | --- |
| `/demo` | Look around in an example account, without AWS and without cost |
| `/scan`, `/scan all`, `/scan iam,lambda` | Scan the seven default services, all 26, or those you name, read-only. Without a region it asks for one |
| `/findings`, `/findings high s3` | List findings, most severe first. Each word is a severity, a service, a region, `global`, a check, or a part of a resource name. What the internet may reach comes first within a severity, and more than five findings of one check share a row: type its number to see them |
| `/leads` | List related findings worth reviewing together, such as a public function whose role can do nearly everything or could make itself administrator |
| `/evidence 1`, or `/evidence` for the open lead | [Save its evidence](#hand-a-lead-on) in a new folder |
| `/cis` | Findings by the CIS AWS Foundations Benchmark 5.0.0 |
| `/role`, or `/role NAME` | Who can enter a role, what it may do, what runs as it and how busy that is |
| `/paths` | How an IAM identity could make itself an administrator |
| `/fix 3`, or `/fix` for the open finding | Commands and Terraform that correct it. AWSherlock runs none of them. After `/leads` the number stands for all findings of that lead |
| `/copy` | Put the commands of the open fix on the clipboard, each on one line |
| `/fix all` | Save the fixes for every finding as Markdown, without the accepted ones |
| `/accept 3 why`, `/accept 3 30d why` | [Live with a finding for now](#live-with-a-finding-for-now) |
| `/accept`, `/accept undo 1` | List what you accepted, or take it back |
| `/diff`, or `/diff before.json` | What changed since the scan before, or since a saved one |
| `/history` | [Since when each finding has been there](#see-how-long-findings-have-been-there), and what is gone |
| `/save`, or `/save before.json` | Save this scan for `/open` and `/diff` |
| A number | Open that item from the last list |
| `/coverage`, or `/coverage s3` | See what could not be checked, why, and what to do, such as the IAM action to allow |
| `/load`, `/load all`, `/load load.json` | What is growing, near a limit or unable to scale. Without `all` it stops at 200 resources of a kind in a region, and says so |
| `/cicd`, or `/cicd path/to/repo` | Check GitHub Actions files |
| `/report`, or `/report name.html` | Save the HTML report. Existing files are never replaced. |
| `/open facts.json` | Read a saved snapshot, without AWS |
| `/profile`, `/profile production` | List or change AWS profiles and roles of Cervus |
| `/region eu-west-1,us-east-1` | Change regions |
| `/model` | See which AI plans on this computer are ready, with their models; a number chooses |
| `/model codex`, `claude`, `kiro`, `bedrock`, `anthropic` or `none` | Choose directly. Add a model name for another model. The choice is kept in `~/.awsherlock/screen.json` |
| `/claude` | Open your Claude Code with these scans, then come back |
| `/goal what you want` | [Let the model work until it is done](#let-the-model-work-towards-a-goal). `/goal` shows how it stands, `/goal pause`, `resume` and `clear` hold it, go on and end it |
| `/theme auto`, `/theme dark` or `/theme light` | Match your terminal, which is the default, or choose. `/theme` alone switches. The choice is kept in `~/.awsherlock/screen.json` |
| `/theme #1E1E1E` | Name the background of a terminal that does not tell it. Kept in the same file |
| `/update` | Install the newest version and leave |
| `/resume`, `/new` | Go on with an earlier session, or start an empty one |
| `/keep on` or `/keep off` | Whether sessions stay on this computer |
| `/help`, `/help all` | The six commands for every day, or all of them in groups with the keys |
| `/clear`, `/exit` | Empty the page, or leave |

Type `/` to see the commands, the ones for every day first. Any part of a name finds one, and so does a word about what it does,
such as `/administrator`. After a command the menu offers what it can take: services, regions,
profiles, files, findings and models.

| Key | Does |
| --- | --- |
| Tab | Complete the first or the marked entry |
| Arrow keys | Move in the menu; without a menu, bring back lines you typed before |
| Enter | Send the line. While something runs, the line waits for its turn |
| Esc | Close the menu, or stop what is running |
| Page Up, Page Down | Scroll |
| Ctrl+C | Copy the marked text, else clear the line, else stop, and pressed twice leave |

A stopped scan sends nothing more to AWS after the requests that are already on their way, and none
of it is kept. A question to Codex, Kiro or the Anthropic API ends at once, also in the middle
of an answer. With Bedrock the request that is on its way is still answered and billed, but no further
one is sent. Lines that
waited are not sent after a step that stopped or failed.

The last 300 lines you typed are kept in `~/.awsherlock/history.jsonl` on your computer, questions
included. `AWSHERLOCK_NO_HISTORY=1` turns that off.

After your first scan AWSherlock asks once whether it may keep your sessions on this computer. After a
`yes`, or `/keep on`, the last 20 stay in `~/.awsherlock/sessions`: scans, questions and answers, with
account IDs, resource names and policies, without secrets. Each scan also leaves a short note for
[`/history`](#see-how-long-findings-have-been-there). Only you can read the files, and `/keep off`
deletes all of them.

```bash
awsherlock --resume    # choose an earlier session
awsherlock --continue  # go on with the last one
```

`/resume` does the same on the page. The scans, the conversation and the model come back, and the model
knows the last answers. Type `/scan` and then `/diff` to see what changed since. `/new` starts an empty
session. Files opened with `/open` are kept once you ask something about them.

**It works without a model.** Scans, findings, leads and reports need only AWS access. Any
other text is a question, which needs a model you choose
with `/model`. No model is called before that. A ChatGPT, Kiro or Claude plan works; Bedrock and the
Anthropic API bill each question.

The screen needs a terminal. For scripts there are [two commands](#in-ci).

### Let the model work towards a goal

A question gets one answer. With a goal the model goes on by itself, as in Claude Code and Codex, until it
has what you asked for. The goal also decides what the result looks like:

```text
/goal findings as a table by service, with what each correction costs
/goal every public resource, with its role and the command that closes it
```

- **It needs a model** (`/model`), and each round costs as much as a question. After five rounds it waits
  for you, and `/goal resume` gives it five more.
- **It ends** when the model says that the goal is met or impossible. The model that does the work also
  decides this, so read the result. AWSherlock checks one thing itself: an answer that names a finding no scan has
  is not accepted as done.
- **Esc or `/goal pause` holds it**, and so does an error, such as a used-up plan. What you type meanwhile goes
  first.
- **It reads, like every question.** A goal that needs a change in AWS ends with commands for you.
- One goal at a time: a new one replaces it. `/new`, `/open` and another profile or region end it. In a kept
  session it waits for `/goal resume`.
- With Claude Code, which opens in the terminal, each round waits for you.

For one table a question is enough: `Which roles are too powerful? As a table with who uses them.`

### Compare with the CIS benchmark

`/cis` arranges findings by 28 requirements of the CIS AWS Foundations Benchmark 5.0.0. The numbers follow
[AWS's table](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html).

| Result | Means |
| --- | --- |
| FAIL | At least one finding |
| PASS | The service was read completely and nothing was found |
| UNKNOWN | Not scanned, only partly read, or our check answers only a part of the requirement |

For all of them, type `/scan iam,s3,ec2,cloudtrail,config,kms,rds,efs,accessanalyzer`. The benchmark has more requirements, and this is
not a certification.

### Look at one role

A role is where problems from different places meet. `/role` lists the roles, first those where a way from outside
leads to strong rights. `/role example-webhook-role`, or a part of a name, opens one:

| Part | Where it comes from |
| --- | --- |
| Who can enter | The trust policy, and the workflow files of `/cicd` that name the role |
| What runs as it | Functions, instances, ECS services, builds, pipelines and agents of the scan, and which agent or gateway calls a function |
| What it may do | All its policies together, and the ways of `/paths` |
| How busy | The measured load of `/load` for what runs as it |
| Findings | Those of the role, its policies and what runs as it. `/fix 1` corrects the first |
| In Cervus on this computer | How you enter it with [Cervus](#with-cervus), if you use that |

A red dot marks a way that begins outside: a web address without a sign-in, a public address, a build or workflow that
a pull request can start, or a trust policy that lets everybody in. The first sentence says where to begin. When strong
rights have several ways in, narrowing the rights helps for all of them.

What was not looked at yet is listed with the command for it. `/scan iam,lambda,ec2,ecs,codebuild`, `/cicd` and
`/load` give the whole picture. **It is read and not tried:** security groups, networks, conditions and approvals may
still stop somebody, and organization policies are not read.

### Find ways to become administrator

`/paths` reads the IAM policies of the scan and names every user, role and group
that could make itself an administrator, with the actions that allow it and how to close the way:

- attaching or writing a policy for itself, or rewriting a policy that is attached to it
- a new key, password or group membership of an administrator, or the trust policy of an
  administrator role
- passing an administrator role on to a service that the role trusts: Lambda, EC2, ECS, Batch, App Runner,
  CloudFormation, CodeBuild, Glue, SageMaker, Step Functions, EventBridge Scheduler, Systems Manager or Bedrock AgentCore
- changing the code or the layers of a function, the commands of a build or the start script of an instance, or getting a
  shell on an instance or in a container, where such a role is in use
- taking away its own permission boundary
- entering an administrator role, or a role from which one of these ways goes on, over as many roles as it takes

Scan `iam`, `lambda`, `ec2`, `ecs` and `codebuild` for all of them.

**It reads, it does not try.** Allows with a condition do not count, and any matching deny closes a way.
A permission boundary counts as a limit. When its policy is not in the scan, the page says so and the way is shown as if
there were none. A trust policy counts where a role is entered or passed on: a condition in it, such as MFA, closes an
entrance. Organization policies are not read, so a way can still be closed. A role that is passed on to several services
is one way, because one correction closes all. Members of a group are not known.

### Correct findings

`/fix 3` writes what to check first, the AWS CLI commands, a way back and Terraform. `/copy` puts the
commands on the clipboard, and `/fix all` saves the fixes of every finding as Markdown. AWSherlock runs none
of it.

- Words in capitals, such as `YOUR-RANGE`, are yours to fill in.
- Where a person has to decide, for example how to narrow a policy, it lists steps instead.
- A resource name with characters that a shell could act on gets no command.
- The commands were run with the AWS CLI against a local emulator, not against a live account.

### Hand a lead on

`/evidence 1` after `/leads` puts what supports that lead into a new folder, for a colleague or an auditor:

| File | What it is |
| --- | --- |
| `evidence.html` | A page that works offline: what the scan saw, what it does not show, what to check next, and where it comes from |
| `evidence.json` | The same for programs, see its [format](investigation-evidence-pack.md) |
| `corrections.md` | The commands of `/fix` for these findings |

Only this lead is in the folder: no other finding, no policy documents, no tags and no secrets. **Account IDs, ARNs and
names are in there**, so look through it before you share it. A folder that exists is never changed.

### See how long findings have been there

`/history` lists the open findings of the account with the day they were first seen, then those that are gone:

```text
AdministratorAccess is directly attached
example-batch-role  AWSH-IAM-001
2026-12-17, 8 days, came back  ⠶⠶⠶⠤⠶⠶⠶
```

Each sign at the end is one scan, the newest at the right: `⠶` found, `⠤` not found, `⠄` not checked. The page of a
finding says since when it has been there, too.

- **It knows only what scans saw.** "At least 41 days" means that the first scan already had the finding. Without "at
  least", an earlier scan had looked and not found it.
- **Gone means looked for and not found.** A scan of other services or regions, a service that was read only
  partly, or a check that came with a newer version does not make a finding gone.
- **Gone is not a proof of a correction.** Somebody may have deleted the resource.
- **It needs `/keep on`.** Each scan of AWS then leaves a note in `~/.awsherlock/timeline`: time, region, services, and
  the check, severity and resource name of each finding, without evidence. The last 300 stay for each account, one for
  each region of a scan. Scans of sessions you kept before are noted the first time you type `/history`. Files you
  open with `/open` are not. `/keep off` deletes everything.

### Live with a finding for now

Some findings are meant to be that way, such as the bucket of a public website. `/accept` takes them out of
the list, with a reason and a last day:

```text
/accept 3 public on purpose       for 90 days
/accept 3 30d waiting for the new role
/accept                           what you accepted, why and until when
/accept undo 1                    take the first one of that list back
```

- **It hides nothing but the line in `/findings`, its count and `/fix all`.** Leads, `/cis`, `/paths` and
  `/diff` still have the finding, and `/report` shows it with your reason.
- **It covers one check on one resource,** in the same account and region. A second problem that the same check
  finds on that resource is covered too.
- **It ends by itself.** After the last day (UTC, at most 365 days) the finding is in the list again.
- **A model is told** the reason and the last day, so it can put the finding after the others.
- The scans of CI do not know it: `awsherlock scan --fail-on high` counts every finding.

The entries are in `~/.awsherlock/accepted.json` with the account ID, the resource, your reason and the name you
are signed in with on this computer. The name and the reason are also in the reports you save. Only you can
read the file. `/keep off` does not delete it.
If it cannot be read, every finding is listed, and the page says so.


## Check your pipelines

A delivery pipeline is a way into an AWS account that needs no AWS password. `/cicd` shows
who can start your pipelines and which AWS roles they enter.

```text
/cicd                      workflow files of this folder
/cicd path/to/repo         or of another repository
/scan iam,codebuild,codepipeline, then /cicd again: and what the roles behind them can do
```

It reads `.github/workflows` in a local folder and needs no AWS account, GitHub token or network. After a
scan it also says what each role can do.

| Check | Finding | Severity |
| --- | --- | --- |
| AWSH-GHA-001 | Workflow signs in to AWS with long-lived access keys | HIGH |
| AWSH-GHA-002 | Workflow runs a pull request's code with its own secrets | HIGH |
| AWSH-GHA-003 | Text from outside, such as a title or branch name, goes straight into a script | HIGH, or MEDIUM when the trigger does not give outsiders the workflow's secrets |
| AWSH-GHA-004 | Third-party action is not pinned to a commit | MEDIUM |
| AWSH-GHA-005 | Workflow token has `write-all` permission | MEDIUM |

- **SARIF:** `awsherlock cicd . --output sarif` names the file and line of each finding, so GitHub code scanning can
  show it in the pull request. Run it in the root of the repository.
- **What stays unknown:** branch protection, environment approvals, repository visibility
  and job conditions. They are not evaluated, so a finding is a reason to look.
- A role is linked only when the workflow names its exact ARN. An ARN kept in a GitHub
  secret or variable is reported as unknown.
- **With a model:** a question can use the workflow findings of the folder you opened with `/cicd`. For an MCP
  client, add `--workflows .` to `awsherlock mcp`.
- **In CI:** `awsherlock cicd . --fail-on high`, see [below](#in-ci).

## Measure load and scaling

`/load` reads the last 14 days of CloudWatch metrics for Lambda, DynamoDB, RDS, EC2 Auto Scaling and
CodeBuild. It finds growing load, limits that are close and busy resources that cannot scale by
themselves. After a scan it marks resources that are also a risk.

| Check | Finds | Severity |
| --- | --- | --- |
| AWSH-LOAD-001 | Requests refused in the last 7 days | HIGH, or MEDIUM below 1% of calls |
| AWSH-LOAD-002 | Peak at 80% of a limit or more | HIGH from 95%, or if the limit is less than 8 days away; else MEDIUM. CPU stays MEDIUM |
| AWSH-LOAD-003 | A clear trend that reaches the limit within 30 days | HIGH within 7 days, else MEDIUM |
| AWSH-LOAD-004 | A busy resource without automatic scaling | MEDIUM |
| AWSH-LOAD-005 | Load up by half or more in a week | LOW |
| AWSH-LOAD-006 | A function that runs almost as long as its timeout | MEDIUM |
| AWSH-LOAD-007 | Builds that wait a minute or more | LOW |

- **A forecast is an estimate:** a straight line through 14 daily peaks. It is shown only for a
  clear trend with at least 10 days of data.
- **Cost:** it uses `GetMetricStatistics`, not `GetMetricData`, which AWS always charges for.
  Requests count toward CloudWatch's free million a month, and the report prints how many it
  made. See [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/).
- **Permission:** `cloudwatch:GetMetricStatistics` is not in `SecurityAudit`. Add
  `CloudWatchReadOnlyAccess` or that one action. A missing permission is shown as a gap.
- **Not evaluated:** causes, cost, short spikes, other quotas, DynamoDB indexes, scheduled
  scaling, ECS and EKS.

## Ask questions

Type a question on the screen in plain language. The model chooses which read-only scans to run, reads the
evidence and cites the check IDs behind its answer. `/model` chooses who answers:

| You use | Choose | You also need |
| --- | --- | --- |
| ChatGPT plan | `/model codex` | Codex, signed in |
| Kiro plan | `/model kiro` | Kiro CLI, signed in |
| Claude plan | `/model claude` | Claude Code, signed in |
| Amazon Bedrock | `/model bedrock` | AWS access to the model |
| Anthropic API | `/model anthropic` | An API sign-in or key |
| Kiro, Codex or another MCP client | `awsherlock mcp`, started by the client | The client |

> [!IMPORTANT]
> **Findings leave the scanner.** Account IDs, ARNs, resource names and finding evidence
> are sent to the model you choose. Secret values are never collected. Everything else works without a
> model.

> [!NOTE]
> **Lightly tested.** Codex answered real questions about demo data. The other ways were tried with scripted
> answers. Please report surprising ones.

### With a subscription you already have

No API key and no second bill. AWSherlock starts the official program you are signed in to,
and the question counts toward your plan's usage limits.

`/model` asks Codex, Claude Code and Kiro whether they are signed in
and lists what is ready; that sends no question and shows no name or email address. Type a number to
choose. If you ask a question first, it is sent after you choose.

- **ChatGPT:** install [Codex](https://developers.openai.com/codex/cli) and run `codex login`.
  If Codex is signed in with an API key instead, AWSherlock says that use is billed.
- **Kiro:** install [Kiro CLI](https://kiro.dev/docs/cli/), 3.3 or later, and sign in.
- **Claude:** choose Claude Code in `/model` and type `yes`. From then on every question opens your own
  Claude Code, which reads the question and saves its answer through AWSherlock's tools. Type `/exit`
  there, and the answer is on AWSherlock's page with its citations checked. It opens a window and does not
  run in the background, because Anthropic does not clearly allow other products to use a Claude plan that
  way. `/claude` opens it without a question; those answers are not checked.
- AWSherlock never reads or stores your sign-in. Codex runs without your own Codex settings
  and with its shell, file, browser and web tools off; Kiro sees only AWSherlock's tools.
- **Lightly tested:** a few real questions through Codex on a ChatGPT plan, with demo data, and one
  through Claude Code. Kiro was written from its documentation only.

### With your own API access

**Amazon Bedrock** uses your AWS credentials. You need access to the model and the `bedrock:InvokeModel`
permission. `AWS_BEARER_TOKEN_BEDROCK`, if set, is used instead of a profile.

**Anthropic API:** run `ant auth login`, or set `ANTHROPIC_API_KEY`. The `ant` CLI is described in the
[Claude documentation](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart).
AWSherlock never switches to it on its own because it finds a key.

Your provider bills each question. `/model bedrock MODEL-ID` names another model. The defaults are Claude Opus
5.5 on Bedrock and Claude Opus 5.6 on the Anthropic API. Opus 5.6 needs 30-day data retention, which you must
turn on for a Bedrock account first.

- **Checks on the answer:** AWSherlock itself lists cited check IDs that no scan reported, and says what a
  scan could not check. The explanation is still written by a model, so review it before you act.
- **Limits:** 15 model turns, 3 scans and 200,000 tokens per question. Codex and Kiro stop after 15 minutes.

### In Kiro and Codex

Register AWSherlock once. The client starts it when needed.

**Kiro** (IDE and CLI): add this to `~/.kiro/settings/mcp.json`, or to
`.kiro/settings/mcp.json` for one workspace.

```json
{
  "mcpServers": {
    "awsherlock": {
      "command": "awsherlock",
      "args": ["mcp", "--profile", "production", "--regions", "eu-west-1"]
    }
  }
}
```

**Codex:** add this to `~/.codex/config.toml`. The longer tool timeout matters because Codex
stops a tool after 60 seconds by default, and a scan can take longer.

```toml
[mcp_servers.awsherlock]
command = "awsherlock"
args = ["mcp", "--profile", "production", "--regions", "eu-west-1"]
tool_timeout_sec = 600
```

Then ask, for example, "Use awsherlock to find which role I should fix first."

- `awsherlock mcp` accepts `--profile`, `--regions`, `--snapshot` and `--expect-account`.
- If your AWS sign-in has expired, the first scan says so. Sign in and ask again; the client
  does not need a restart.
- Your client's model writes the answer. AWSherlock cannot check its citations there, and
  coverage gaps appear in the tool results rather than under the answer. The screen has those checks.

### What a model can and cannot do

It can read. It has no tool to change AWS, run commands or write files, and it cannot leave
the regions you allow. It cannot prove that something is reachable or exploitable: findings
are configuration indicators, as everywhere else.

## In CI

Two commands write JSON for other programs. A person who types them in a terminal is sent to the screen.

```bash
awsherlock scan --profile production --fail-on high > findings.json
awsherlock scan --regions eu-central-1,us-east-1 --output sarif --report-file findings.sarif
awsherlock cicd . --fail-on high > pipelines.json
```

`awsherlock scan --help` and `awsherlock cicd --help` list every option. The most useful ones of `scan`:

| Option | Does |
| --- | --- |
| `--profile`, `--role`, `--external-id` | Choose the identity. `--role` is assumed first |
| `--region` or `--regions` | One region, or several one after the other |
| `--expect-account 123456789012` | Stop before anything is read if this is another account |
| `--services`, `--checks`, `--resources` | Narrow the scan. Checks and resources change what is judged, not what is read, and what is left out stays visible as not checked |
| `--output json` or `sarif` | The format, JSON without it |
| `--report-file`, `--save-snapshot` | Write to new files. Existing files are never replaced. `/open` shows a saved scan on the screen; with `--regions` it is a folder with one file per scope |
| `--fail-on high` or `critical` | Exit with 3 when there is such a finding. `cicd` takes `high` or `medium` |
| `--timeout`, `--max-workers` | Seconds for each request, and services read at the same time (not requests per second) |

`awsherlock scan facts.json` judges a saved scan again without asking AWS.

An exit code of 1 comes before 3: when something could not be read, a missing finding means nothing. See the
[exit codes](#reading-the-results) and the [versions of the JSON](output-contracts.md).

In SARIF every finding becomes a result with its check ID and a logical AWS resource location. AWS resources
are no source files, so there is no file and line, except in the findings of `cicd`. `properties.coverage` keeps what was not checked. This is a
conversion, not an integration with GitHub code scanning.

### Commands of earlier versions

Up to v0.20 most pages of the screen were commands too. They are gone, and typing one says where it is now:

| Before | Now |
| --- | --- |
| `scan`, `leads`, `paths`, `cis`, `fix`, `diff`, `coverage`, `load`, `claude` | The same word with a slash, on the screen |
| `snapshot`, `profiles`, `whoami`, `guide` | `/save`, `/profile`, `/profile`, `/scan` |
| `agent` | A question on the screen |
| `--suppressions-file` | `/accept`. Not possible in CI |
| `history` | `/history`, from the scans you let AWSherlock keep instead of files |
| `investigate` | `/leads`, then a number, or `/evidence` for the files |
| `scan organization`, `--identity-governance`, `identities` | Not possible in this version. They are planned for the screen |

`scan` and `cicd` in scripts keep working. Without `--output` they now write JSON.

## Reports

`/report`, or `/report production.html`, saves everything as one HTML file: an overview, leads, resources and
their relationships, findings with evidence and corrections, and what was not checked. It needs no server and
no connection, and all findings are readable without JavaScript. Existing files are never replaced.

A report contains account IDs, resource names and policies. Treat it as internal and clean it before you share
it.

## Scan another account

A profile with `role_arn` and `source_profile` in `~/.aws/config` assumes a role in another account, and
`/profile` can choose it like any other. In CI, `--role` does the same without a profile:

```bash
awsherlock scan --profile production --role arn:aws:iam::123456789012:role/Audit --external-id audit-id
```

The source identity needs `sts:AssumeRole`, the role must trust it, and the role needs the permissions of the
[checks](#checks-and-permissions). Temporary credentials stay in memory and are not renewed during a scan. A
prompt for a second factor is not supported.

## Checks

| Service | Count | Configuration reviewed |
| --- | ---: | --- |
| IAM | 17 | Six default policy/credential checks, two for the root user, two for the password policy and one for policies of single users; six opt-in ownership, purpose, stale role, trust and approval checks |
| S3 | 6 | Public access safeguards, default encryption, versioning, access logging, public policy status, TLS |
| EC2 | 10 | Internet-wide SSH, RDP and database ingress; IMDSv1; public addresses; EBS encryption and its default; VPC flow logs; default security groups; network ACLs |
| Lambda | 3 | Public function URLs, broad managed execution-role policies, deprecated runtimes |
| Secrets Manager | 3 | Rotation, broad resource-policy principals, custom encryption key state |
| CloudTrail | 5 | Usable trail, multi-region/global logging, log validation, KMS key of the log files and management-event read/write or source gaps |
| KMS | 2 | Eligible key rotation, broad key-policy principals |
| RDS (opt-in) | 5 | Public manual snapshot restore; encryption, public access, minor upgrades and Availability Zones of instances and clusters |
| GuardDuty (opt-in) | 1 | Regional detector enabled status |
| DynamoDB (opt-in) | 1 | Table point-in-time recovery status |
| Bedrock (opt-in) | 2 | Agents Classic DRAFT Guardrail association; Bedrock Runtime model invocation logging configuration |
| CodeBuild (opt-in) | 4 | Pull request triggers, secret-like plaintext variable names, public results, broad build role |
| CodePipeline (opt-in) | 2 | Older GitHub OAuth source, broad pipeline role |
| AWS Config (opt-in) | 1 | Recorder present, running and recording every type |
| ECR (opt-in) | 3 | Public repository policies, scanning of new images, tags that can be overwritten |
| ECS (opt-in) | 4 | Privileged containers, secret-like plaintext variable names, public addresses, broad task role |
| EKS (opt-in) | 2 | API endpoint open to the internet, audit log |
| SQS (opt-in) | 2 | Public queue policies, encryption at rest |
| SNS (opt-in) | 1 | Public topic policies |
| API Gateway (opt-in) | 2 | Routes without authorization, stages without an access log |
| GitHub Actions files | 5 | [Local workflow files](#check-your-pipelines), no AWS access needed |

[Checks and permissions](#checks-and-permissions) lists the check IDs, finding triggers, required AWS actions, and service-specific limits.

AWSherlock evaluates configuration indicators. It does not prove effective access or simulate policy conditions, explicit denies, permissions boundaries, or SCPs. Investigation Leads correlate exact normalized evidence but do not prove exploitability or an attack path. Unknown Lambda runtimes and container-image runtimes leave runtime coverage incomplete. OU analysis, automatic remediation, and compliance certification are not included.

The APIs of CodeBuild, ECS and Lambda return plaintext environment variables with their values. AWSherlock keeps only names that look like a secret and discards the values at once. Apart from that, the scanner does not retrieve secret values, Lambda code, EC2 user data, or KMS key material. Validation includes mocked AWS APIs, local browser checks, and LocalStack integration scenarios; live AWS-account validation is not claimed.

## Checks and permissions

Use these permissions to review the access needed by your audit identity. They describe reads used by the scanner, rather than a ready-to-attach policy. Source identities and target roles also need the STS or Organizations permissions described above.

### S3 scanner

```text
/scan s3
```

Service names can be combined, for example `--services iam,s3`. The S3 collector lists general-purpose
buckets with pagination, resolves each region, and reads six configurations
through the shared session. Each setting is read once per bucket; regional clients
are reused. Required read permissions:

- `s3:ListAllMyBuckets`
- `s3:GetBucketLocation`
- `s3:GetBucketPublicAccessBlock`
- `s3:GetAccountPublicAccessBlock` (account context through S3 Control)
- `s3:GetEncryptionConfiguration`
- `s3:GetBucketVersioning`
- `s3:GetBucketLogging`
- `s3:GetBucketPolicyStatus`
- `s3:GetBucketPolicy`, only for buckets that have a policy
- `s3:GetBucketAcl`, unless Block Public Access ignores public ACLs

| Check | Finding trigger | Severity |
| --- | --- | --- |
| AWSH-S3-001 | Bucket Block Public Access absent or not fully enabled | MEDIUM |
| AWSH-S3-002 | Default encryption absent or algorithm unrecognized | LOW |
| AWSH-S3-003 | Versioning absent or suspended | MEDIUM |
| AWSH-S3-004 | Server access logging destination absent | LOW |
| AWSH-S3-005 | S3 classifies the bucket policy as public (`IsPublic=true`) | HIGH |
| AWSH-S3-006 | No statement of the bucket policy refuses all requests without TLS | LOW |
| AWSH-S3-007 | The bucket ACL names everybody or every AWS account, and no Block Public Access makes it count for nothing | HIGH |

Encryption accepts SSE-S3 (`AES256`), SSE-KMS, and DSSE-KMS, including the AWS-managed
KMS default without an explicit key ID. A missing configuration finding does not
mean objects are unencrypted: [S3 encrypts new uploads automatically](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html).
Existing object encryption and KMS key usability are not inspected.

AWSH-S3-005 uses [S3 GetBucketPolicyStatus](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html)
instead of downloading or interpreting policy documents. It detects S3's public
policy classification, not every unsafe policy or effective access path. No policy
is a valid absence, distinct from an unreadable policy. AWSH-S3-006 does read the policy, and keeps only
whether there is one and whether it refuses requests without TLS. Logging checks configuration,
not delivery success or alternative CloudTrail coverage.

`AWSH-S3-001` produces a MEDIUM finding when the bucket configuration is absent
or any of its four safeguards is disabled. This identifies potential exposure;
it does not prove anonymous access. Account Block Public Access is read once per
collection and attached as normalized context. Findings show bucket, account and
combined flags (logical OR per safeguard); the bucket finding remains even if
account safeguards compensate. Missing account permission or old snapshots without
account facts remain partial. Policy documents, ACLs, access points, and object
access are not evaluated. AWS applies the
[most restrictive applicable Block Public Access settings](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html).

Missing configuration is distinct from AccessDenied. Failed or malformed reads
are shown as errors; other checks on the same bucket and remaining buckets continue.
If a bucket fact is unavailable, its coverage issue names the affected S3 check
and fact. It points to a matching bucket read failure when one is recorded;
otherwise the fact is absent from the snapshot. Confirmed absent configurations
remain evaluable. Account Block Public Access context has its own separate issue.
Only checks with successfully collected facts run. Coverage is COMPLETE, PARTIAL,
ACCESS_DENIED, ERROR or NOT_SCANNED; the evaluated check count is displayed.
Errors exit with code 1; completed evaluations exit with code 0 even when findings
exist. Directory buckets are not supported. No settings are changed and no objects
are downloaded.

### IAM scanner

`/scan iam` runs six IAM configuration checks: directly
attached AWS AdministratorAccess, wildcard/complement Allow actions, wildcard/
complement Allow resources, console users without MFA, active keys older than 90
days, and active keys unused for more than 90 days (including never-used keys).
Key IDs are used transiently for API requests and excluded from collected data.

Managed policies use the default version; inline policies are included. IAM is
global and scanned once. Group attachments are reported on the group. Policy
checks are risk indicators, not effective-permission simulation: conditions,
explicit denies, boundaries, and SCPs may restrict access. Wildcard resources
are necessary for some actions. Statements that only allow writing logs are not
reported for them. A policy that AWS owns is reported only for wildcard actions that do
more than read, such as `s3:*` in `AmazonS3FullAccess`: there a narrower one could be
chosen. For `AdministratorAccess` the identities that have it are reported. Stale passwords are not checked.

Required reads: `iam:GetAccountAuthorizationDetails`, `iam:GetLoginProfile`,
`iam:ListMFADevices`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`,
`iam:GetAccountSummary`, `iam:GetAccountPasswordPolicy`. With `iam:ListPolicies` and
`iam:GetPolicyVersion` the scan is faster: without them it takes the managed policies of AWS from a list that has all
their old versions, often many megabytes. `SecurityAudit` includes all of these. For the ten core checks, a missing normalized fact names its check ID in
coverage. A matching per-resource policy, console-MFA or key-last-used failure
is reported separately; otherwise the fact is absent from the snapshot.
Inactive keys are excluded from the stale-key check. Key IDs and raw policy
documents are not included in these explanations.

### Identity governance and AI attribution

> [!NOTE]
> These checks cannot be started in this version. They are planned for the screen. This section describes what
> they read and judge.

| Check | Finding trigger | Severity |
| --- | --- | --- |
| AWSH-IAM-007 | Owner absent from `Owner` tag and supplied declaration | MEDIUM |
| AWSH-IAM-008 | Purpose absent from `Purpose` tag and supplied declaration | MEDIUM |
| AWSH-IAM-009 | Role last used over 90 days ago, or over-90-day-old role with no recorded use in the tracking window | MEDIUM |
| AWSH-IAM-010 | Supported trust is broad, including OIDC without exact provider audience/subject restrictions | HIGH |
| AWSH-IAM-011 | Identity absent from a complete approval inventory for its account | MEDIUM |
| AWSH-IAM-012 | Supported role trust or observed caller differs from approvals, or declared required trust controls are missing | HIGH |

Service-linked roles are excluded from ownership, purpose and stale-role checks.
The tag convention is `Owner`, `Purpose`, and optional `IdentityType` with values
`ai`, `workload`, `human` or `unknown`. Only tag presence/kind is retained; arbitrary
tag values are not exported. Governance joins managed policy default versions and
user group grants to their identities; unresolved associations remain partial.
Broad grants are review indicators. Boundaries, denies and organization controls
can restrict effective permissions; IAM role age/usage does not prove an identity
can be safely retired. [RoleLastUsed](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html)
covers at most the trailing 400 days and may cover less in some regions.

An `identities.json` declaration file uses this exact version-1 schema:

```json
{
  "schema_version": 1,
  "accounts": ["123456789012"],
  "complete": false,
  "identities": [
    {
      "arn": "arn:aws:iam::123456789012:role/invoice-agent",
      "kind": "ai",
      "owner": "finance-platform",
      "purpose": "invoice processing",
      "allowed_principals": ["arn:aws:iam::999999999999:role/integration"],
      "shared": false,
      "external_id_required": true,
      "source_identity_required": false
    }
  ]
}
```

`external_id_required` and `source_identity_required` are optional booleans,
defaulting to false. Required controls must cover every supported role-assumption
Allow branch. ExternalId is integration-specific and is not an AI identifier;
its value is never exported. Approval principal values are exact AWS accounts,
IAM principal/provider ARNs or AWS service principals; no wildcard declarations.
`complete: true` asserts that the supplied list contains every approved identity
in the listed accounts. Absence from a partial/out-of-scope list stays unknown.
An unregistered identity is a governance mismatch, not proof of compromise.
Missing inventory leaves approval checks `NOT_SCANNED` and coverage incomplete.
The file stores governance declarations, never AWS credentials.

Connection evidence covers five branches:

- Same/cross-account role callers and observed role chains; missing source events
  retain issuer-only, account-only or incomplete-chain attribution.
- IAM users, long-lived-key metadata and temporary federated-user issuers.
- OIDC/federation: supported provider-specific exact audience/subject constraints;
  unsupported condition shapes remain unknown. CI workloads are not automatically AI.
- Lambda/EC2 role bindings and optional Bedrock/AgentCore native AI bindings.
- Declared shared human/agent identities and intermediary applications: the AWS
  signer may be known while the individual application actor remains unresolved.

`declared_ai` comes from the supplied inventory or `IdentityType` tag;
`verified_ai_binding` comes from a native agent resource's execution-role metadata.
Neither identifies every session of a reused role as AI execution. Ordinary
compute bindings prove workload association, not AI purpose. Names, IP changes,
SDK user agents, sourceIdentity presence and permitted Bedrock actions alone do
not prove AI use. Unknown classification is explicit.

Event evidence uses [CloudTrail LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html),
with regional management history limited to 90 days and logical requests spaced
at least 0.55 seconds apart per region. It does not read data-event logs, so model
invocations and object accesses may be outside this evidence. Page/time truncation,
unsupported/unmapped actors and denied reads remain visible. Empty history does
not prove non-use. Request budgets are checked between calls; configure socket
timeouts for in-flight requests. Credential/session identifiers are correlated
only in memory; raw events, ExternalId/sourceIdentity values and key IDs are not
exported. Native detail SDK responses are reduced immediately to role bindings;
instructions, environment values, code and model content are not retained/reported.
With `--identity-ai-production`, AgentCore endpoint `liveVersion` and
`targetVersion` configuration is retained only as positive `USES` relationships,
and each referenced version is joined to its exact validated execution role.
The endpoint may intentionally remain a relationship-only resource reference.
This does not establish endpoint reachability, successful deployment, invocation,
traffic, effective IAM permissions or every historical endpoint-pinned version.

Additional read permissions, according to enabled evidence:

| Evidence | IAM actions |
| --- | --- |
| IAM profiles/policy joins | `iam:ListRoleTags`, `iam:ListUserTags`, `iam:GetPolicy`, `iam:GetPolicyVersion`, in addition to the IAM reads above |
| Workload bindings | `lambda:ListFunctions`, `ec2:DescribeInstances`, `iam:GetInstanceProfile` |
| Audit history | `cloudtrail:LookupEvents` |
| Native AI bindings | `bedrock:ListAgents`, `bedrock:GetAgent`, `bedrock-agentcore:ListAgentRuntimes`, `bedrock-agentcore:GetAgentRuntime` |
| AgentCore production routing (`--identity-ai-production`) | `bedrock-agentcore:ListAgentRuntimeEndpoints`, `bedrock-agentcore:GetAgentRuntimeEndpoint`; reuses `bedrock-agentcore:GetAgentRuntime` for each exact referenced version |
| Existing analyzer evidence | `access-analyzer:ListAnalyzers`, `access-analyzer:ListFindings`, `access-analyzer:GetFinding` (the latter two authorize V2 reads too) |

Analyzer imports retain active finding type/status, update time, tracking window,
unused services/actions and supported external principals. Absence, errors and
inactive analyzers remain visible; AWSherlock never creates one or changes access.
Existing unused-access analyzers have [AWS charges](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html).
Findings remain configuration/usage indicators rather than automatic deletion or
effective-permission decisions. No live agent is executed during scanning.

### EC2 scanner

`/scan ec2` scans the SDK-configured region (configure
`AWS_DEFAULT_REGION` or your profile region). It checks internet-wide SSH, RDP,
and common database ports; IMDSv1; public IPv4/global IPv6 addresses; and EBS
encryption. IPv4/IPv6 CIDRs, port ranges, and protocol -1 are supported. SSH uses
TCP; RDP/database checks include TCP/UDP. Database ports: 1433, 1434, 1521, 2483, 2484, 3306, 5432, 5439, 5984,
6379, 7000, 7001, 9042, 9160, 9200, 9300, 11211, 27017, 27018, 50000. Snapshots and images of the account are listed
only if every AWS account can copy them. Routing, NACLs, and application exposure are not assessed.
Required reads: `ec2:DescribeSecurityGroups`, `ec2:DescribeInstances`,
`ec2:DescribeVolumes`, `ec2:DescribeSnapshots`,
`ec2:DescribeSnapshotAttribute` for those that AWS lists as public, `ec2:DescribeImages`, and `iam:GetInstanceProfile` to connect an instance to its role.
Missing region or permissions are visible errors.
If a discovered resource has invalid ingress, metadata, address or encryption
data, its valid facts remain evaluable while the affected `AWSH-EC2` checks
are marked incomplete with a RequiredFact coverage explanation. An instance's
metadata and public-address facts are handled independently. Discovery failures
before a resource ID is known remain collection issues, not passing checks.

### Lambda and Secrets Manager

Use `--services lambda,secretsmanager` in the configured region. Lambda checks
unauthenticated function URLs (including aliases), directly attached AWS
AdministratorAccess/PowerUserAccess execution policies, and deprecated managed
runtimes. Custom/inline role policies require IAM review; URL resource policies
and effective access are not evaluated. Container images and unknown runtimes
produce incomplete coverage. The runtime catalogue is dated 2026-09-15 and must
be maintained against [AWS runtime dates](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html).
Missing URL, attached-role-policy or managed-runtime facts name the affected
`AWSH-LAMBDA` check in coverage. A matching per-function collection issue is
reported separately; otherwise the fact is absent from the snapshot. Missing
facts, including unsupported image runtimes, are never treated as passing checks.

Secrets Manager checks rotation, broad Allow principals (including conditional
statements, requiring review), and non-enabled custom KMS keys. Default
aws/secretsmanager encryption is accepted. Conditions and denies are not simulated.
No secret values, function code, or environment variable values enter scan data.
If rotation, policy or encryption metadata is missing, coverage names the affected
`AWSH-SECRET` check and required fact. A matching per-secret collection failure is
reported separately; otherwise the fact is absent from the snapshot. Missing
facts are never treated as passing checks.

Required reads: `lambda:ListFunctions`, `lambda:ListFunctionUrlConfigs`, `lambda:GetPolicy`,
`iam:ListAttachedRolePolicies`, `secretsmanager:ListSecrets`,
`secretsmanager:GetResourcePolicy`, and `kms:DescribeKey` for custom secret keys.

### CloudTrail and KMS

Use `--services cloudtrail,kms`. CloudTrail includes organization and shadow trails,
reads status in the home region, and checks for a usable trail visible in the
configured region, multi-region/global-event settings, log file validation,
management-event selectors (`AWSH-CT-004`) and whether the trail names a KMS key (`AWSH-CT-005`).
Without one, S3 still encrypts the files with its own keys. The key itself is not read or saved. Usability requires applicable regional
coverage and management events in addition to logging and no reported delivery error.
Basic ReadWriteType and advanced eventCategory/readOnly selectors are supported, along
with documented trail eventSource NotEquals exclusions for `kms.amazonaws.com`
and `rdsdata.amazonaws.com`. Unsupported source/name/resource filters remain
unknown/partial. Facts preserve whether read and write management events are
selected by any supported selector, plus source exclusions common to every
management-enabled selector. `AWSH-CT-004` reports a missing read/write class or
known source exclusion. Per-source read/write combinations are not simulated;
a positive indicator does not prove all API events are logged.
Old snapshots remain readable; absent selector facts count as NOT_SCANNED.
Snapshots with a positive management indicator but no source or read/write context
cannot complete `AWSH-CT-004`; coverage remains partial.
For selected CloudTrail checks, coverage issues name the check ID and missing
fact. If a related collection issue exists, inspect that operation for denial or
failure; otherwise the fact is absent from the snapshot. These explanations do
not add findings or turn unknown facts into a PASS.
CloudTrail Lake, log contents, actual delivery and every region are not inspected.
Requires `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` and
[`cloudtrail:GetEventSelectors`](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html).
Without the new read permission, coverage remains partial.

Within one multi-region scan, successful status/selector reads for the same trail
are reused at its home region. Failures are not cached, and later scans read again.

KMS checks automatic rotation of enabled customer-managed symmetric encryption
keys with AWS_KMS origin, plus broad Allow principals in customer key policies.
AWS-managed, imported, asymmetric, and disabled keys are outside automatic rotation
scope. Standard root delegation and `Resource: "*"` alone do not trigger the policy
check. Conditions/denies may restrict broad statements. Requires `kms:ListKeys`,
`kms:DescribeKey`, `kms:GetKeyRotationStatus`, `kms:GetKeyPolicy`. No key material
or decrypted data is requested.
For a discovered key, missing rotation or policy facts name the affected
`AWSH-KMS` check in coverage. A matching per-key read failure is reported
separately; otherwise the fact is absent from the snapshot. Keys that cannot
be described remain collection issues, not passing checks. AWS-managed keys
remain outside the key-policy check.

### RDS snapshot sharing and instance posture (opt-in)

Run `/scan rds` to check account-owned
manual DB-instance and Aurora/DB-cluster snapshots. `AWSH-RDS-001` is HIGH when
the snapshot's `restore` attribute includes `all`. It means public restore is
configured; the scan does not observe a copy, restore, or data read. Automatic
and shared snapshots are outside this check. RDS is not part of the seven-service default scan.

Required reads: `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`,
`rds:DescribeDBClusterSnapshots`, and `rds:DescribeDBClusterSnapshotAttributes`.
The collector requests manual snapshots with pagination. A denied or missing
attribute produces incomplete coverage, never a passing check. The normalized
snapshot stores only the resource identity and a `restore_public` boolean.

The other checks read `rds:DescribeDBInstances` and `rds:DescribeDBClusters`, both with pagination:

| Check | Finding | Judged for |
| --- | --- | --- |
| `AWSH-RDS-002` (MEDIUM) | Storage is not encrypted | Instances with storage of their own, clusters |
| `AWSH-RDS-003` (MEDIUM) | `PubliclyAccessible` is true | Every instance |
| `AWSH-RDS-004` (MEDIUM) | Automatic minor version upgrades are off | Every instance |
| `AWSH-RDS-005` (LOW) | One Availability Zone only | Instances with storage of their own, clusters |

They cover Db2, MariaDB, MySQL, Oracle, PostgreSQL, SQL Server and Aurora, and Multi-AZ DB clusters.
Neptune and DocumentDB answer the same requests and are left out. RDS Custom is not judged for upgrades
and zones, because it has neither setting.

- **Encryption:** storage that is encrypted with a key AWS owns counts as encrypted. AWS reports
  `StorageEncrypted=false` for it, together with the encryption type `sse-rds`. Key policies, encryption in
  transit and backups are not checked.
- **Public access** is a setting, and no proof that somebody can reach the database. Security groups, routes
  and DNS are not looked at.
- **Upgrades:** an Aurora cluster has this setting too. Only the one of the instances is read.
- **Zones** are about availability. For a test database one zone can be fine.

A missing or malformed answer, a denied request, or a scan from before this check leaves the question open and
never counts as passed. Empty lists are recorded, so they differ from lists that were not read. Scans up to
v0.20.0 did not read clusters, so `/cis` asks for a new scan before it answers 2.2.1 to 2.2.4.

### GuardDuty detector posture (opt-in)

Run `/scan guardduty` to check one
account and region. `AWSH-GD-001` is MEDIUM when paginated
`guardduty:ListDetectors` and `guardduty:GetDetector` show no enabled detector.
An empty detector list and disabled detectors both produce a finding. Denied or
malformed reads leave coverage incomplete; unknown status does not produce a
false no-detector finding. An enabled detector is a regional configuration
observation, not proof that every optional protection plan is enabled or other
Regions are covered. No GuardDuty setting is changed.

### DynamoDB point-in-time recovery (opt-in)

Run `/scan dynamodb` to check tables
in one account and region. `AWSH-DDB-001` is MEDIUM when PITR is `DISABLED`.
The scanner uses paginated `dynamodb:ListTables` and per-table
`dynamodb:DescribeContinuousBackups`; it does not read table items or change
backup settings. An enabled PITR status produces no finding. Missing, denied or
unknown status leaves coverage incomplete. The finding does not mean that no
on-demand backup exists. Enabling PITR is a separate, potentially billable
owner action, so review recovery needs and pricing before changing a table.

### Amazon Bedrock security scanning (opt-in)

Run `/scan bedrock`. `AWSH-BEDROCK-001`
is MEDIUM when a successfully validated Amazon Bedrock Agents Classic current
DRAFT configuration has no associated Guardrail. It does not make a claim about
published versions, deployed aliases, reachability or exploitability.
`AWSH-BEDROCK-002` is LOW when the regional Bedrock Runtime model invocation
logging facility has no active normalized destination/modality configuration.
This facility applies to supported calls through the `bedrock-runtime` endpoint;
it does not establish logging coverage for every Bedrock inference endpoint.

Functions that an agent calls through an action group are linked to it. The page of `/role` then says of the role of such
a function that it is a tool of the agent: whatever makes the agent call it, such as a text in a document, acts with
these rights. Agents and gateways of Bedrock AgentCore are a service of their own, `agentcore`, in
[More services](services.md#agentcore).

Required reads are `bedrock:ListAgents`, `bedrock:GetAgent`, `bedrock:ListAgentActionGroups`,
`bedrock:GetAgentActionGroup` and `bedrock:GetModelInvocationLoggingConfiguration`. The collector stores only
normalized configuration categories, never prompts, instructions, model
inputs/outputs, bucket names, prefixes or log-group names. Logging content can
contain request/response data, so enable and govern it according to applicable
security, privacy and retention requirements. Bedrock is not part of the
seven-service default scan.

### CodeBuild and CodePipeline (opt-in)

Run `/scan iam,codebuild,codepipeline`.

| Check | Finding | Severity |
| --- | --- | --- |
| AWSH-CB-001 | Pull requests start a build with no contributor filter and no comment approval | HIGH |
| AWSH-CB-002 | Plaintext environment variable whose name looks like a secret | HIGH |
| AWSH-CB-003 | Build results, logs and artifacts are public | MEDIUM |
| AWSH-CB-004 | Build role has AdministratorAccess or PowerUserAccess | HIGH |
| AWSH-CP-001 | Source uses the older GitHub OAuth connection | MEDIUM |
| AWSH-CP-002 | Pipeline role has AdministratorAccess or PowerUserAccess | HIGH |

Required reads are `codebuild:ListProjects`, `codebuild:BatchGetProjects`,
`codepipeline:ListPipelines`, `codepipeline:GetPipeline` and
`iam:ListAttachedRolePolicies`. A contributor filter counts only when every account ID is
anchored, as in `^(123|456)$`; an unanchored ID also matches longer IDs. The Lead
`PIPELINE-ENTRY-BROAD-ROLE` joins AWSH-CB-001 and AWSH-CB-004 on the same project. Only
attached AWS-managed policies are read; inline and custom policies need the IAM scan.

### AWS Config, containers, queues, topics, APIs, EFS and Access Analyzer (opt-in)

Run `/scan config,ecr,ecs,eks,sqs,sns,apigateway,efs,accessanalyzer`, or only the ones you use.

| Check | Finding | Severity |
| --- | --- | --- |
| AWSH-CONFIG-001 | AWS Config does not record every resource in this region | MEDIUM |
| AWSH-ECR-001 | Repository policy allows everybody | HIGH |
| AWSH-ECR-002 | New images are not scanned | MEDIUM |
| AWSH-ECR-003 | Image tags can be overwritten | LOW |
| AWSH-ECS-001 | Container runs with the privileges of its host | HIGH |
| AWSH-ECS-002 | Plaintext container variable looks like a secret | HIGH |
| AWSH-ECS-003 | Service gives its tasks public addresses | MEDIUM |
| AWSH-ECS-004 | Task role has a broad AWS-managed policy | HIGH |
| AWSH-EKS-001 | Kubernetes API answers the whole internet | MEDIUM |
| AWSH-EKS-002 | Cluster keeps no audit log | MEDIUM |
| AWSH-SQS-001 | Queue policy allows everybody | HIGH |
| AWSH-SQS-002 | Messages in the queue are not encrypted | MEDIUM |
| AWSH-SQS-003 | The policy of the queue lets an AWS service use it without a condition about the source | MEDIUM |
| AWSH-SNS-001 | Topic policy allows everybody | HIGH |
| AWSH-SNS-002 | The policy of the topic lets an AWS service use it without a condition about the source | MEDIUM |
| AWSH-APIGW-001 | API routes answer without authorization | MEDIUM |
| AWSH-APIGW-002 | API stage keeps no access log | LOW |
| AWSH-EFS-001 | EFS file system is not encrypted | MEDIUM |
| AWSH-AA-001 | No active IAM Access Analyzer for access from outside in this region | MEDIUM |

The Lead `PUBLIC-ECS-SERVICE-BROAD-ROLE` joins AWSH-ECS-003 with the broad role of the same
service's containers. Security groups are not evaluated.

| Service | Required reads |
| --- | --- |
| AWS Config | `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus` |
| ECR | `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`, `ecr:GetRegistryScanningConfiguration` |
| ECS | `ecs:ListClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `ecs:DescribeTaskDefinition`, `iam:ListAttachedRolePolicies` |
| EKS | `eks:ListClusters`, `eks:DescribeCluster` |
| SQS | `sqs:ListQueues`, `sqs:GetQueueAttributes` |
| SNS | `sns:ListTopics`, `sns:GetTopicAttributes` |
| API Gateway | `apigateway:GET` |
| EFS | `elasticfilesystem:DescribeFileSystems` |
| Access Analyzer | `access-analyzer:ListAnalyzers` |

- A policy counts as public only if a statement allows everybody and has no condition. The policy every
  SNS topic starts with has one.
- ECR: a filter of the registry with scan on push or continuous scanning counts as scanning.
- ECS: only services and the task definitions they use are read. Tasks started by hand or by a schedule
  are not seen. Values of variables are never kept, only the names that look like secrets.
- EKS: Kubernetes data is encrypted by AWS since version 1.28, so there is no check for it. Nothing
  inside the cluster is read.
- API Gateway: private APIs, REST APIs with a resource policy and APIs without a stage get no finding
  about routes. Requests with OPTIONS are left out, because browsers send them without a sign-in. For
  WebSocket APIs only `$connect` counts, the only route that can be authorized.

### Who may enter a role

A trust policy decides who may enter a role, whatever the role may do. AWSherlock keeps who is named, how far a
condition narrows it, and for GitHub the patterns of the `sub` condition. The policy itself, external IDs and other
values of conditions are not kept.

- **GitHub:** the `sub` condition must name the owner in full. `repo:*` and `repo:acme*/shop:*` let in repositories
  of other people. AWS refuses to save a role without this condition today, but older roles may lack it.
- **Another account:** a finding means only that no condition is there. For an account of your own that is fine, so
  `/accept` it, or require `aws:PrincipalOrgID`. A vendor should give you an external ID.
- A statement that denies may narrow the others. How far is not judged, so then there is no finding.

### Secrets in variables of functions

`lambda:ListFunctions` returns the variables of a function with their values. AWSherlock looks at the names only,
keeps those that look like a secret and drops the values at once. When the variables use a KMS key of your own and
`kms:Decrypt` is not allowed, AWS leaves them out and the question stays open. `/coverage` says so then.

### Functions that everybody may call

The policy of a function says who outside its role may call it. `AWSH-LAMBDA-005` finds a statement that names everybody
without a condition. The statement AWS writes for a function URL has a condition and is not one of these; an open URL is
`AWSH-LAMBDA-001`. Only the policy of the function itself is read, not those of its versions and aliases.

### Services that act for somebody

A policy of a function, queue or topic can let an AWS service in, such as S3. The service does what any customer of AWS
asks for, so without a condition about the source somebody else can make it act here, for example with a bucket of their
own. `AWSH-LAMBDA-006`, `AWSH-SQS-003` and `AWSH-SNS-002` find such statements. `aws:SourceArn`, `aws:SourceAccount`,
`aws:SourceOwner` and the keys for organizations count as an answer.

### Check IDs for the remaining services

| Check | Finding trigger | Severity |
| --- | --- | --- |
| AWSH-IAM-001 | AWS AdministratorAccess directly attached | HIGH |
| AWSH-IAM-002 | Allow statement uses wildcard actions or NotAction | MEDIUM |
| AWSH-IAM-003 | Allow statement uses wildcard resources or NotResource. A wildcard AWS requires below one named bucket, log group, table or secret does not count, nor does a statement that only writes logs, or whose actions accept no resource, such as `ecr:GetAuthorizationToken` | MEDIUM |
| AWSH-IAM-004 | Console user has no registered MFA device | HIGH |
| AWSH-IAM-005 | Active access key is older than 90 days | MEDIUM |
| AWSH-IAM-006 | Active access key unused for over 90 days, or never used and older than 90 days | MEDIUM |
| AWSH-IAM-013 | Root user has access keys | CRITICAL |
| AWSH-IAM-014 | Root user can sign in and has no MFA device. Without a root password, as in many member accounts, there is no finding | CRITICAL |
| AWSH-IAM-015 | Password policy, or the AWS default without one, allows fewer than 14 characters | MEDIUM |
| AWSH-IAM-016 | Password policy does not remember 24 passwords | LOW |
| AWSH-IAM-017 | A user has managed or inline policies of its own, and not only through groups | LOW |
| AWSH-IAM-018 | A role's trust policy lets in everybody, or GitHub without the owner of the repository | HIGH |
| AWSH-IAM-019 | A role's trust policy lets in every repository of a GitHub owner | MEDIUM |
| AWSH-IAM-020 | A role's trust policy lets in another AWS account without any condition, such as an external ID | MEDIUM |
| AWSH-IAM-021 | An inline policy, or a managed one of your own that somebody has, allows every action on every resource without a condition | HIGH |
| AWSH-EC2-001 | Security group permits internet-wide SSH | HIGH |
| AWSH-EC2-002 | Security group permits internet-wide RDP | HIGH |
| AWSH-EC2-003 | Security group permits internet-wide access to a listed database port | HIGH |
| AWSH-EC2-004 | Instance metadata permits IMDSv1 | MEDIUM |
| AWSH-EC2-005 | Instance has public IPv4 or global IPv6 addressing | MEDIUM |
| AWSH-EC2-006 | EBS volume is unencrypted | MEDIUM |
| AWSH-EC2-007 | EBS encryption by default is off in the region | MEDIUM |
| AWSH-EC2-008 | VPC has no active flow log of its own. Logs of single subnets or interfaces do not count | MEDIUM |
| AWSH-EC2-009 | Default security group of a VPC has inbound or outbound rules, as AWS creates it | LOW |
| AWSH-EC2-010 | Network ACL lets any address reach TCP port 22 or 3389. The lowest rule that fits decides. Default ACLs are left out, because AWS creates them open | LOW |
| AWSH-EC2-011 | Security group opens a port of an internal service to everybody: FTP, Telnet, RPC, SMB, LDAP, rexec, rlogin, rsh, rsync, NFS, ZooKeeper, Docker, etcd, Kibana, VNC, WinRM, Kubernetes, Hadoop or Kafka. Rules for all ports are left to AWSH-EC2-001 to 003 | HIGH |
| AWSH-EC2-012 | A snapshot of a volume can be copied by every AWS account | HIGH |
| AWSH-EC2-013 | A machine image of the account can be started by every AWS account | HIGH |
| AWSH-LAMBDA-001 | Function URL authentication is NONE | HIGH |
| AWSH-LAMBDA-002 | Execution role directly has AWS AdministratorAccess or PowerUserAccess | HIGH |
| AWSH-LAMBDA-003 | Managed runtime is deprecated in the bundled catalogue | MEDIUM |
| AWSH-LAMBDA-004 | A variable of the function has a name that looks like a secret | HIGH |
| AWSH-LAMBDA-005 | The function's own policy lets every AWS account call it, without a condition | HIGH |
| AWSH-LAMBDA-006 | The function's policy lets an AWS service call it without a condition about the source | MEDIUM |
| AWSH-SECRET-001 | Automatic rotation is disabled | MEDIUM |
| AWSH-SECRET-002 | Resource policy allows a broad principal without a condition | HIGH |
| AWSH-SECRET-003 | Custom encryption KMS key is not Enabled | MEDIUM |
| AWSH-CT-001 | No usable CloudTrail trail is visible in the scanned region | HIGH |
| AWSH-CT-002 | Multi-region or global service event logging is disabled | MEDIUM |
| AWSH-CT-003 | Log file validation is disabled | MEDIUM |
| AWSH-CT-004 | Management read/write events or supported KMS/RDS Data API sources are excluded | MEDIUM |
| AWSH-CT-005 | The trail names no KMS key for its log files | LOW |
| AWSH-KMS-001 | Eligible customer key has automatic rotation disabled | MEDIUM |
| AWSH-KMS-002 | Customer key policy allows a broad principal without a condition | HIGH |
| AWSH-RDS-001 | Manual DB or DB-cluster snapshot permits public restore | HIGH |
| AWSH-RDS-002 | Storage of a DB instance or cluster is not encrypted | MEDIUM |
| AWSH-RDS-003 | Public-access setting of a DB instance is enabled | MEDIUM |
| AWSH-RDS-004 | Automatic minor version upgrades of a DB instance are off | MEDIUM |
| AWSH-RDS-005 | A DB instance or cluster runs in one Availability Zone | LOW |
| AWSH-GD-001 | No enabled GuardDuty detector in scanned region | MEDIUM |
| AWSH-DDB-001 | DynamoDB table point-in-time recovery is disabled | MEDIUM |
| AWSH-BEDROCK-001 | Bedrock Agents Classic DRAFT configuration has no associated Guardrail | MEDIUM |
| AWSH-BEDROCK-002 | Bedrock Runtime model invocation logging has no active configuration in scanned region | LOW |

### What was tried where

The [README](../README.md#what-has-been-tested) says what was tried on a live account, on an emulator and with
scripted answers only. The [validation matrix](validation-matrix.md) has every check with its limits. The test
suite needs no AWS account and runs on Linux, Windows and macOS for every change.

## Docker

Build the image from the cloned repository:

```bash
docker build -t awsherlock:local .
docker run --rm awsherlock:local --version
docker run --rm -it -v "$HOME/.aws:/home/scanner/.aws:ro" awsherlock:local   # the screen
```

For the JSON of a scan with a host AWS profile on Linux or macOS:

```bash
docker run --rm -v "$HOME/.aws:/home/scanner/.aws:ro" -e AWS_DEFAULT_REGION=eu-central-1 awsherlock:local scan --profile production
```

On PowerShell:

```powershell
docker run --rm --mount "type=bind,source=$env:USERPROFILE/.aws,target=/home/scanner/.aws,readonly" -e AWS_DEFAULT_REGION=eu-central-1 awsherlock:local scan --profile production
```

To save it as a file, mount an output directory at `/work`. On Linux or macOS:

```bash
mkdir -p reports
docker run --rm -v "$HOME/.aws:/home/scanner/.aws:ro" -v "$PWD/reports:/work" --user "$(id -u):$(id -g)" -e HOME=/home/scanner -e AWS_DEFAULT_REGION=eu-central-1 awsherlock:local scan --profile production --report-file /work/findings.json
```

The image normally runs as UID `10001`. The output mount must be writable by the container user; the command above uses your host UID and GID. The credentials mount must also be readable. Supply authentication at runtime, never during the image build. SSO sessions must already be authenticated, and any external credential helper used by a profile must be available inside the container.

You can also mount your own snapshot read-only and run offline with `--network none`.

## Update or remove

When there is a new release, the opening page says so in the corner. Type `/update` to install it;
the screen closes, the installer shows its own output, and you start `awsherlock` again. Outside
the screen, run:

```bash
awsherlock --update
```

Both use the way AWSherlock was installed: pipx, `uv tool`, or pip in a virtual environment. On
Windows a program in a virtual environment cannot replace itself while it runs; AWSherlock then
changes nothing and shows the command to type.
`pipx upgrade awsherlock` does the same by hand. Ctrl+C cancels with exit code 130. Before v0.13,
`--update` installed GitHub main and there was no notice, so update once with
`pipx upgrade awsherlock`.

**The check.** The screen asks `https://pypi.org/pypi/awsherlock/json` for the newest version when it
opens, at most every four hours, or once a day after it found a newer one. It keeps the answer in
`~/.awsherlock/update.json`. The request carries no version,
account or computer details. Without a connection nothing is shown. Commands in scripts and CI
never ask. `AWSHERLOCK_NO_UPDATE_CHECK=1` turns the check off.

**Unreleased changes.** `awsherlock --update-main` installs GitHub main, which may be less stable and
can keep the same version number. It needs Git. `pipx install --force awsherlock` returns to
releases.

**From a clone.** On Linux and macOS, for installs made with the script:

```bash
git pull --ff-only
./install.sh
```

On Windows with pipx:

```powershell
git pull --ff-only
py -m pipx install --force .
```

To remove a Windows pipx install:

```powershell
py -m pipx uninstall awsherlock
```

For the default Linux/macOS script install, remove the `~/.local/bin/awsherlock` symlink and the `~/.local/share/awsherlock` directory. If you chose custom installation paths, remove those instead. Keep your cloned repository if you want to install again later.

## Troubleshooting

**`awsherlock` is not found.** On Windows, run `py -m pipx ensurepath` and restart the terminal application, including the IDE if you use its terminal. On Linux/macOS, check that your selected bin directory is on PATH. Use `Get-Command awsherlock` in PowerShell or `command -v awsherlock` in a Unix shell to check which command is being found.

**Credentials are missing or expired.** Check your selected profile and sign in again if it uses SSO. AWSherlock does not perform an interactive login. To confirm the source account with the AWS CLI, run `aws sts get-caller-identity --profile production`.

**A request was denied.** `/coverage` names the action to allow. Compare your role permissions with [checks and permissions](#checks-and-permissions). Other checks can still produce findings, but denied checks have not been evaluated.

**A regional service could not be scanned.** Set a region through your profile,
`AWS_DEFAULT_REGION` or `/region`; look at `/coverage` for each region. Only explicitly selected or configured regional scope is inspected.

**A report file cannot be created.** Check the output directory and choose a file name that does not already exist. AWSherlock refuses to overwrite reports and snapshots.

## Issues and contributions

For bugs, include the output of `awsherlock --doctor`, what you typed, the affected check ID, expected versus actual behavior, and a sanitized reproduction. A false positive or missing detection can be reported in a public issue with synthetic facts. Do not attach credentials or unsanitized snapshots or reports.

For code changes, use Python 3.11 or newer in a virtual environment:

```bash
python -m venv .venv
```

Activate it with `source .venv/bin/activate` on Linux/macOS or `.\.venv\Scripts\Activate.ps1` in PowerShell, then install with `python -m pip install -e .`.

Keep sessions in the authentication layer, AWS reads in collectors, evaluation in rules, and rendering in reporters. Reports must remain standalone and work offline. Do not add AWS write calls, custom credential storage or secret-value retrieval. Keep pull requests focused and describe how you verified the change. Security checks need secure and insecure scenarios plus missing-permission behavior; collectors also need pagination and partial-failure checks. Use synthetic data and review the diff for credentials, local artifacts and unrelated files.

## Security reporting

To report a suspected vulnerability in AWSherlock itself, follow the [security policy](../SECURITY.md).

Findings are configuration indicators for review. Complete coverage applies only to supported checks and known resources. Treat all reports and snapshots as sensitive audit data.

## Release notes

The [changelog](changelog.md) has what changed in every version. The
[releases on GitHub](https://github.com/0gulcandogann/awsherlock/releases) say what to know before an upgrade.
