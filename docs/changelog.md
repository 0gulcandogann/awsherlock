# Changelog

## Unreleased

- New service `agentcore`: gateways that answer everybody, agents and gateways whose policy lets every AWS account in,
  secrets in variables of agents, credentials of an agent without a session token, and code of a model that runs with a
  role and an open network.
- `/role` shows agents, gateways and code interpreters with their roles, and says of a function which agent or gateway
  calls it. If strangers can call the gateway, the role of the function is open too.
- Three new services on request: `ssm` finds documents that are public, `cognito` finds identity pools that give guests a
  role, and `cloudfront` finds distributions whose bucket does not exist. They are in [More services](services.md).
- The role of Cognito guests is on the page of `/role` as a way in from outside, with what it may do.
- `AWSH-EC2-012` and `013` find snapshots of volumes and machine images that every AWS account can copy.
- `AWSH-SQS-003`, `AWSH-SNS-002` and `AWSH-LAMBDA-006` find policies that let an AWS service in without saying for whom.
- `AWSH-IAM-021` finds policies of your own that allow everything. Until now they were two findings of MEDIUM, although
  the same policy by AWS is HIGH. A managed policy that nobody has is no finding.
- `AWSH-S3-007` finds buckets that an ACL opens to everybody. It needs `s3:GetBucketAcl`, which `SecurityAudit` has.
- `AWSH-EC2-011` finds internal services open to the internet, such as Docker, SMB, Telnet, Kafka and etcd, and
  `AWSH-EC2-003` knows more databases.
- `/paths` knows 34 ways instead of 18, among them builds with own commands, layers of functions, start scripts of
  instances, and roles passed on to Batch, App Runner, SageMaker, Step Functions, EventBridge Scheduler, Systems Manager
  and Bedrock AgentCore. A role counts only if it trusts the service.

## v0.28.0 — 2026-12-30

- AWSherlock can sign in with [Cervus](https://github.com/0gulcandogann/cervus), which keeps AWS keys encrypted instead
  of in a plain file. Without a sign-in, `/scan` asks which way you want, and goes on by itself after your choice.
  `/profile` lists the roles of an installed Cervus. It asks for its passphrase itself, in the same
  terminal, and AWSherlock does not see it. Every other way to sign in works as before.
- `/role` shows how you enter that role with Cervus, with a red dot where a strong role needs no MFA.
- When another program that has the terminal ends with an error, the screen comes back. Before, it stayed away.
- `AWSH-LAMBDA-005` finds functions that every AWS account may call through the function's own policy. A scan of `lambda`
  now needs `lambda:GetPolicy`, which `SecurityAudit` has.
- `/paths` and `/role` know permission boundaries, and follow ways over several roles: whoever can enter a role that is an
  administrator, or could become one, is shown with the role in between.
- `AWSH-IAM-003` is no finding any more for statements whose actions accept no resource, such as
  `ecr:GetAuthorizationToken` or `ec2:DescribeInstances`. AWS allows only `*` there, by its own service reference.

## v0.27.0 — 2026-12-30

- New `/role`: one page for a role with who can enter it, what it may do, what runs as it and how busy that is. It joins
  the scan, the workflow files and the measured load, and puts roles first where a way from outside leads to strong
  rights. Models get the same with the tool `get_role`.
- `/cicd` knows a role by all its policies, as `/leads` does since v0.26.0. For an administrator through a policy of your
  own company it said "no broad policy was found on it".
- `awsherlock cicd --output sarif` names the file and line of each finding, for example for GitHub code scanning.
- New checks of who may enter a role: `AWSH-IAM-018` finds roles that everybody or any GitHub repository can enter,
  `AWSH-IAM-019` those open to every repository of a GitHub organization, and `AWSH-IAM-020` those another account
  can enter without an external ID.
- `AWSH-LAMBDA-004` finds variables of functions whose names look like a secret. Values are never kept.
- The same kind of public access now has the same severity: a public policy of a secret or a KMS key is HIGH, as it is
  for queues and topics, and one with a condition is no longer a finding. A volume that is not encrypted is MEDIUM, as
  databases and file systems are. In CI, `--fail-on high` changes with them.
- Scans of older versions lack what the new checks read, so `/coverage` shows these as open for them.

## v0.26.1 — 2026-12-29

- The screen shows the background of your terminal instead of painting its own, and picks dark or light text to
  suit it. Purple and orange stay. `/theme auto` goes back to this after `/theme dark` or `/theme light`.
- Some terminals do not tell their background, for example those that use the console layer built into Windows. There
  the screen looks as before until you type the color once, such as `/theme #1E1E1E`.
- In WSL and in terminals with 256 colors, boxes were yellow and the particles green and pink. In WSL the screen now
  uses every color, and with 256 it chooses tones that stay orange and purple.

## v0.26.0 — 2026-12-26

- Leads know a powerful role by all its policies: its own, those of your company and those of AWS. Before, only
  `AdministratorAccess` or `PowerUserAccess` counted for a function or a build, and only the role's own policies for an
  instance. A role that could make itself administrator counts too, as `/paths` shows it. "Start here" follows.
- `/scan` says which services it did not read, and `/scan all` reads all 22. In CI it is `--services all`.
- `/findings` takes a region, a check or a part of a resource name, and several words. An unknown word is no longer
  answered with "No findings".
- `/fix` after an item of `/load`, `/cicd` or `/paths` showed the commands of a lead that was open before.
- The fix for a volume that is not encrypted no longer changes the setting of the region. Its Undo could switch off a
  protection that was on before.
- `/load` measures 200 resources of a kind instead of 50, and `/load all` every one. A disk that is nearly full now
  also says when it will be, and is HIGH if that is less than 8 days away.
- `/leads` names the resource on a narrow screen too.
- More than five findings of one check share a row in `/findings`; its number opens them. Within a severity, what the
  internet may reach comes first.
- Security groups, instances, volumes and EFS file systems are shown with their name. A scan keeps the name of a group
  and the `Name` tag for that, and no other tag.
- Policies that AWS owns are no longer reported for wildcard resources, and for wildcard actions only if these do more
  than read. Nobody can change them. In `/history` such findings appear as gone.
- The EC2 and IAM checks each say their own risk and what to do, where all of them had one sentence.
- In the HTML report the findings come before the tables of relationships and resources.
- In CI, `--report-file` and `--save-snapshot` in a folder that does not exist fail before the scan, with its name.
- The particles stand still after a minute without a key or the mouse. They used about a fifth of a processor core.
- The reference no longer ends with the notes of v0.1 to v0.6. What they said about new things is in this file now.

## v0.25.0 — 2026-12-26

- Scans are faster. On a live account `awsherlock scan` took 5.7 seconds instead of 10.0, and 6.0 instead of 12.1 for
  all 22 services, from the command to the result, which was the same:
  - The managed policies of AWS are read in their current version only. Before, IAM sent every old version too. Without
    `iam:ListPolicies` and `iam:GetPolicyVersion` the scan does it as before.
  - The list of trusted certificates is read once and not again for each connection. That used up to 17 seconds of
    computing time in one scan. Every connection is still checked against it.
  - Eight services are read at the same time instead of four. `--max-workers` changes that.
- `/help` shows the six commands for every day, and `/help all` has all of them in groups. The menu begins with the
  same six. No command is gone.
- The screen opens a little sooner, because templates, YAML and Markdown are loaded when they are needed.
- On a long page the question "Which region?" stood behind the menu. Now the menu has it as its title.

## v0.24.0 — 2026-12-26

- `/demo`, or `awsherlock --demo`, opens an example account that comes with the program: findings, workflow files and
  load, without AWS, the repository or a model. `uvx awsherlock --demo` shows it without installing anything.
- Every scan begins with **Start here**, one sentence about what to look at first. `/fix` without a number corrects it.
- `/scan` without a region asks for one and then goes on. Without a sign-in it says which command to type.
- If AWS refuses requests, the page names the managed policies that allow them.

## v0.23.0 — 2026-12-25

- `/evidence 1` saves the evidence of a lead in a folder of its own, to hand it on: a page that works offline, the same
  as JSON, and the commands that correct it. The page is new and says in plain words what the scan saw and
  what it does not show. This replaces `investigate` of v0.20.0.
- `/history` shows how long each finding has been there, what is gone and what came back. With `/keep on` every
  scan of AWS leaves a short note for it, without evidence, and `/keep off` deletes the notes too. This replaces
  the `history` command of v0.20.0, which compared files.

## v0.22.0 — 2026-12-25

- `/goal findings as a table by service` lets the model go on by itself, round after round, until it has what you asked
  for. After five rounds, an error or Esc it waits for `/goal resume`. Models are also told to use the form you
  ask for, such as a table with certain columns.
- Models see what AWS charges after a correction with each finding, so a table with costs needs one look instead of
  one for every finding.
- `/accept 3 public on purpose` takes a finding you live with out of the list for 90 days, or for as many as you
  say. Reports, leads and `/cis` keep it, `/accept` lists what you accepted, and `/accept undo` takes it back. This is
  what `--suppressions-file` did on the command line, now on the screen.

## v0.21.0 — 2026-12-25

- **Everything happens on the screen now.** `leads`, `paths`, `cis`, `fix`, `diff`, `coverage`, `load`, `agent`,
  `claude`, `snapshot`, `profiles`, `whoami` and `guide` are no commands any more. Typing one says where it is on
  the screen. `awsherlock --help` fits on one page.
- For CI, `awsherlock scan` and `awsherlock cicd` stay. They write JSON, or SARIF for `scan`, also without
  `--output`. The JSON and the exit codes did not change. A person who types them in a terminal is sent to the
  screen. HTML reports come from `/report`.
- Not possible in this version: scanning an organization, suppressions, the checks of owners and approvals,
  `history` and `investigate`. They are planned for the screen. `--preview`, `--list-checks`, `--list-services`,
  `--describe-check`, `--measurements-file`, `--stats` and `--verbose` are gone.
- What you typed stands on a raised block with a purple edge, so it is easy to find between the answers.
- `scan` refuses an existing `--report-file` before it asks AWS, with exit code 2.
- Trails without a KMS key for their log files (`AWSH-CT-005`, LOW, in every scan). On request with `rds`:
  databases that do not install minor upgrades by themselves (`AWSH-RDS-004`, MEDIUM) and databases in one
  Availability Zone (`AWSH-RDS-005`, LOW).
- The RDS scan reads Aurora and Multi-AZ DB clusters. Before, they were left out, and `/cis` could say that all
  databases are encrypted without a word about them. This needs `rds:DescribeDBClusters`, which `SecurityAudit`
  includes.
- A database that is encrypted with a key AWS owns is no longer reported as unencrypted.
- `/cis` answers 28 requirements instead of 25. New are 2.2.2, 2.2.4 and 3.5. For 2.2.1 and 2.2.3 it asks for a
  new scan when a saved one is from before clusters were read.
- Making the window smaller keeps the last result in view. Before, this only worked within a second of
  the command. The name of the model is no longer cut off either.
- The README shows the demo as a short clip, and the [walkthrough](walkthrough.md) covers sessions and
  Claude Code. `scripts/draw_demo.py` records the clip again when the screen changes.

## v0.20.0 — 2026-12-25

- Sessions: `awsherlock --resume` lists the earlier ones and `awsherlock --continue` opens the last, with its
  scans, questions, answers and model. `/resume` and `/new` do it on the page. After the first scan the page
  asks once whether it may keep them; without a yes nothing is written. This replaces the single scan that
  `/keep on` kept, and `/last` opens the last session of the profile.
- `/model claude` makes Claude Code the one who answers, after a yes. A question opens Claude Code with
  AWSherlock's tools, and its answer comes back to the page when you leave it with `/exit`.
- `/model` is remembered, so the next start asks the same model. `/model none` forgets it.
- The page has no scrollbar any more. The line below the prompt says when there is more, and the mouse
  wheel and page up and down work as before.

## v0.19.0 — 2026-12-24

- Choosing Claude Code in `/model` no longer leaves the screen for Claude Code, and no longer drops the
  question that was waiting. The page says who can answer here, and `/claude` opens Claude Code.
- Two more checks in every EC2 scan, both LOW: rules in the default security group of a VPC
  (`AWSH-EC2-009`) and a network ACL that lets everybody reach SSH or RDP (`AWSH-EC2-010`). They need one
  more read permission, `ec2:DescribeNetworkAcls`, which `SecurityAudit` includes.
- `efs` is a new service on request. `AWSH-EFS-001` finds file systems without encryption.
- Buckets that accept requests without TLS (`AWSH-S3-006`) and policies attached to a user
  (`AWSH-IAM-017`), both LOW and in every scan. The first one needs `s3:GetBucketPolicy`, which
  `SecurityAudit` includes. Of the policy only two yes-or-no answers are kept.
- `accessanalyzer` is a new service on request. `AWSH-AA-001` says when no analyzer looks for access from
  outside. That kind of analyzer is free.
- `/cis` answers 25 requirements instead of 19. New are 1.14, 1.19, 2.1.1, 2.3.1, 5.2 and 5.5. 5.2 never
  passes, because default network ACLs are not judged.

## v0.18.0 — 2026-12-24

- `/fix` says what AWS charges after a correction, with a price and the page of the service, for example
  that a NAT gateway costs about $38 a month. The README says what a scan costs.
- `/leads` connects ECS too: a service that gives its tasks public addresses and whose containers run with
  a broad role is one lead (`PUBLIC-ECS-SERVICE-BROAD-ROLE`). Scan `iam,ecs` to include inline and custom
  policies.
- `awsherlock investigate` can export the lead about builds that pull requests start. It stopped with
  `UNSUPPORTED_SUPPORTING_CHECK`.
- A lead about a role without an owner is no longer `BLOCKED` when a CodePipeline pipeline uses the role.

## v0.17.0 — 2026-12-24

- Answers are shown while they are written: word by word with the Anthropic API, line by line with
  Kiro, and message by message with Codex and Amazon Bedrock, which hand out nothing smaller. Esc also
  stops a model in the middle of an answer from the Anthropic API.
- `/keep on` keeps the last scan of each profile on this computer, and `/last` opens it after a restart,
  so that `/diff` can compare with it. Nothing is written without it, and `/keep off` deletes it.
- [A walkthrough](walkthrough.md) with the demo files, for a live demo or a first look.
- Settings of the whole account are checked: the password policy (`AWSH-IAM-015`, `AWSH-IAM-016`),
  encryption of new EBS volumes (`AWSH-EC2-007`) and VPC flow logs (`AWSH-EC2-008`). They need four more
  read permissions, all part of `SecurityAudit`: `iam:GetAccountPasswordPolicy`,
  `ec2:GetEbsEncryptionByDefault`, `ec2:DescribeVpcs` and `ec2:DescribeFlowLogs`.
- Seven more services on request: `config`, `ecr`, `ecs`, `eks`, `sqs`, `sns` and `apigateway`, with 15
  checks.
- `/cis` answers 19 requirements instead of 15. New are 1.7, 1.8, 3.3 and 3.7, and 5.1.1 now looks at the
  setting itself.
- `/update` no longer contradicts the notice about a new version. In the first minutes after a release
  some servers of PyPI do not know it yet; AWSherlock now says so instead of "is the newest version" or
  "Update failed".
- Users and the root user are read while AWS still sends the IAM list, not after it.
- Code, pictures and release records of v0.5.1 that nothing used any more are gone.

## v0.16.0 — 2026-12-24

- The root user is checked: access keys (`AWSH-IAM-013`) and a missing second factor (`AWSH-IAM-014`),
  both critical, also as requirements 1.3 and 1.4 in `/cis`. This needs one more read permission,
  `iam:GetAccountSummary`, which `SecurityAudit` includes.
- Policies that only allow writing logs are no longer reported as wildcard resources. Every Lambda
  function has such a policy.
- The notice about a new version no longer comes up to a day late. While PyPI knows of no newer
  version, the screen asks it again after four hours instead of after a day.
- `/coverage` says in plain words which settings could not be checked, why, and what to do about it,
  such as the IAM action to allow. `/coverage s3` shows one service.

## v0.15.0 — 2026-12-24

- The cards beside the conversation no longer flicker. After each line the particles painted over
  their text for up to a second.
- Esc stops a scan, a measurement or a question. Ctrl+C does it too when the line is empty.
- A line typed while something runs waits for its turn instead of being refused.
- The menu completes services, regions, profiles, files, findings and models, and finds commands by
  any part of their name or by what they do. A misspelled command gets a suggestion.
- The up arrow also brings back lines from last time. They are kept on your computer only, and
  `AWSHERLOCK_NO_HISTORY=1` turns that off.
- `/fix 1` works after `/leads`, `/cicd`, `/load` and `/paths` too.
- Pasted text with several lines is taken completely. Before, only its first line was.
- Scans are faster. `awsherlock scan` and `snapshot` read four services at the same time, like the
  screen already did; `--max-workers 1` reads them one after the other as before. IAM users, Lambda
  functions, KMS keys, secrets and DynamoDB tables are read side by side everywhere.
- The progress bar moves with each service that is finished. With several services at the same time
  it stood still until the last one was done.

## v0.14.1 — 2026-12-24

Found by the first scans of a live AWS account.

- IAM users without inline policies are read completely. AWS leaves that field out, which made every
  scan of IAM with such a user incomplete.
- `/paths` says so if the policies of an identity could not be read, and takes a hundredth of a second
  instead of several seconds with the long policies that AWS manages.
- `/cis` no longer passes "Trail log files are validated" if there is no trail.
- Policies of service-linked roles are not reported any more: only AWS can change them.
- A Lambda function whose role was deleted no longer makes the scan incomplete.
- Profiles made with `aws login` work: the library they need is now installed.

## v0.14.0 — 2026-12-24

- `/fix 3` shows how to correct a finding: what to check first, AWS CLI commands, a way back and
  Terraform, with the names of your account. `/fix all` and `awsherlock fix` write all of them as
  Markdown. AWSherlock runs none of them. The agent uses the same commands instead of writing its own.
- `/paths` and `awsherlock paths` find users, roles and groups that could make themselves an
  administrator, for example by attaching a policy or by starting a function with an administrator
  role. They work with saved scans too. The agent can use them.
- `/cis` and `awsherlock cis` arrange findings by 13 requirements of the CIS AWS Foundations Benchmark
  5.0.0. A requirement passes only if the service was read completely.
- `/diff` shows what is new and what is gone since the scan before, or since a file from `/save`.
- The prompt, the command menu and the cards beside a conversation have a look of their own: boxes
  drawn from the same dots as the particles, orange on the left and purple on the right.
- The prompt shows profile, region and model as labels; click one to change it.
- Severity counts and scan progress are dotted bars.
- `/model` finds the AI plans that are signed in on your computer and lists them with their models. A
  number chooses. A question asked before that is sent after the choice.
- Questions through Codex carry far less text: Codex now gets AWSherlock's instructions instead of
  its own coding instructions, skills and sub-agents. A request with the demo data went from 48,000 to
  19,000 characters. Needs Codex 0.179 or newer; older versions work as before.
- Several regions are scanned at the same time in the screen and by the agent, and IAM and S3 only
  once. S3 buckets are read eight at a time everywhere.
- The screen opens sooner because the AWS SDK is loaded after it.
- When a longer step is finished, its result is brought into view.

## v0.13.0 — 2026-12-24

- The screen tells you when there is a new version. It asks PyPI at most once a day, sends nothing
  about you, and never asks in scripts or CI. `AWSHERLOCK_NO_UPDATE_CHECK=1` turns it off.
- New `/update` command: it installs the newest version and closes the screen.
- `awsherlock --update` now installs the newest release with all of its dependencies. Before, it
  installed unreleased code from GitHub main; that is now `awsherlock --update-main`.

## v0.12.1 — 2026-12-23

- The particles start moving as soon as the screen opens. They stood still for about two seconds.

## v0.12.0 — 2026-12-23

- The screen is redesigned after the way other terminal harnesses work. The bar at the top is
  gone. It opens on the title with the prompt in the middle, and turns into a conversation with
  the first command.
- The particles now cover the whole terminal and flow in one smooth swirl, 24 frames a second.
  With the first command the title crumbles away and the particles fade behind the answer. They
  stay out of the way of text, speed up while something is being worked on and slow down while
  you read.
- The page follows a changed window size at once, and repairs itself when a terminal drops part
  of the picture.
- Scans and questions show what is happening: a spinner, the current step, finished steps, a
  progress bar for scans and the time so far.
- What you type sits on a raised block with a purple edge. The prompt shows the profile, region
  and model below the text, and the command menu opens right above it.
- From 124 columns on, a side column shows the account, model, findings, leads and what was
  checked only partly.
- `/clear` returns to the opening page.

## v0.11.0 — 2026-12-23

- The screen uses the whole terminal. From about 135 columns on, the opening picture reaches
  both edges, lists show one item per line and details sit side by side. Smaller terminals keep
  the former layout.
- New `/theme dark` and `/theme light`. The switch also recolors what is already on the page,
  and the choice is remembered.
- Load charts on neighboring lines no longer touch.
- The README opens with the moving title and shows one readable picture per topic.

## v0.10.1 — 2026-12-23

Found by running the harness against a local AWS emulator:

- An ordinary scan now connects EC2 instances and Lambda functions to their exact IAM role.
  Before, this needed `--identity-governance`, so the screen, the agent and a plain scan never
  showed the Lead for a public instance with a broad role. The EC2 scan now also reads
  `iam:GetInstanceProfile`; without that permission the gap is reported.
- AWSH-IAM-003 no longer reports a wildcard that AWS requires below one named resource, such as
  `arn:aws:s3:::my-bucket/*` or the streams of one log group. Such roles no longer count as
  broad in Leads either.
- `/leads` explains an empty list correctly when the related services were scanned.
- `scripts/seed_emulator.py` fills a local emulator with safe and unsafe resources. See
  [testing against an emulator](emulator.md).

## v0.10.0 — 2026-12-23

**The harness release.** It contains everything prepared as v0.6.0, which was not published
on its own.

- New `awsherlock load` command and `/load` page: 14 days of load for Lambda, DynamoDB, RDS,
  EC2 Auto Scaling and CodeBuild, with seven checks for refused requests, close limits,
  forecasts, growth and missing scaling. Resources with a security finding are marked. It uses
  only metric reads that fall under CloudWatch's free requests, and says how many it made.
- `pip install awsherlock` now installs the whole harness, including the agent and the MCP
  server. The old `[agent]` and `[mcp]` extras still work and add nothing.
- The README is now a short introduction. Its former content is in the
  [reference](reference.md).
- Questions can use a plan you already pay for: `awsherlock agent --provider codex` (ChatGPT)
  or `--provider kiro`, and `/model codex` or `/model kiro` in the screen. `awsherlock claude`
  and `/claude` open your own Claude Code with the read-only tools attached. AWSherlock never
  reads your sign-in. Tried with one real question through Codex, on demo data.
- The agent now reads leads before it answers what is riskiest or comes first.
- New `awsherlock cicd` command and `/cicd` page: five checks for GitHub Actions workflow
  files, read locally without a GitHub token. With an AWS profile it also shows what each
  workflow's role can do.
- New opt-in services `codebuild` (four checks) and `codepipeline` (two checks), and the Lead
  `PIPELINE-ENTRY-BROAD-ROLE` for builds a pull request can start with a broad role.
- CodeBuild returns plaintext variable values. AWSherlock keeps only names; a test plants a
  value and checks every output for it.
- `agent` and `mcp` accept `--workflows FOLDER`.
- New dependency: PyYAML 6.
- Typing `awsherlock` alone in a terminal now opens an interactive screen with slash
  commands, numbered findings and leads, saved snapshots, HTML reports and optional
  questions. Scans and reading need no model. In scripts and pipes the help text is
  unchanged.
- The screen opens with an orange AWS and a purple SHERLOCK that collide in the S they
  share, drawn from dots on a paper background. The dots flow into the S while the picture
  is in view; set `TEXTUAL_ANIMATIONS=none` to keep it still.
- New dependency: Textual 8, loaded only when the screen opens. Rich must now be 14.2 or
  newer.
- New `awsherlock agent` command: ask a question about an account or a saved snapshot,
  or hold a conversation. A Claude model chooses read-only scans and answers with check
  IDs. It runs on Amazon Bedrock, or on the Anthropic API with `--provider anthropic`.
- New `awsherlock mcp` command: Kiro, Codex and other MCP clients can use the same seven
  read-only tools with their own model.
- Every other command behaves as before, and no model is called until you choose one.
- Findings still come only from the existing checks. `awsherlock agent` itself compares cited IDs
  with scan results and prints coverage gaps, whether or not the model mentions them.
- Tested with scripted model responses, demo data and one live question through Codex. It has
  not been run against a live AWS account.
- Each `awsherlock agent` question is limited to 15 model turns, 3 scans and 200,000 tokens.

## v0.6.0 — not published separately, part of v0.10.0

**Visual report release.** Presentation only. Scan JSON, Lead v2, Evidence Pack v1, snapshot, diff and Lead
Delta contracts are unchanged. The report stays one offline file with inline
CSS, JS and SVG, no external fonts, libraries or images.

- Investigation Graph is split into two tabs. **Architecture** shows the
  resources and configuration relationships that investigations refer to, in
  lanes (compute, identity, data, AI, monitoring). **Review paths** shows the
  evidence behind one investigation in columns. Neither view claims an attack
  path; the legend and every detail panel say so.
- Edge styles separate observed (solid), inferred (dashed) and coverage
  limitation (dotted). Selecting a node opens a detail panel with connections.
  Arrow keys move between nodes and tabs follow the ARIA tabs pattern.
- Review paths is a tree: the investigation on top, resources below it, each
  resource's findings nested under it, joined by orthogonal rails so no line
  crosses a card or another line. Resource-to-resource relationships are drawn as
  brackets on the right. Architecture orders cards inside each lane by their
  neighbours to keep connections short.
- Architecture fans connection points out along each card side and replaces a
  pile of identical inline labels with one summary line when there are more than
  three edges. The stat counters finish even when the page opens in a background
  tab or is printed right away.
- Tables no longer split headers or status badges inside a word when the page is
  zoomed or narrow ("Resour/ces", "COMPLE/TE"). Only long identifiers and ARNs
  still wrap anywhere; the table scrolls sideways when it must.
- Responsive sweep at 320–1600 px: Architecture sizes itself to its container and
  redraws on resize, Review paths drops its fixed minimum width, narrow screens
  get a "scroll sideways" hint, the hero stacks below 900 px, service tiles go
  two per row on phones with scaling icons, and long condition codes break after
  underscores instead of mid-word.
- Inline cloud-and-magnifier favicon (a `data:` URI, no external file).
- AWS Architecture Icons for 11 services, embedded as inline SVG, plus a generic
  fallback and AWS-style category colors. Color is never the only signal; labels
  name each service. See the [third-party notices](third-party-notices.md).
- Motion: one hero scan sweep, counting stat tiles, filling severity bars, and a
  staged reveal of graph nodes and edges. All motion is opt-in through
  `prefers-reduced-motion: no-preference` and is removed in print.
- Layout fixes inside the existing visual identity (mono type, purple frames,
  orange offset shadows): the Investigation Graph now sits right after the Leads,
  the nav gains a "Graph" link, the footer moves to the end of the page, findings
  show their service icon, and a severity distribution bar sits above the counts.
  Screenshots are in `docs/assets/`.
- New synthetic `examples/demo-investigation-snapshot.json` (two Leads) built by
  `scripts/build_investigation_demo.py`. `examples/demo-report.html` was
  regenerated because the report now carries the inline icon sprite.
- The release smoke check accepts the report's inline `data:` favicon and still
  rejects any remote asset.
- The terminal banner's right ear is one continuous line again. A row that was two
  characters short had shifted its tip.
- Tests cover newer botocore releases, which retry expired tokens. Attempts stay
  bounded and the affected coverage stays incomplete. Scanner code is unchanged.

## v0.5.1 — 2026-10-21

**Substantial feature release under a patch version number.** The package
version changed by maintainer direction; the complete investigation scope is
retained. No Finding severity, Lead ID or public schema version was renamed to
match the package version.

- Evidence-Aware Investigation Engine over all five existing Lead patterns,
  stable evidence references, observed/inferred/unknown conditions, coverage
  gates, explicit assumptions and recommended manual actions.
- Contextual review priority with bounded 0–7 scoring and explained factors,
  PROVISIONAL assessments and BLOCKED identity conflicts. No effective-IAM,
  internet-reachability, exploitability or asset-criticality assumptions.
- `investigate --contextual` JSON/standalone HTML, optional exact Lead selection,
  interactive offline SVG graph and accessible text evidence. Existing scoped
  scan HTML keeps all prior sections and adds the investigation view.
- Graph improvements prioritize high urgency under limits, balance node kinds,
  index Finding/resource joins and highlight search results without rebuilding
  the graph. Standalone print preserves access to all evidence details.
- Scope coverage reuses bounded Coverage Intelligence diagnostics across all
  services. Additional throttling/timeout errors are sanitized; retry settings
  stay inherited. Synthetic retry tests make no AWS calls.

Snapshot v1/v2, Lead Delta, Evidence Packs, existing scan JSON, CLI thresholds
and v0.5.0 workflows remain compatible. Tests, read-only validation infrastructure,
release checks and documentation are expanded. Browser execution remains subject
to local IPC permissions; live AWS results are not claimed. See
[release notes](releases/v0.5.1.md).

Final readiness work adds optional pinned Ruff/Black development tools and
shared configuration without changing runtime dependencies. All Ruff findings
are resolved and Black formatting passes across 162 Python files. Shared pytest
fixture registration preserves the same providers and scopes for all 1773 tests.
After access was enabled, an independent full suite passed **1779 tests**,
including eight Chrome browser cases. Visual review found and fixed standalone
graph-control overflow; 375px/1440px regressions cover long investigation titles.
Strict Twine verification passed.

## v0.5.0

Evidence-aware Lead Delta, minimized Investigation Evidence Packs, AgentCore
production-routing context and offline Coverage Intelligence. Historical release
details remain in [v0.5.0 notes](releases/v0.5.0.md).

## v0.4.0 — 2026-10-09

Opt-in Amazon Bedrock checks, snapshot v2 with relationships, five kinds of leads, the investigation report and
`--max-workers`. See the [v0.4.0 notes](releases/v0.4.0.md).

## v0.3.0 — 2026-09-24

Five opt-in checks: public RDS snapshots, RDS encryption and public access, GuardDuty detectors, and point-in-time
recovery of DynamoDB tables.

## v0.2.0 — 2026-09-23

`diff`, `history` and `leads` from saved scans, suppressions that expire, exit thresholds for automation, SARIF, and
CloudTrail coverage of reads and writes.

## v0.1.15 — 2026-09-22

`scan --preview`, and reasons for the facts a CloudTrail check is missing.

## v0.1.10 — 2026-09-17

Opt-in identity governance with owners and approvals, and selection by check, account, OU and resource.

## v0.1.5 — 2026-09-16

Several regions in one scan, coverage for each region, a check of the expected account, timeouts, and snapshots saved
during a scan. v0.1.0 was the first release.
