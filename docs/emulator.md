# Test against an emulator

You can run the whole harness against an AWS emulator on your own computer. It costs nothing and
never reaches a real account. This guide uses [moto](https://docs.getmoto.org/), which needs no
account and no Docker.

Start the emulator in one terminal:

```bash
pipx install "moto[server,all]"
MOTO_IAM_LOAD_MANAGED_POLICIES=true moto_server -H 127.0.0.1 -p 5055
```

In a second terminal, in a clone of this repository, point AWS tools at it and fill it with safe
and unsafe resources:

```bash
export AWS_ENDPOINT_URL=http://127.0.0.1:5055 AWS_DEFAULT_REGION=eu-west-1
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_CONFIG_FILE=none
python scripts/seed_emulator.py
awsherlock
```

In PowerShell, set each variable with `$env:NAME = 'value'`. The seed script needs `boto3` and
refuses an endpoint that is not on your computer. Then try `/scan`, `/leads` and `/load`.

## What to expect

- `/leads` shows a public instance that allows IMDSv1 and runs with `AdministratorAccess`.
- `report-role` reads one bucket and must have no finding.
- Containers, queues, topics and APIs come once as they should be and once not. `team/app`, `orders`,
  `alerts` and `GET /mine` must have no finding.
- One of two EFS file systems is not encrypted. Of two network ACLs, only the one that allows SSH before it
  refuses it is a finding.
- `/scan ec2,ssm,cloudfront,sqs` finds one public snapshot, the document `public-setup`, a distribution whose bucket is
  gone and the queue `uploads-of-anybody`. `own-setup`, `uploads` and the distribution of `shop-pages` are as they should be.
- `/scan iam,lambda,agentcore` finds the gateway `tools-for-anybody`, and `/role webhook-role` says that strangers can call
  its function through that gateway. The gateway `tools` asks who calls and has no finding.
- `/paths` shows that `release-user` can start a function with an administrator role and replace the
  code of one that has such a role. `report-role` must not be there.
- The planted values `PLANTED-SECRET-1` to `5` must not appear in any output.

## What the emulator cannot show

Checked with moto 5.2.7 on 2026-12-23. AWSherlock reports each of these as not checked:

- Lambda function URLs and the account's concurrency limit are not supported.
- The account-wide S3 public access setting cannot be reached.
- With managed policies loaded, IAM answers contain AWS policies without a name, so IAM coverage
  is partial.
- CodeBuild webhooks cannot be created, so AWSH-CB-001 cannot appear.
- Identity pools have no roles, so AWSH-COGNITO-001 cannot appear.
- AgentCore has no resource policies, code interpreters and browsers, so AWSH-AGENTCORE-003 and 005 cannot appear.

An emulator does not prove that a real account behaves the same way.
