# Checks for all AWS services that matter

2026-12-30. The order was approved by the owner of the project. Nothing is published until every wave is done.

## Why

A comparison with the lists of Prowler (687 checks for AWS), cloud-audit (110) and ScoutSuite showed four real gaps and
about 40 services that AWSherlock does not know. The aim is not their number. It is that a person can say "my account
was looked at" and still find the three things that matter.

## What gets a check

A setting gets a check if one of these is true:

1. Somebody from outside can get in, read or write.
2. Somebody inside can get rights that nobody gave them.
3. A secret lies where many can read it.
4. It cannot be undone, such as a key that is about to be deleted.
5. AWS itself calls it critical or high, and a person can act on it.

Tags, a log for each service, redundancy and cost do not. A check that fires in nearly every account is LOW or left out.

Each check says in plain words what is wrong, what can happen, how to correct it and what it did not look at. It reads
settings only, and `SecurityAudit` allows the read. Where a role is involved, the page of `/role` shows it.

## Waves

| Wave | What |
| --- | --- |
| 1. Our gaps | Own policies that allow everything, buckets opened by an ACL, more ports, more ways to become administrator |
| 2. Open doors | Public EBS snapshots, AMIs and SSM documents, services without a source in resource policies, guests of Cognito, CloudFront without its bucket |
| 3. AI agents | Roles and tools of Bedrock agents and AgentCore on `/role`, inbound authorization, network |
| 4. Data | OpenSearch, Redshift, ElastiCache, MemoryDB, DocumentDB, Neptune, MSK, MQ, DMS, Glue, Kinesis |
| 5. The edge | CloudFront, load balancers, WAF, Route 53, ACM, Transfer Family, VPC endpoints |
| 6. Compute and delivery | Launch templates, Batch, Beanstalk, SageMaker, EMR, Step Functions, EventBridge, CloudFormation, App Runner, Lightsail |
| 7. Guards and accounts | Organizations, Security Hub, Inspector, Macie, Backup, Roles Anywhere, SES, user pools of Cognito, WorkSpaces |

A small service is one file in `src/awsherlock/services`: what it reads, its checks, its corrections and the permissions.
Before, it touched about 30 files. `scripts/update_service_docs.py` writes its documentation and every count, and
`tests/aws_answers.py` holds each request and answer of a test against AWS's own definition.

## How each wave is proven

- Tests with answers in AWS's own shape, a wrong and a right setting for every check.
- An emulator where it knows the service, and the invented company of the trials: no earlier finding may get lost, and no
  correct setting may be reported.
- A live account, for reading only, before the version is published. That needs a sign-in of the owner.
- Time and number of requests of a default scan. New services are opt-in, and `/scan all` reads them.
