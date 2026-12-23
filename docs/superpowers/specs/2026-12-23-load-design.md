# Load growth and scaling (v0.10)

Status: built on 2026-12-23. Not yet run against a live AWS account.

## The question

Where is load growing, what is close to a limit, and can it scale? And is that same resource
also a security risk?

## What is measured

The last 14 days, per region, for resources that exist now:

| Service | Measured | Limit it is compared with |
| --- | --- | --- |
| Lambda | Invocations, throttles, longest run, functions running at once | Account and reserved concurrency, timeout |
| DynamoDB | Read and write units per second, throttled requests | Provisioned capacity, or the auto scaling maximum |
| RDS | CPU, connections, storage | Allocated storage, or the storage autoscaling maximum |
| EC2 Auto Scaling | Group size and CPU | Maximum group size |
| CodeBuild | Builds and time in the queue | None |

Growth compares the last 7 days with the 7 before. A forecast is a straight line through the
daily peaks. It is reported only with at least 10 days of data and a clear trend, and is
called an estimate.

## Decisions

- **Cost.** `GetMetricData` is always charged. `GetMetricStatistics` is not in the list of
  always-charged operations, so one million requests a month are free
  ([pricing](https://aws.amazon.com/cloudwatch/pricing/)). AWSherlock uses the second, limits
  a run to 50 resources per service and prints the number of requests it made.
- **Permission.** `SecurityAudit` does not allow `cloudwatch:GetMetricStatistics`. A missing
  permission is reported as a gap, never as "no load".
- **Separate from security findings.** Load checks have their own IDs and report, like
  workflow checks. They join security findings only by exact ARN.
- **Measurements can be saved** and evaluated again without AWS, like snapshots.

## Not evaluated

Causes, cost, spikes shorter than the measured interval, other service quotas, DynamoDB
indexes, scheduled scaling, ECS and EKS.
