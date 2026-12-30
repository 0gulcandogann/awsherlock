# Real-AWS validation matrix

[README](../README.md) · [Checks and permissions](reference.md#checks-and-permissions)

Updated 2026-10-09 from the collectors, rules, snapshot fact allowlist and
evaluation pipeline. There are 99 registered checks: 51 default, six opt-in
IAM governance checks, three opt-in RDS checks, one opt-in GuardDuty check,
one opt-in DynamoDB check, two opt-in Bedrock checks, four opt-in CodeBuild checks,
two opt-in CodePipeline checks and 17 opt-in checks of AWS Config, ECR, ECS, EKS, SQS, SNS, API Gateway, EFS and Access Analyzer. A bounded v0.3.0 live pilot exercised empty RDS and
DynamoDB listings plus an absent GuardDuty detector in one account/region; the
GuardDuty case produced `AWSH-GD-001` with complete coverage and matched offline
replay. Other check scenarios and resource-dependent positive/negative pairs
remain **UNTESTED** in real AWS. Mocked tests and the historical LocalStack
exercise are separate evidence.

In the tables, positive means the named check produces a finding on the selected
resource; negative means it produces no finding after its applicable facts were
successfully evaluated. Negative does not mean the resource/account is secure.
Inspect snapshot facts as well as finding evidence: findings usually contain only
the matching subset. Evidence identity is check ID + account + region + resource
ID/ARN; access-key resources use sanitized user/key ordinals, never key IDs.

## Permission bundles

Every row requires its service discovery bundle plus the listed detail reads.
These are actions used by the current collector, not a deployable least-privilege
policy. Resource restrictions, trust, SCPs, boundaries and explicit denies can
still block reads. Check selection restricts evaluation, not collection, so
`--checks` does not reduce the collector's permission requirements.

| Bundle | Required discovery/read actions |
| --- | --- |
| S3 | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`; account context also reads `s3:GetAccountPublicAccessBlock` once per collection using S3 Control GetPublicAccessBlock |
| IAM | `iam:GetAccountAuthorizationDetails`; default IAM collection also reads `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:GetAccountSummary`, `iam:GetAccountPasswordPolicy`, and `iam:ListPolicies` with `iam:GetPolicyVersion` where they are allowed |
| EC2 | `ec2:DescribeSecurityGroups`, `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:GetEbsEncryptionByDefault`, `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`, `ec2:DescribeNetworkAcls`, `iam:GetInstanceProfile` |
| Lambda | `lambda:ListFunctions` |
| Secrets | `secretsmanager:ListSecrets` |
| CloudTrail | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`; detail reads use the trail home region |
| KMS | `kms:ListKeys`, `kms:DescribeKey` |
| RDS (opt-in) | `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBClusterSnapshotAttributes`, `rds:DescribeDBInstances`, `rds:DescribeDBClusters` |
| GuardDuty (opt-in) | `guardduty:ListDetectors`, `guardduty:GetDetector` |
| DynamoDB (opt-in) | `dynamodb:ListTables`, `dynamodb:DescribeContinuousBackups` |
| CodeBuild (opt-in) | `codebuild:ListProjects`, `codebuild:BatchGetProjects`, `iam:ListAttachedRolePolicies` |
| CodePipeline (opt-in) | `codepipeline:ListPipelines`, `codepipeline:GetPipeline`, `iam:ListAttachedRolePolicies` |
| AWS Config (opt-in) | `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus` |
| ECR (opt-in) | `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`, `ecr:GetRegistryScanningConfiguration` |
| ECS (opt-in) | `ecs:ListClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `ecs:DescribeTaskDefinition`, `iam:ListAttachedRolePolicies` |
| EKS (opt-in) | `eks:ListClusters`, `eks:DescribeCluster` |
| SQS (opt-in) | `sqs:ListQueues`, `sqs:GetQueueAttributes` |
| SNS (opt-in) | `sns:ListTopics`, `sns:GetTopicAttributes` |
| API Gateway (opt-in) | `apigateway:GET` |
| EFS (opt-in) | `elasticfilesystem:DescribeFileSystems` |
| Access Analyzer (opt-in) | `access-analyzer:ListAnalyzers` |
| Governance | IAM bundle; `iam:ListRoleTags`, `iam:ListUserTags` when tags are absent from authorization details; `iam:GetPolicy`, `iam:GetPolicyVersion` for unresolved managed-policy joins; workload context uses `lambda:ListFunctions`, `ec2:DescribeInstances`, `iam:GetInstanceProfile` |

Single-account authentication resolves `sts:GetCallerIdentity`; cross-account
access requires `sts:AssumeRole` and role trust. Organization discovery uses
`organizations:ListAccounts`; `--ous` additionally uses paginated
`organizations:ListChildren`. These are scope prerequisites, not security checks.

## S3 — bucket configuration

| Check | Finding trigger / evidence | Detail permission | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-S3-001 | Missing/incomplete `public_access_block`; account and combined safeguards included when known | `s3:GetBucketPublicAccessBlock` | Any bucket flag false or absent / all four bucket flags true. Also verify incomplete bucket with all account flags true still produces the bucket finding, with combined flags true | Bucket safeguard indicator; logical OR combines account/bucket flags. Does not prove anonymous access; ACLs/access points/object requests are not inspected |
| AWSH-S3-002 | `encryption` absent or contains an unrecognized algorithm | `s3:GetEncryptionConfiguration` | Absent default or unknown algorithm / AES256, aws:kms or aws:kms:dsse | AWS automatic upload encryption does not establish existing object encryption or key usability. If AWS cannot supply the positive configuration, record that scenario untested; synthetic evidence is separate |
| AWSH-S3-003 | `versioning` is not Enabled | `s3:GetBucketVersioning` | Absent or Suspended / Enabled | Configuration only; retention/recovery is not tested |
| AWSH-S3-004 | `logging` has no destination | `s3:GetBucketLogging` | No destination / configured destination | No delivery verification or alternative logging evaluation |
| AWSH-S3-005 | `policy_public` is true | `s3:GetBucketPolicyStatus` | IsPublic true / false or confirmed NoSuchBucketPolicy | AWS policy classification; no downloaded policy analysis or effective-access proof |
| AWSH-S3-006 | `tls_only.enforced` is false | `s3:GetBucketPolicy` | No policy / a Deny for everybody and `s3:*` without `aws:SecureTransport`, on the bucket and its objects | Only two yes-or-no answers about the policy are kept; other ways to force TLS are not recognized |
| AWSH-S3-007 | `public_acl` is not empty | `s3:GetBucketAcl` + S3 bundle | READ for AllUsers / the owner only, or public ACLs ignored by the bucket or the account | ACLs of single objects are not read |

## IAM — default configuration

| Check | Finding trigger / evidence | Detail permission beyond IAM bundle | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-IAM-001 | `attached` contains AWS-managed AdministratorAccess | None | Direct AdministratorAccess attachment / task-specific policy | Direct attachments; group findings are on groups by default. No effective-permission simulation |
| AWSH-IAM-002 | Allow `statements` contain wildcard (* or ?) actions or NotAction | None | Allow s3:* or NotAction / exact Allow action | Conditions, denies, boundaries and SCPs are not simulated; default managed-policy version and inline policies |
| AWSH-IAM-003 | Allow `statements` contain wildcard resources or NotResource | None | Allow Resource * or NotResource / exact supported resource ARN | Statements that only write logs are skipped, and those whose actions accept no resource by the AWS service reference |
| AWSH-IAM-004 | `console_mfa`: console profile exists and no MFA device | `iam:GetLoginProfile`, `iam:ListMFADevices` | Console user without MFA / registered MFA or no login profile | IAM users only; federated/SSO MFA is not assessed. AWSH-IAM-014 covers the root user |
| AWSH-IAM-005 | `key_age`: active key older than 90 days | `iam:ListAccessKeys` | Active key age 91 days / age 90 days or inactive | Age at collection; no credential material exported; cannot accelerate real AWS age with a mocked clock |
| AWSH-IAM-006 | `key_stale`: active key unused over 90 days; never-used key uses creation age | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` | Last use 91 days ago or never-used age 91 / last use or never-used age at most 90 | Metadata review indicator; inactive keys skipped, no proof that retirement is safe |
| AWSH-IAM-013 | `root_keys`: the root user has access keys | `iam:GetAccountSummary` | Root user with a key / without | The summary counts keys, active or not; their age and use are not read |
| AWSH-IAM-014 | `root_mfa`: the root user can sign in and has no MFA device | `iam:GetAccountSummary` | Root password without MFA / with MFA, or no root password | The kind of device is not read |
| AWSH-IAM-015 | `password_policy`: fewer than 14 characters | `iam:GetAccountPasswordPolicy` | No policy, or length 13 / length 14 | Applies to IAM users only; whether any has a password is not considered |
| AWSH-IAM-016 | `password_policy`: fewer than 24 passwords remembered | `iam:GetAccountPasswordPolicy` | No reuse prevention / 24 | Applies to IAM users only |
| AWSH-IAM-017 | `attached` or `statements` of a user is not empty | `iam:GetAccountAuthorizationDetails` | User with a policy of its own / user with groups only | What the policies allow does not matter |
| AWSH-IAM-018 | `trust`: everybody, or GitHub without a named owner | None | `repo:*`, no `sub` condition or principal `*` / `repo:acme/shop:*` | Whether the GitHub owner still exists is not checked; other identity providers are not judged |
| AWSH-IAM-019 | `trust`: GitHub with a wildcard for the repository | None | `repo:acme/*` / `repo:acme/shop:*` | Who may write to those repositories is not known |
| AWSH-IAM-020 | `trust`: another account and no condition | None | Account root or role of another account / with `sts:ExternalId` or `aws:PrincipalOrgID` | Whether the account is yours or a vendor's is not known |
| AWSH-IAM-021 | `statements` allow `*` on `*` without a condition | None | `Action: *` / `s3:*`, with a condition, or a managed policy that nobody has | Boundaries and organization policies are not judged here; `/paths` knows boundaries |

## EC2 — regional configuration

| Check | Finding trigger / evidence | Detail permission (in EC2 bundle) | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-EC2-001 | `ingress` allows internet-wide TCP SSH 22 or all protocols | `ec2:DescribeSecurityGroups` | TCP 22 from 0.0.0.0/0, then ::/0 / restricted CIDR or no port 22 | Port ranges supported; no routing/NACL/application reachability test |
| AWSH-EC2-002 | `ingress` allows internet-wide TCP/UDP RDP 3389 or all protocols | `ec2:DescribeSecurityGroups` | TCP/UDP 3389 from either internet-wide CIDR / restricted CIDR | Configuration only; verify protocol -1 and ranges separately |
| AWSH-EC2-003 | Internet-wide `ingress` includes database ports 1433,1521,3306,5432,6379,9042,9200,27017 | `ec2:DescribeSecurityGroups` | TCP/UDP range including 5432 from internet / private CIDR or range excluding listed ports | Fixed port list; does not identify running databases |
| AWSH-EC2-004 | `metadata`: endpoint enabled and tokens optional | `ec2:DescribeInstances` | HttpEndpoint enabled + HttpTokens optional / tokens required or endpoint disabled | Metadata configuration; no SSRF/exploit verification |
| AWSH-EC2-005 | Nonempty `addresses` with public IPv4/global IPv6 | `ec2:DescribeInstances` | Public IPv4 or global IPv6 / no public addresses | Address assignment does not prove ingress reachability |
| AWSH-EC2-006 | `encrypted` is false | `ec2:DescribeVolumes` | Unencrypted volume / encrypted volume | Volume configuration; key permissions, snapshots and guest data not inspected |
| AWSH-EC2-007 | `ebs_default_encryption` is false | `ec2:GetEbsEncryptionByDefault` | Setting off / on | One finding per region; existing volumes are AWSH-EC2-006 |
| AWSH-EC2-008 | `flow_logs` is false | `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs` | VPC without an active flow log / with one | Logs of subnets and interfaces do not count; delivery and traffic type are not judged |
| AWSH-EC2-009 | `default_rules`: any inbound or outbound rule | `ec2:DescribeSecurityGroups` | Default group as AWS creates it / without rules | Whether anything uses the group is not read |
| AWSH-EC2-010 | `remote_admin`: the lowest rule about TCP 22 or 3389 and any address allows it | `ec2:DescribeNetworkAcls` | Own ACL that allows everything / that refuses the port first | Default ACLs are left out; security groups are not considered |
| AWSH-EC2-011 | `ingress` for `0.0.0.0/0` or `::/0` covers a listed port | EC2 bundle | TCP 2375 / a private range, HTTPS, or UDP on a TCP service | Routes, network ACLs and what listens there are not known |
| AWSH-EC2-012 | `public` snapshot | `ec2:DescribeSnapshots` | Shared with all / private or shared with single accounts | Only public ones are listed, so others are not resources of the scan |
| AWSH-EC2-013 | `public` image | `ec2:DescribeImages` | Shared with all / private or shared with single accounts | Only public ones are listed; what is in an image is not read |

## Lambda and Secrets Manager — regional configuration

| Check | Finding trigger / evidence | Detail permission | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-LAMBDA-001 | `urls` contains auth NONE | `lambda:ListFunctionUrlConfigs` + Lambda bundle | Unauthenticated URL, including alias / AWS_IAM URL or no URLs | Resource policies and actual invocation access not evaluated |
| AWSH-LAMBDA-002 | `role_policies` contains AWS-managed AdministratorAccess or PowerUserAccess | `iam:ListAttachedRolePolicies` + Lambda bundle | Execution role with either policy / task-specific attachment | Inline/custom policies require separate IAM review; no permission simulation |
| AWSH-LAMBDA-003 | `runtime` has deprecated true | Lambda bundle | Runtime deprecated in local catalogue on evaluation date / recognized nondeprecated runtime | Catalogue dated 2026-09-15; compare current AWS schedule independently. Images/unknown runtimes remain incomplete; do not create obsolete runtimes merely for the pilot |
| AWSH-SECRET-001 | `rotation` is false | Secrets bundle | Rotation disabled / enabled | No rotation execution or secret-value read |
| AWSH-LAMBDA-004 | `secret_like_names` is not empty | Lambda bundle, and `kms:Decrypt` for variables with a key of your own | Variable `DB_PASSWORD` / `STAGE` or `TOKEN_URL` | Names only; what the variable holds is never kept |
| AWSH-LAMBDA-005 | Allow `policy` has broad principal and no condition | `lambda:GetPolicy` + Lambda bundle | Principal `*` / an account, a service with its source, the statement of a function URL, or no policy | Policies of versions and aliases are not read |
| AWSH-LAMBDA-006 | `open_services` is not empty | `lambda:GetPolicy` + Lambda bundle | `s3.amazonaws.com` alone / with `aws:SourceArn`, `aws:SourceAccount` or an organization | Whether the service can act for others at all is not known for each service |
| AWSH-SECRET-002 | Allow `policy` has broad principal and no condition | `secretsmanager:GetResourcePolicy` + Secrets bundle | Broad Allow principal / restricted principal or confirmed no policy | Conditions/denies not simulated; never retrieve secret values |
| AWSH-SECRET-003 | Custom-key `encryption` state is not Enabled | `kms:DescribeKey` + Secrets bundle | Custom key Disabled / Enabled or AWS-managed default | Key state only; no decrypt/permission test |

## CloudTrail and KMS — regional configuration

| Check | Finding trigger / evidence | Detail permission | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-CT-001 | Regional summary `usable_trail` false | CloudTrail bundle | No visible usable trail / logging trail without reported delivery error covering selected region and including management events | Summary resource uses account ID. Organization/shadow trails included; no Lake, actual delivery or retention proof. Unknown trail facts must not become a confirmed absence |
| AWSH-CT-002 | `trail_settings`: multi-region or global-service-event flag false | CloudTrail bundle | Either flag false / both true | Configuration per trail, not complete coverage of all regions |
| AWSH-CT-003 | `trail_settings`: LogFileValidationEnabled false | CloudTrail bundle | Validation disabled / enabled | No delivered-log integrity verification |
| AWSH-CT-004 | `management_events` false or known `management_excluded_sources` nonempty | CloudTrail bundle | Management events excluded, or supported KMS/RDS Data API source exclusions / management included with known empty source exclusions | Basic and supported advanced selectors only; read/write restrictions can remain. Unknown restrictive shapes remain partial; old positive facts without source context cannot complete evaluation |
| AWSH-CT-005 | `kms_encrypted` is false | `cloudtrail:DescribeTrails` | Trail without / with a KMS key | Only whether there is a key; its policy is not checked |
| AWSH-KMS-001 | Eligible `rotation` has enabled false | `kms:GetKeyRotationStatus` + KMS bundle | Enabled customer-managed symmetric AWS_KMS encryption key with rotation off / rotation on | AWS-managed/imported/asymmetric/disabled keys outside automatic-rotation scope; absence of finding on excluded keys is not a tested negative |
| AWSH-KMS-002 | Customer-key Allow `policy` contains broad principal and no condition | `kms:GetKeyPolicy` + KMS bundle | Broad Allow principal / restricted principal or standard account-root delegation | Resource * alone does not trigger. Conditions/denies not simulated; AWS-managed policies skipped |

## RDS — opt-in snapshot sharing and DB instance encryption

Select `--services rds` and a region. The first check reads account-owned manual DB-instance and Aurora/DB-cluster snapshots. The second reads non-cluster RDS DB instances. Both report configuration indicators; neither observes data access.

| Check ID | Positive | Reads | Positive / negative fixture | Limits |
| --- | --- | --- | --- | --- |
| AWSH-RDS-001 | `restore` attribute includes `all` | RDS bundle | Manual DB and cluster snapshot with `all` / each with private restore values | Missing attributes and denied reads are incomplete coverage, never PASS; automated/shared snapshots and general DB public access are outside scope |
| AWSH-RDS-002 | `StorageEncrypted` is false and `StorageEncryptionType` is not `sse-rds` | `rds:DescribeDBInstances`, `rds:DescribeDBClusters` plus RDS bundle | Unencrypted instance and cluster / encrypted, also with a key AWS owns | Key policies, transit and backups are not checked; never tried on a live database |
| AWSH-RDS-003 | `PubliclyAccessible` is true | `rds:DescribeDBInstances` plus RDS bundle | PostgreSQL/MySQL instance with true / false | Public setting is an indicator, not proven internet reachability; security groups, routes, subnet gateways and DNS unverified; missing flag and old facts remain incomplete |
| AWSH-RDS-004 | `AutoMinorVersionUpgrade` is false | `rds:DescribeDBInstances` | Setting off / on, RDS Custom | The setting of an Aurora cluster is not read; never tried on a live database |
| AWSH-RDS-005 | `MultiAZ` is false | `rds:DescribeDBInstances`, `rds:DescribeDBClusters` | One zone / several, RDS Custom | One zone can be fine for a test database; never tried on a live database |

## GuardDuty — opt-in regional detector posture

Select `--services guardduty` and one or more explicit regions. The check reads
only detector IDs and their enabled/disabled status. It does not assess
optional protection plans or infer protection in other Regions.

| Check ID | Positive | Reads | Positive / negative fixture | Limits |
| --- | --- | --- | --- | --- |
| AWSH-GD-001 | No enabled detector after complete regional reads | GuardDuty bundle | Empty or disabled detector list / enabled detector | Denied or malformed listing/status remains incomplete; no setting changes |

## DynamoDB — opt-in table PITR posture

Select `--services dynamodb` and a region. This check reads table names and
PITR status, without table items or writes. PITR enablement can incur charges;
the scanner never enables it.

| Check ID | Positive | Reads | Positive / negative fixture | Limits |
| --- | --- | --- | --- | --- |
| AWSH-DDB-001 | `PointInTimeRecoveryStatus` is `DISABLED` | DynamoDB bundle | Disabled table / enabled table | Other backup methods and actual restore success unverified; denied, missing, malformed or unknown status remains incomplete |

## Amazon Bedrock — opt-in Agents Classic and Runtime settings

Select `--services bedrock` and a region. These checks use normalized
configuration metadata only. They do not read prompts, model inputs/outputs or
logged content, and AgentCore is not a registered check service.

| Check ID | Positive | Reads | Positive / negative fixture | Limits |
| --- | --- | --- | --- | --- |
| AWSH-BEDROCK-001 | Valid current DRAFT configuration has no `guardrailConfiguration` | `bedrock:ListAgents`, `bedrock:GetAgent` | Absent association / valid identifier and version | Agents Classic current DRAFT only; no claim about aliases, published versions, reachability or exploitability. Failed/mismatched/malformed evidence is incomplete |
| AWSH-BEDROCK-002 | Runtime logging config absent, or valid but lacks a destination or enabled modality | `bedrock:GetModelInvocationLoggingConfiguration` | Absent/inert config / CloudWatch or S3 plus an enabled supported modality | Bedrock Runtime logging facility only, not every inference endpoint; denied/malformed reads are incomplete. Logging governance and sensitive request/response handling remain owner responsibilities |

## IAM — opt-in governance

These checks cannot be started in this version. The last two require approval evidence. Without it they are
not approval PASS. Governance policy
joins enrich existing IAM policy checks instead of introducing duplicate rules.

| Check | Finding trigger / evidence | Required evidence/reads | Positive / negative pilot pair | Detection limit |
| --- | --- | --- | --- | --- |
| AWSH-IAM-007 | `identity_profile`: owner absent in tag and declaration | Governance bundle; optional inventory | Owner absent from both / nonblank Owner tag or inventory owner | Role/user convention, exact tag case; service-linked roles skipped. Metadata is not verified accountability |
| AWSH-IAM-008 | `identity_profile`: purpose absent in tag and declaration | Governance bundle; optional inventory | Purpose absent from both / nonblank Purpose tag or inventory purpose | Roles/users, service-linked roles skipped; declaration does not prove actual use |
| AWSH-IAM-009 | `identity_usage`: last use over 90 days or no record and creation over 90 days | Governance bundle; RoleLastUsed/CreateDate from authorization details | Role last used 91 days ago or no-record role age 91 / recent-use role or no-record role age at most 90 | Roles only, service-linked roles skipped; at most 400-day tracking window. Unknown tracking data stays unevaluated |
| AWSH-IAM-010 | Supported `identity_trust` broad true | Governance bundle; AssumeRolePolicyDocument | Supported wildcard trust or OIDC without exact audience/subject constraints / narrow supported trust | Roles only; unsupported conditions unknown, no effective trust simulation or AI inference |
| AWSH-IAM-011 | `identity_approval`: unregistered in complete account inventory | Governance bundle + version-1 exact-ARN inventory | Identity omitted from complete account list / exact registered identity | Partial/out-of-account inventory unknown; declarations are business assertions, not AWS authentication |
| AWSH-IAM-012 | `identity_approval`/trust mismatch or missing declared controls; optional observed unapproved caller | Governance bundle + inventory and supported trust; optional `cloudtrail:LookupEvents` | Trust principal outside approvals or required ExternalId/sourceIdentity condition missing / allowed principals and required controls present | Roles only; registered approval and supported trust required. Missing observations do not prove all callers approved; no raw events/control values exported |

Optional governance context reads: `cloudtrail:LookupEvents` for bounded regional
1–90-day history; `bedrock:ListAgents`, `bedrock:GetAgent`,
`bedrock-agentcore:ListAgentRuntimes`, `bedrock-agentcore:GetAgentRuntime` for
metadata role bindings; `access-analyzer:ListAnalyzers`,
`access-analyzer:ListFindings`, `access-analyzer:GetFinding` for existing analyzer
V2 evidence. This is context
for the six checks, not extra checks. Native bindings, declarations and observed
callers remain separate; external/shared application actors may remain unknown.
Routing of AgentCore in production requires
`bedrock-agentcore:ListAgentRuntimeEndpoints` and
`bedrock-agentcore:GetAgentRuntimeEndpoint`, and reuses
`bedrock-agentcore:GetAgentRuntime` for each exact `liveVersion` or
`targetVersion`. These are control-plane routing observations, not proof of
traffic, successful invocation, reachability or effective permissions.

## Missing-data and orchestration scenarios (apply to every row)

`/coverage` says in words what a scan could not check. It must never turn a missing finding or relationship into
"passed" or "there is none", and never show the raw text of an AWS error.

1. Deny the row's detail read using an independently managed pilot role, or use a
   mocked fixture. Confirm an issue and incomplete coverage, no negative/PASS
   assertion for the absent fact, and surviving evaluations for known facts.
   A denied discovery read can hide unknown resources; not-scanned counts cannot
   enumerate them. This also applies to malformed responses and timeouts.
2. Remove the required fact in a sanitized synthetic snapshot: replay remains
   honest about missing evaluations. S3 missing account facts keep context partial
   even if bucket checks run; CT-004 positive facts need source context. Governance
   missing/incomplete inventory and unsupported trust must stay unevaluated.
3. Where paginated discovery exists, exercise multiple pages and later-page
   failure: known resources survive; unseen resources are not assumed safe.
   Track real-AWS pagination separately from mocked pagination evidence.
4. Evaluate the same saved collection live/offline with identical services,
   checks, resources and identity inventory. Compare findings, identities,
   coverage and summary; explain metadata differences, never suppress them blindly.
5. Select checks/resources and an unmatched resource; confirm exclusions and the
   unmatched selection coverage row remain visible. For organizations, exercise
   accounts/descendant OUs, their intersection and failed membership discovery
   preventing uncertain member-role assumptions. Verify account/region isolation.
6. Open standalone HTML with network disconnected. Confirm evidence, remediation,
   search/filter/sort and coverage remain understandable. Record reader answers:
   which resource, why flagged, what fact to verify, what next action?

Confirmed absence is not a failed read: NoSuchBucketPolicy, absent logging or no
login profile have specific valid meanings. Do not replace AccessDenied with
those absence values. Exit 0 means completed evaluation even with findings; exit
1 means incomplete/error, including intentional scope exclusions where reported.

## Pilot result ledger

Copy this record for each matrix ID and scenario, keeping all 42 IDs represented.
Initial status for every ID is UNTESTED; unavailable positive/negative scenarios
stay untested even if another scenario for that ID succeeds.

| Field | Record |
| --- | --- |
| Check ID, scenario, status | ID; positive/negative/denial/replay; UNTESTED / VERIFIED / MISMATCH |
| Scope and collection | Account alias, region, resource alias/type, UTC time, scan ID |
| Build and selection | Installed version, source commit, command, services/checks/resources, governance switches |
| Expected / observed | Expected named finding and facts / actual finding and evaluated coverage |
| Independent evidence | Read-only API/configuration export or reviewer observation, timestamp, artifact location |
| Artifacts | Restricted JSON, same-collection snapshot, replay JSON, HTML, hashes, inventory revision |
| Measurements | Elapsed time, resource/evaluated/not-scanned counts, permission issues, partial failures |
| Reader result | Resource/reason/verification/action answers; assistance required |
| Mismatch disposition | Explanation, issue reference, follow-up owner; untested scenario reason |

VERIFIED requires independent facts matching the observed result in the stated
scope. Another scanner agreeing is supporting evidence only. Never infer service
accuracy, a general security score or resolved risk from finding counts.

## Source and test references

Implementation: [catalog](../src/awsherlock/catalog.py),
[collectors](../src/awsherlock/collectors/), [rules](../src/awsherlock/rules/),
[snapshot facts](../src/awsherlock/snapshot.py), [evaluation](../src/awsherlock/evaluation.py).
Public deterministic tests: test_s3_complete.py/test_s3_account.py, test_iam.py,
test_ec2.py, test_serverless.py, test_audit.py/test_cloudtrail_management.py,
test_identity.py/test_identity_integrations.py, test_collection_resilience.py,
test_resource_selection.py/test_ou_selection.py and test_report_browser.py.
They provide fixture evidence, not live-AWS verification.

AWS reference: [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/),
[Lambda runtime schedule](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html),
[RoleLastUsed](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html).
Recheck changing runtime dates and permissions during the pilot. The local catalogue
controls current scanner behavior; a documentation mismatch is recorded, not fixed
by silently expanding this documentation task.
