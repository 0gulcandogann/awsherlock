# More services

[README](../README.md) · [Checks and permissions](reference.md#checks-and-permissions)

These services are read on request: name them, as in `/scan ssm,cognito`, or type `/scan all`. The managed policy
`SecurityAudit` allows every read below. This page is written by `scripts/update_service_docs.py`.

## `ssm`

Regional documents of your own in Systems Manager: whether every AWS account can read them. Their content, automations and parameters are not read.

Permissions: `ssm:DescribeDocumentPermission`, `ssm:ListDocuments`.

| Check | What it finds | Severity |
| --- | --- | --- |
| AWSH-SSM-001 | Systems Manager document is public. The document is shared with all AWS accounts. | HIGH |

## `cognito`

Regional identity pools of Cognito: whether guests without a sign-in get a role. What the role may do is on its page with /role. User pools and their users are not read.

Permissions: `cognito-identity:DescribeIdentityPool`, `cognito-identity:GetIdentityPoolRoles`, `cognito-identity:ListIdentityPools`.

| Check | What it finds | Severity |
| --- | --- | --- |
| AWSH-COGNITO-001 | Identity pool gives guests an AWS role. Guest access is on and a role is set for it. The ID of a pool is no secret: every browser and app that uses it shows it. | MEDIUM |

## `cloudfront`

CloudFront distributions of the account: origins that are S3 buckets and do not exist. Other origins, certificates, caching and what is served are not looked at.

Permissions: `cloudfront:ListDistributions`, `s3:ListBucket`.

| Check | What it finds | Severity |
| --- | --- | --- |
| AWSH-CF-001 | Distribution serves a bucket that does not exist. An origin of the distribution names an S3 bucket that nobody has. Bucket names are free for everybody again after a bucket was deleted. | HIGH |

## `agentcore`

Regional agents, gateways, own code interpreters and own browsers of Bedrock AgentCore: who may call them, names of plaintext variables, and the roles they use. What an agent does, its prompts, memories and the policies of a policy engine are not read.

Permissions: `bedrock-agentcore:GetAgentRuntime`, `bedrock-agentcore:GetBrowser`, `bedrock-agentcore:GetCodeInterpreter`, `bedrock-agentcore:GetGateway`, `bedrock-agentcore:GetGatewayTarget`, `bedrock-agentcore:GetResourcePolicy`, `bedrock-agentcore:ListAgentRuntimes`, `bedrock-agentcore:ListBrowsers`, `bedrock-agentcore:ListCodeInterpreters`, `bedrock-agentcore:ListGatewayTargets`, `bedrock-agentcore:ListGateways`.

| Check | What it finds | Severity |
| --- | --- | --- |
| AWSH-AGENTCORE-001 | Gateway answers everybody without a sign-in. The gateway has no authorizer, and no interceptor of your own looks at requests. | HIGH |
| AWSH-AGENTCORE-002 | Variable of an agent looks like a secret. Variables of the agent have names that suggest a secret. Values are not kept. | HIGH |
| AWSH-AGENTCORE-003 | Code of a model runs with a role and open network. The code interpreter has an execution role and reaches the internet. The code in it is written by a model. | MEDIUM |
| AWSH-AGENTCORE-004 | Agent gives out its credentials without a session token. The metadata service of the agent also answers requests of the first version, as IMDSv1 does on an instance. | MEDIUM |
| AWSH-AGENTCORE-005 | Policy of an agent or gateway lets in every AWS account. Its own policy names everybody without a condition, and callers sign in with IAM. With tokens such a policy is needed and is no finding. | HIGH |
