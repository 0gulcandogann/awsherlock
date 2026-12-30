"""Say in plain words what a scan could not check, why, and what to do about it.

Only known operations, reasons and settings are named. The text of an AWS error never is.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
import re

from awsherlock.coverage_intelligence import known_operation, reason_code
from awsherlock.registry import SERVICE_SPECS, WHOLE_ACCOUNT
from awsherlock.services import SERVICES

_NAMES = 3  # Resources named before "and 4 more".
_REQUIRED = re.compile(r"AWSH-[A-Z0-9]+-\d{3} requires (?:complete )?([a-z_]+); ")


@dataclass(frozen=True)
class Gap:
    service: str
    regions: tuple[str, ...]  # Empty for services that have no region here.
    not_checked: tuple[str, ...]
    why: str
    what_to_do: str

    def __str__(self) -> str:
        place = f" ({', '.join(self.regions)})" if self.regions else ""
        what = "; ".join(self.not_checked)
        return f"{self.service}{place}: {what}. {self.why} {self.what_to_do}"


@dataclass(frozen=True)
class _Read:
    """What stays unknown when an operation fails, and the IAM actions that allow it."""

    actions: tuple[str, ...] = ()
    facts: tuple[str, ...] = ()
    subject: str = ""  # Used if no missing setting is recorded for the failed operation.


@dataclass
class _Unknown:
    resources: set[str] = field(default_factory=set)
    actions: set[str] = field(default_factory=set)


# Names of settings, not of problems: a gap must not read like a finding.
_SETTINGS = {
    "iam": {
        "attached": "Attached policies",
        "trust": "Who may enter a role",
        "statements": "What the policies allow",
        "console_mfa": "MFA of console users",
        "key_age": "Age of access keys",
        "key_stale": "Last use of access keys",
        "identity_profile": "Owner and purpose of identities",
        "identity_usage": "Last use of roles",
        "identity_trust": "Who may assume a role",
        "identity_approval": "Approval of identities",
        "root_keys": "Access keys of the root user",
        "root_mfa": "Second factor of the root user",
        "password_policy": "Password policy of the account",
    },
    "s3": {
        "public_access_block": "Block Public Access of the bucket",
        "account_public_access_block": "Block Public Access of the whole account",
        "encryption": "Default encryption",
        "versioning": "Versioning",
        "logging": "Server access logging",
        "policy_public": "Whether the bucket policy is public",
        "tls_only": "Whether the bucket policy asks for TLS",
        "public_acl": "Whether the bucket ACL lets everybody in",
    },
    "ec2": {
        "ingress": "Ports open to the internet",
        "metadata": "IMDSv2 on instances",
        "addresses": "Public addresses of instances",
        "encrypted": "Encryption of volumes",
        "ebs_default_encryption": "Encryption of new volumes",
        "flow_logs": "Flow logs of VPCs",
        "default_rules": "Rules of default security groups",
        "public": "Public copies of volumes and machines",
        "remote_admin": "SSH and RDP in network ACLs",
    },
    "lambda": {
        "urls": "Authentication of function URLs",
        "role_policies": "Policies of the function's role",
        "runtime": "Whether the runtime is deprecated",
        "secret_like_names": "Secrets in variables of functions",
        "policy": "Who may call a function",
        "open_services": "For whom a service may call a function",
    },
    "secretsmanager": {
        "rotation": "Automatic rotation",
        "policy": "Who the policy of the secret allows",
        "encryption": "State of the secret's KMS key",
    },
    "cloudtrail": {
        "usable_trail": "Whether a working trail covers the region",
        "trail_settings": "Multi-region logging and log file validation",
        "management_events": "Logging of management events",
        "kms_encrypted": "Encryption of the log files with a KMS key",
    },
    "kms": {
        "rotation": "Automatic key rotation",
        "policy": "Who the key policy allows",
    },
    "rds": {
        "restore_public": "Whether the snapshot is public",
        "storage_encrypted": "Storage encryption of databases",
        "publicly_accessible": "Public access setting of DB instances",
        "minor_upgrades": "Automatic minor upgrades of DB instances",
        "zones": "Availability Zones of databases",
    },
    "guardduty": {"enabled_detector_present": "Whether GuardDuty is on"},
    "dynamodb": {"pitr_enabled": "Point-in-time recovery"},
    "bedrock": {
        "guardrail_configuration": "Guardrail of the agent",
        "model_invocation_logging_configuration": "Model invocation logging",
    },
    "codebuild": {
        "pull_request_access": "Builds that pull requests can start",
        "secret_like_names": "Secrets in plaintext variables",
        "results_public": "Whether build results are public",
        "role_policies": "Policies of the build role",
    },
    "codepipeline": {
        "legacy_github_source": "GitHub connection of the pipeline",
        "role_policies": "Policies of the pipeline role",
    },
    "config": {"recorder": "Whether AWS Config records every resource"},
    "ecr": {
        "policy": "Who the repository policy allows",
        "scanned": "Scanning of new images",
        "mutable_tags": "Whether tags can be overwritten",
    },
    "ecs": {
        "public_ip": "Public addresses of tasks",
        "privileged": "Privileged containers",
        "secret_like_names": "Secrets in plaintext variables",
        "role_policies": "Policies of the task role",
    },
    "eks": {
        "public_endpoint": "Who can reach the Kubernetes API",
        "audit_log": "Audit log of the cluster",
    },
    "sqs": {
        "policy": "Who the queue policy allows",
        "open_services": "For whom a service may use a queue",
        "encrypted": "Encryption of messages",
    },
    "sns": {
        "policy": "Who the topic policy allows",
        "open_services": "For whom a service may use a topic",
    },
    "apigateway": {
        "open_routes": "Authorization of routes",
        "unlogged_stages": "Access logs of stages",
    },
    "efs": {"encrypted": "Encryption of file systems"},
    "accessanalyzer": {"external_analyzer": "Whether an analyzer looks for access from outside"},
}
# Facts that only complete another one.
_PART_OF = {
    "identity_policy_context": "statements",
    "management_excluded_sources": "management_events",
    "management_event_types": "management_events",
}
# These belong to an account or region. Their recorded resource is not one a person knows.
_NOT_OF_A_RESOURCE = frozenset(
    {
        "account_public_access_block",
        "usable_trail",
        "enabled_detector_present",
        "model_invocation_logging_configuration",
        "root_keys",
        "root_mfa",
        "password_policy",
        "ebs_default_encryption",
        "recorder",
    }
)

_ROLE_POLICIES = _Read(("iam:ListAttachedRolePolicies",), ("role_policies",))
_READS = {
    "iam": {
        "GetAccountAuthorizationDetails": _Read(
            ("iam:GetAccountAuthorizationDetails",), subject="Some or all users, roles and policies"
        ),
        "AuthorizationDetails": _Read(subject="Some users, roles or policies"),
        "PolicyNormalization": _Read(facts=("attached", "statements")),
        "TrustPolicy": _Read(facts=("trust",)),
        "ConsoleMFA": _Read(("iam:GetLoginProfile", "iam:ListMFADevices"), ("console_mfa",)),
        "ListAccessKeys": _Read(("iam:ListAccessKeys",), ("key_age", "key_stale")),
        "GetAccessKeyLastUsed": _Read(("iam:GetAccessKeyLastUsed",), ("key_stale",)),
        "GetAccountSummary": _Read(("iam:GetAccountSummary",), ("root_keys", "root_mfa")),
        "GetAccountPasswordPolicy": _Read(("iam:GetAccountPasswordPolicy",), ("password_policy",)),
        "IdentityProfile": _Read(("iam:ListRoleTags", "iam:ListUserTags"), ("identity_profile",)),
        "IdentityManagedPolicy": _Read(("iam:GetPolicy", "iam:GetPolicyVersion"), ("statements",)),
        "RoleTrust": _Read(facts=("identity_trust",)),
        "RoleLastUsed": _Read(facts=("identity_usage",)),
        "IdentityBinding": _Read(subject="Role of the workload"),
        "IdentityEvents": _Read(("cloudtrail:LookupEvents",), subject="Recent use of identities"),
        "IdentityAnalyzers": _Read(
            ("access-analyzer:ListAnalyzers", "access-analyzer:ListFindings"),
            subject="Findings of IAM Access Analyzer",
        ),
        "GetAgentRuntime": _Read(
            ("bedrock-agentcore:GetAgentRuntime",), subject="Roles of AgentCore runtimes"
        ),
        "ListAgentRuntimeEndpoints": _Read(
            ("bedrock-agentcore:ListAgentRuntimeEndpoints",),
            subject="Endpoints of AgentCore runtimes",
        ),
        "GetAgentRuntimeEndpoint": _Read(
            ("bedrock-agentcore:GetAgentRuntimeEndpoint",),
            subject="Endpoints of AgentCore runtimes",
        ),
        "IdentityBindings": _Read(subject="Which workloads use the identities"),
        "IdentityBindings:lambda": _Read(
            ("lambda:ListFunctions",), subject="Roles of Lambda functions"
        ),
        "IdentityBindings:ec2": _Read(
            ("ec2:DescribeInstances", "iam:GetInstanceProfile"), subject="Roles of EC2 instances"
        ),
        "IdentityBindings:bedrock": _Read(
            ("bedrock:ListAgents", "bedrock:GetAgent"), subject="Roles of Bedrock agents"
        ),
        "IdentityBindings:agentcore": _Read(
            ("bedrock-agentcore:ListAgentRuntimes", "bedrock-agentcore:GetAgentRuntime"),
            subject="Roles of AgentCore runtimes",
        ),
    },
    "s3": {
        "ListBuckets": _Read(("s3:ListAllMyBuckets",), subject="Some or all buckets"),
        "GetBucketLocation": _Read(("s3:GetBucketLocation",), subject="Every setting of a bucket"),
        "CreateRegionalClient": _Read(subject="Every setting of a bucket"),
        "GetAccountPublicAccessBlock": _Read(
            ("s3:GetAccountPublicAccessBlock",), ("account_public_access_block",)
        ),
        "GetPublicAccessBlock": _Read(("s3:GetBucketPublicAccessBlock",), ("public_access_block",)),
        "GetBucketEncryption": _Read(("s3:GetEncryptionConfiguration",), ("encryption",)),
        "GetBucketVersioning": _Read(("s3:GetBucketVersioning",), ("versioning",)),
        "GetBucketLogging": _Read(("s3:GetBucketLogging",), ("logging",)),
        "GetBucketPolicyStatus": _Read(("s3:GetBucketPolicyStatus",), ("policy_public",)),
        "GetBucketPolicy": _Read(("s3:GetBucketPolicy",), ("tls_only",)),
        "GetBucketAcl": _Read(("s3:GetBucketAcl",), ("public_acl",)),
    },
    "ec2": {
        "EC2Client": _Read(subject="Every EC2 check"),
        "describe_security_groups": _Read(
            ("ec2:DescribeSecurityGroups",),
            ("ingress", "default_rules"),
            "Some or all security groups",
        ),
        "describe_instances": _Read(("ec2:DescribeInstances",), subject="Some or all instances"),
        "describe_instances.metadata": _Read(facts=("metadata",)),
        "describe_instances.addresses": _Read(facts=("addresses",)),
        "describe_volumes": _Read(("ec2:DescribeVolumes",), ("encrypted",), "Some or all volumes"),
        "GetInstanceProfile": _Read(
            ("iam:GetInstanceProfile",), subject="Which role an instance uses"
        ),
        "get_ebs_encryption_by_default": _Read(
            ("ec2:GetEbsEncryptionByDefault",), ("ebs_default_encryption",)
        ),
        "describe_vpcs": _Read(("ec2:DescribeVpcs",), subject="Some or all VPCs"),
        "describe_flow_logs": _Read(("ec2:DescribeFlowLogs",), ("flow_logs",)),
        "describe_snapshots": _Read(
            ("ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute"),
            ("public",),
            "Public snapshots of volumes",
        ),
        "describe_images": _Read(("ec2:DescribeImages",), subject="Public machine images"),
        "describe_network_acls": _Read(
            ("ec2:DescribeNetworkAcls",), ("remote_admin",), "Some or all network ACLs"
        ),
    },
    "lambda": {
        "ListFunctions": _Read(("lambda:ListFunctions",), subject="Some or all functions"),
        "LambdaMetadata": _Read(subject="Some functions"),
        "ListFunctionUrlConfigs": _Read(("lambda:ListFunctionUrlConfigs",), ("urls",)),
        "FunctionVariables": _Read(("kms:Decrypt",), ("secret_like_names",)),
        "GetPolicy": _Read(("lambda:GetPolicy",), ("policy", "open_services")),
        "ListAttachedRolePolicies": _ROLE_POLICIES,
        "ManagedRuntime (images/unknown runtimes not scanned)": _Read(facts=("runtime",)),
    },
    "secretsmanager": {
        "ListSecrets": _Read(("secretsmanager:ListSecrets",), subject="Some or all secrets"),
        "SecretMetadata": _Read(subject="Some secrets"),
        "RotationMetadata": _Read(facts=("rotation",)),
        "GetResourcePolicy": _Read(("secretsmanager:GetResourcePolicy",), ("policy",)),
        "DescribeKey": _Read(("kms:DescribeKey",), ("encryption",)),
    },
    "cloudtrail": {
        "DescribeTrails": _Read(("cloudtrail:DescribeTrails",), subject="All trails"),
        "TrailMetadata": _Read(facts=("usable_trail",), subject="Every setting of a trail"),
        "TrailSettings": _Read(facts=("trail_settings", "usable_trail")),
        "TrailEncryption": _Read(facts=("kms_encrypted",)),
        "GetTrailStatus": _Read(("cloudtrail:GetTrailStatus",), ("usable_trail",)),
        "GetEventSelectors": _Read(
            ("cloudtrail:GetEventSelectors",), ("management_events", "usable_trail")
        ),
    },
    "kms": {
        "ListKeys": _Read(("kms:ListKeys",), subject="Some or all keys"),
        "DescribeKey": _Read(("kms:DescribeKey",), subject="Every setting of a key"),
        "GetKeyRotationStatus": _Read(("kms:GetKeyRotationStatus",), ("rotation",)),
        "GetKeyPolicy": _Read(("kms:GetKeyPolicy",), ("policy",)),
    },
    "rds": {
        "RDSClient": _Read(subject="Every RDS check"),
        "DescribeDBSnapshots": _Read(
            ("rds:DescribeDBSnapshots",), subject="Some or all DB snapshots"
        ),
        "DescribeDBClusterSnapshots": _Read(
            ("rds:DescribeDBClusterSnapshots",), subject="Some or all cluster snapshots"
        ),
        "DescribeDBSnapshotAttributes": _Read(
            ("rds:DescribeDBSnapshotAttributes",), ("restore_public",)
        ),
        "DescribeDBClusterSnapshotAttributes": _Read(
            ("rds:DescribeDBClusterSnapshotAttributes",), ("restore_public",)
        ),
        "DescribeDBInstances": _Read(
            ("rds:DescribeDBInstances",),
            ("storage_encrypted", "publicly_accessible", "minor_upgrades", "zones"),
            "Some or all DB instances",
        ),
        "DescribeDBClusters": _Read(
            ("rds:DescribeDBClusters",),
            ("storage_encrypted", "zones"),
            "Some or all DB clusters",
        ),
    },
    "guardduty": {
        "ListDetectors": _Read(("guardduty:ListDetectors",), ("enabled_detector_present",)),
        "GetDetector": _Read(("guardduty:GetDetector",), ("enabled_detector_present",)),
    },
    "dynamodb": {
        "ListTables": _Read(("dynamodb:ListTables",), subject="Some or all tables"),
        "DescribeContinuousBackups": _Read(
            ("dynamodb:DescribeContinuousBackups",), ("pitr_enabled",)
        ),
    },
    "bedrock": {
        "ListAgents": _Read(("bedrock:ListAgents",), subject="Some or all agents"),
        "GetAgent": _Read(("bedrock:GetAgent",), ("guardrail_configuration",)),
        "GetAgentActionGroup": _Read(
            ("bedrock:ListAgentActionGroups", "bedrock:GetAgentActionGroup"),
            subject="Which functions an agent calls",
        ),
        "GetModelInvocationLoggingConfiguration": _Read(
            ("bedrock:GetModelInvocationLoggingConfiguration",),
            ("model_invocation_logging_configuration",),
        ),
    },
    "codebuild": {
        "ListProjects": _Read(("codebuild:ListProjects",), subject="Some or all projects"),
        "BatchGetProjects": _Read(
            ("codebuild:BatchGetProjects",),
            ("secret_like_names", "results_public", "role_policies"),
            "Every setting of a project",
        ),
        "WebhookFilters": _Read(facts=("pull_request_access",)),
        "ListAttachedRolePolicies": _ROLE_POLICIES,
    },
    "codepipeline": {
        "ListPipelines": _Read(("codepipeline:ListPipelines",), subject="Some or all pipelines"),
        "GetPipeline": _Read(
            ("codepipeline:GetPipeline",),
            ("legacy_github_source", "role_policies"),
            "Every setting of a pipeline",
        ),
        "ListAttachedRolePolicies": _ROLE_POLICIES,
    },
    "config": {
        "ConfigurationRecorder": _Read(
            (
                "config:DescribeConfigurationRecorders",
                "config:DescribeConfigurationRecorderStatus",
            ),
            ("recorder",),
        ),
    },
    "ecr": {
        "DescribeRepositories": _Read(
            ("ecr:DescribeRepositories",), ("mutable_tags",), "Some or all repositories"
        ),
        "GetRepositoryPolicy": _Read(("ecr:GetRepositoryPolicy",), ("policy",)),
        "GetRegistryScanningConfiguration": _Read(
            ("ecr:GetRegistryScanningConfiguration",), ("scanned",)
        ),
    },
    "ecs": {
        "ListClusters": _Read(("ecs:ListClusters",), subject="Some or all clusters"),
        "DescribeServices": _Read(
            ("ecs:ListServices", "ecs:DescribeServices"), subject="Services of a cluster"
        ),
        "DescribeTaskDefinition": _Read(
            ("ecs:DescribeTaskDefinition",),
            ("privileged", "secret_like_names", "role_policies"),
        ),
        "ListAttachedRolePolicies": _ROLE_POLICIES,
    },
    "eks": {
        "ListClusters": _Read(("eks:ListClusters",), subject="Some or all clusters"),
        "DescribeCluster": _Read(
            ("eks:DescribeCluster",), ("public_endpoint", "audit_log"), "Every setting of a cluster"
        ),
    },
    "sqs": {
        "ListQueues": _Read(("sqs:ListQueues",), subject="Some or all queues"),
        "GetQueueAttributes": _Read(
            ("sqs:GetQueueAttributes",), ("policy", "open_services"), "Every setting of a queue"
        ),
    },
    "sns": {
        "ListTopics": _Read(("sns:ListTopics",), subject="Some or all topics"),
        "GetTopicAttributes": _Read(
            ("sns:GetTopicAttributes",), ("policy", "open_services"), "The policy of a topic"
        ),
    },
    "apigateway": {
        "GetApis": _Read(("apigateway:GET",), subject="Some or all APIs"),
        "GetStages": _Read(("apigateway:GET",), ("unlogged_stages",)),
        "GetRoutes": _Read(("apigateway:GET",), ("open_routes",)),
    },
    "efs": {
        "DescribeFileSystems": _Read(
            ("elasticfilesystem:DescribeFileSystems",),
            ("encrypted",),
            "Some or all file systems",
        ),
    },
    "accessanalyzer": {
        "ListAnalyzers": _Read(("access-analyzer:ListAnalyzers",), ("external_analyzer",)),
    },
}
for _service in SERVICES:
    _facts = {name: fact for facts in _service.facts.values() for name, fact in facts.items()}
    _SETTINGS[_service.identifier] = {n: fact.unknown for n, fact in _facts.items() if fact.unknown}
    _READS[_service.identifier] = {
        operation: _Read(
            read.actions,
            tuple(name for name, fact in _facts.items() if fact.operation == operation),
            read.subject,
        )
        for operation, read in _service.reads.items()
    }
# What the evaluation, not a request to AWS, says is missing.
_COLLECTIONS = {"rds": "DB instances", "bedrock": "Bedrock agents"}
_EVALUATION = {
    "RuleEvaluation": ("UNUSABLE_FACTS", "At least one check"),
    "SnapshotValidation": ("UNUSABLE_FACTS", "At least one check"),
    "CheckSelection": ("LIMITED", "Checks that were left out"),
    "ResourceSelection": ("LIMITED", "Resources that were left out"),
    "AccountSelection": ("LIMITED", "The whole service"),
    "OUSelection": ("LIMITED", "The whole service"),
    "Region": ("NO_REGION", "The whole service"),
}
# Not requests to AWS either. The last one only repeats that a policy could not be read.
_NO_REQUEST = frozenset(
    {"RequiredCollection", "RequiredFact", "AccountPublicAccessContext", "IdentityPolicyContext"}
)
_AGAIN = "Scan {service} again."
_BY_HAND = "Scan {service} again. If it stays, look at this in the AWS console."
_REASONS = {
    "ACCESS_DENIED": (
        "AWS denied the request.",
        "Allow {actions} for the AWS identity that scans, then scan {service} again. If that is "
        "allowed already, look for a deny in a resource policy or an organization policy.",
    ),
    "THROTTLED": (
        "AWS refused the request because there were too many at the same time.",
        "Wait a minute, then scan {service} again.",
    ),
    "REQUEST_TIMEOUT": ("AWS did not answer in time.", _AGAIN),
    "ENDPOINT_CONNECTION_FAILED": (
        "AWS could not be reached.",
        "Check the network connection and that the region offers this service, then scan "
        "{service} again.",
    ),
    "CREDENTIALS_INVALID": (
        "The AWS sign-in expired or is not valid.",
        "Sign in to AWS again, then scan {service} again.",
    ),
    "INVALID_RESPONSE": ("The answer from AWS was incomplete or in an unknown form.", _BY_HAND),
    "UNKNOWN_RUNTIME": (
        "The function runs from a container image, or its runtime is not known to this version.",
        "Check the runtime of these functions yourself. Another scan gives the same result.",
    ),
    "BUDGET_EXHAUSTED": (
        "The limit of pages or time was reached before everything was read.",
        "Scan with a higher --identity-max-pages or --identity-max-seconds.",
    ),
    "CAUSE_NOT_ESTABLISHED": ("Reading it did not work. No exact reason was recorded.", _BY_HAND),
    "NOT_RECORDED": (
        "The scan does not contain this and does not say why. A scan saved by an older version "
        "can lack it.",
        _AGAIN,
    ),
    "UNUSABLE_FACTS": ("The recorded settings are in a form that the check cannot use.", _AGAIN),
    "LIMITED": (
        "The scan was limited to certain checks, resources or accounts.",
        "Scan without that limit.",
    ),
    "NO_REGION": ("No AWS region was set.", "Choose a region, then scan {service} again."),
}


def _setting(service: str, fact: str) -> str:
    checks = [
        check.identifier
        for spec in SERVICE_SPECS
        if spec.identifier == service
        for check in spec.checks
        if check.required_fact == fact
    ]
    return _SETTINGS[service][fact] + (f" ({', '.join(checks)})" if checks else "")


def _missing(service: str, issues: list[dict]) -> dict[str, set[str]]:
    """Settings that checks needed and did not get, with their resources."""
    missing: dict[str, set[str]] = {}
    for issue in issues:
        if issue["operation"] == "AccountPublicAccessContext":
            fact = "account_public_access_block"
        elif issue["operation"] == "RequiredFact":
            match = _REQUIRED.match(str(issue["message"]))
            fact = match[1] if match else ""
        else:
            continue
        fact = _PART_OF.get(fact, fact)
        if fact in _SETTINGS.get(service, {}):
            missing.setdefault(fact, set()).add(str(issue["resource_id"]))
    return missing


def _failed_read(service: str, operation: str) -> _Read:
    reads = _READS.get(service, {})
    # A binding also names its service and region, for example IdentityBindings:ec2:eu-west-1.
    read = reads.get(operation) or reads.get(":".join(operation.split(":")[:2]))
    if read is not None:
        return read
    known = known_operation(service, operation)
    return _Read(subject=f"What {known} reads" if known else "A part of this service")


def _unknown(entry: dict) -> dict[str, dict[str, _Unknown]]:
    """What one service of one scan does not know: reason, then subject."""
    service, issues = entry["service"], entry["issues"]
    missing = _missing(service, issues)
    explained: dict[str, set[str]] = {fact: set() for fact in missing}
    result: dict[str, dict[str, _Unknown]] = {}

    def add(reason: str, subject: str, resources: Iterable[str] = (), actions=()) -> None:
        unknown = result.setdefault(reason, {}).setdefault(subject, _Unknown())
        unknown.resources |= set(resources)
        unknown.actions |= set(actions)

    for issue in issues:
        operation, resource = str(issue["operation"]), issue["resource_id"]
        own = {resource} if isinstance(resource, str) else set()
        if operation in _EVALUATION:
            reason, subject = _EVALUATION[operation]
            add(reason, subject, own)
        elif operation == "RequiredCollection":
            add("NOT_RECORDED", _COLLECTIONS.get(service, "Some resources"))
        if operation in _EVALUATION or operation in _NO_REQUEST:
            continue
        read = _failed_read(service, operation)
        reason = reason_code(operation, issue["message"])
        if operation.startswith("ManagedRuntime") and reason == "INVALID_RESPONSE":
            reason = "UNKNOWN_RUNTIME"
        facts = {
            fact: missing[fact] if fact in _NOT_OF_A_RESOURCE else missing[fact] & own
            for fact in read.facts
            if fact in missing
        }
        facts = {fact: resources for fact, resources in facts.items() if resources}
        for fact, resources in facts.items():
            explained[fact] |= resources
            named = () if fact in _NOT_OF_A_RESOURCE else resources
            add(reason, _setting(service, fact), named, read.actions)
        if read.subject and not set(facts) - _NOT_OF_A_RESOURCE:
            add(reason, read.subject, own, read.actions)
        elif not facts:
            for fact in read.facts:
                named = () if fact in _NOT_OF_A_RESOURCE else own
                add(reason, _setting(service, fact), named, read.actions)
    for fact, resources in missing.items():
        if left := resources - explained[fact]:
            named = () if fact in _NOT_OF_A_RESOURCE else left
            add("NOT_RECORDED", _setting(service, fact), named)
    if not result and entry["status"] != "COMPLETE":
        add("NOT_RECORDED", "A part of this service")
    return result


def _named(subject: str, resources: set[str]) -> str:
    if not resources:
        return subject
    names = sorted(resources)
    left = len(names) - _NAMES
    return f"{subject}: {', '.join(names[:_NAMES])}" + (f" and {left} more" if left > 0 else "")


def explain_gaps(entries: Iterable[tuple[str | None, dict]]) -> list[Gap]:
    """One gap per service and reason. Regions with the same gap share it."""
    found: dict[tuple[str, str, frozenset[str]], tuple[set[str], dict[str, _Unknown]]] = {}
    for region, entry in entries:
        service = entry["service"]
        for reason, subjects in _unknown(entry).items():
            regions, together = found.setdefault(
                (service, reason, frozenset(subjects)), (set(), {})
            )
            if region is not None and service not in WHOLE_ACCOUNT:
                regions.add(region)
            for subject, unknown in subjects.items():
                known = together.setdefault(subject, _Unknown())
                known.resources |= unknown.resources
                known.actions |= unknown.actions
    gaps = []
    for (service, reason, _), (regions, together) in found.items():
        why, what_to_do = _REASONS[reason]
        actions = sorted({action for unknown in together.values() for action in unknown.actions})
        allowed = ", ".join(actions) or f"reading {service}"
        gaps.append(
            Gap(
                service,
                tuple(sorted(regions)),
                tuple(_named(subject, unknown.resources) for subject, unknown in together.items()),
                why,
                what_to_do.format(service=service, actions=allowed),
            )
        )
    return gaps
