"""Pure, conservative diagnostics derived from normalized snapshot evidence."""

from collections import Counter
import hashlib
import json

from awsherlock.services import SERVICES

SCHEMA_VERSION = 1

# Exact normalized operation labels that existing collectors/evaluation can
# persist. This is an export boundary, not an AWS permission or dispatch list.
_EVALUATION_OPERATIONS = frozenset(
    {
        "AccountPublicAccessContext",
        "AccountSelection",
        "CheckSelection",
        "OUSelection",
        "RequiredCollection",
        "RequiredFact",
        "ResourceSelection",
        "RuleEvaluation",
        "SnapshotValidation",
    }
)
_COLLECTION_OPERATIONS = {
    "iam": frozenset(
        {
            "AuthorizationDetails",
            "ConsoleMFA",
            "GetAccessKeyLastUsed",
            "GetAccountAuthorizationDetails",
            "GetAccountPasswordPolicy",
            "GetAccountSummary",
            "GetAgent",
            "GetAgentRuntime",
            "GetAgentRuntimeEndpoint",
            "GetInstanceProfile",
            "GetLoginProfile",
            "GetPolicy",
            "GetPolicyVersion",
            "GetRole",
            "GetRolePolicy",
            "IdentityAnalyzers",
            "IdentityBinding",
            "IdentityBindings",
            "IdentityEvents",
            "IdentityManagedPolicy",
            "IdentityPolicyContext",
            "IdentityProfile",
            "ListAccessKeys",
            "ListAgentRuntimeEndpoints",
            "ListAgentRuntimes",
            "ListAgents",
            "ListAttachedRolePolicies",
            "ListFunctions",
            "ListMFADevices",
            "ListRoleTags",
            "ListUserTags",
            "PolicyNormalization",
            "TrustPolicy",
            "RoleLastUsed",
            "RoleTrust",
        }
    ),
    "s3": frozenset(
        {
            "AccountPublicAccessBlock",
            "CreateRegionalClient",
            "GetAccountPublicAccessBlock",
            "GetBucketEncryption",
            "GetBucketLocation",
            "GetBucketLogging",
            "GetBucketAcl",
            "GetBucketPolicy",
            "GetBucketPolicyStatus",
            "GetBucketVersioning",
            "GetPublicAccessBlock",
            "ListBuckets",
        }
    ),
    "ec2": frozenset(
        {
            "DescribeInstances",
            "DescribeSecurityGroups",
            "DescribeVolumes",
            "EC2Client",
            "Region",
            "describe_flow_logs",
            "describe_images",
            "describe_instances",
            "describe_instances.addresses",
            "describe_instances.metadata",
            "describe_network_acls",
            "describe_security_groups",
            "describe_snapshots",
            "describe_volumes",
            "describe_vpcs",
            "get_ebs_encryption_by_default",
        }
    ),
    "lambda": frozenset(
        {
            "LambdaMetadata",
            "ListAttachedRolePolicies",
            "ListFunctionUrlConfigs",
            "FunctionVariables",
            "GetPolicy",
            "ListFunctions",
            "ManagedRuntime (images/unknown runtimes not scanned)",
            "Region",
        }
    ),
    "secretsmanager": frozenset(
        {
            "DescribeKey",
            "GetResourcePolicy",
            "ListSecrets",
            "Region",
            "RotationMetadata",
            "SecretMetadata",
        }
    ),
    "cloudtrail": frozenset(
        {
            "DescribeTrails",
            "GetEventSelectors",
            "GetTrailStatus",
            "Region",
            "TrailEncryption",
            "TrailMetadata",
            "TrailSettings",
        }
    ),
    "kms": frozenset({"DescribeKey", "GetKeyPolicy", "GetKeyRotationStatus", "ListKeys", "Region"}),
    "rds": frozenset(
        {
            "DescribeDBClusterSnapshotAttributes",
            "DescribeDBClusterSnapshots",
            "DescribeDBClusters",
            "DescribeDBInstances",
            "DescribeDBSnapshotAttributes",
            "DescribeDBSnapshots",
            "Region",
            "RDSClient",
        }
    ),
    "guardduty": frozenset({"GetDetector", "ListDetectors", "Region"}),
    "dynamodb": frozenset({"DescribeContinuousBackups", "ListTables", "Region"}),
    "bedrock": frozenset(
        {
            "GetAgent",
            "GetAgentActionGroup",
            "GetModelInvocationLoggingConfiguration",
            "ListAgents",
            "Region",
        }
    ),
    "codebuild": frozenset(
        {
            "BatchGetProjects",
            "ListAttachedRolePolicies",
            "ListProjects",
            "Region",
            "WebhookFilters",
        }
    ),
    "codepipeline": frozenset(
        {"GetPipeline", "ListAttachedRolePolicies", "ListPipelines", "Region"}
    ),
    "config": frozenset({"ConfigurationRecorder", "Region"}),
    "ecr": frozenset(
        {
            "DescribeRepositories",
            "GetRegistryScanningConfiguration",
            "GetRepositoryPolicy",
            "Region",
        }
    ),
    "ecs": frozenset(
        {
            "DescribeServices",
            "DescribeTaskDefinition",
            "ListAttachedRolePolicies",
            "ListClusters",
            "Region",
        }
    ),
    "eks": frozenset({"DescribeCluster", "ListClusters", "Region"}),
    "sqs": frozenset({"GetQueueAttributes", "ListQueues", "Region"}),
    "sns": frozenset({"GetTopicAttributes", "ListTopics", "Region"}),
    "apigateway": frozenset({"GetApis", "GetRoutes", "GetStages", "Region"}),
    "efs": frozenset({"DescribeFileSystems", "Region"}),
    "accessanalyzer": frozenset({"ListAnalyzers", "Region"}),
}

_COLLECTION_OPERATIONS |= {
    service.identifier: frozenset({*service.reads, "Region"}) for service in SERVICES
}

_MESSAGE_REASONS = {
    "AccessDenied": "ACCESS_DENIED",
    "AWS request throttled": "THROTTLED",
    "Invalid AWS response": "INVALID_RESPONSE",
    "AWS request timed out": "REQUEST_TIMEOUT",
    "AWS endpoint connection failed": "ENDPOINT_CONNECTION_FAILED",
    "AWS credentials expired or invalid": "CREDENTIALS_INVALID",
    "Event history page/time budget exhausted": "BUDGET_EXHAUSTED",
    "Event history time budget exhausted": "BUDGET_EXHAUSTED",
}
_OPERATION_REASONS = {
    "RequiredFact": "EVALUATION_INCOMPLETE",
    "RuleEvaluation": "EVALUATION_INCOMPLETE",
    "SnapshotValidation": "EVALUATION_INCOMPLETE",
    "RequiredCollection": "COLLECTION_INCOMPLETE",
    "CheckSelection": "SCOPE_NOT_RECORDED",
    "ResourceSelection": "SCOPE_NOT_RECORDED",
    "AccountSelection": "SCOPE_NOT_RECORDED",
    "OUSelection": "SCOPE_NOT_RECORDED",
    "AccountPublicAccessContext": "SCOPE_NOT_RECORDED",
}
_EXPLANATIONS = {
    "ACCESS_DENIED": "AWS denied a recorded read; the affected evidence is incomplete.",
    "THROTTLED": "AWS throttled a recorded read; the affected evidence is incomplete.",
    "INVALID_RESPONSE": "A recorded response could not be validated as normalized evidence.",
    "REQUEST_TIMEOUT": "A recorded AWS read timed out before complete evidence was obtained.",
    "ENDPOINT_CONNECTION_FAILED": "A recorded AWS endpoint connection failed.",
    "CREDENTIALS_INVALID": "The recorded collection could not continue with valid AWS credentials.",
    "BUDGET_EXHAUSTED": "A recorded evidence read stopped at its configured page or time budget.",
    "EVALUATION_INCOMPLETE": "A registered evaluation lacked validated evidence required for a conclusion.",
    "COLLECTION_INCOMPLETE": "A required collection completion marker is absent.",
    "SCOPE_NOT_RECORDED": "Requested scope or evaluation evidence was not recorded in this result.",
    "CAUSE_NOT_ESTABLISHED": "Collection is incomplete, but the normalized evidence does not establish a specific cause.",
}


def reason_code(operation: object, message: object) -> str:
    if isinstance(operation, str) and operation in _OPERATION_REASONS:
        return _OPERATION_REASONS[operation]
    if isinstance(message, str):
        return _MESSAGE_REASONS.get(message, "CAUSE_NOT_ESTABLISHED")
    return "CAUSE_NOT_ESTABLISHED"


def known_operation(service: str, value: object) -> str | None:
    if not isinstance(value, str):
        return None
    allowed = _COLLECTION_OPERATIONS.get(service, frozenset()) | _EVALUATION_OPERATIONS
    return value if value in allowed else None


def coverage_issue_rows(
    account_id: str, region: str | None, service: str, issues: list[dict]
) -> list[dict]:
    """Project bounded diagnostics for all registered services; no raw messages.

    Shared with contextual scope coverage. The exact-message and operation
    allowlists are intentionally stricter than historical Evidence Pack policy.
    """
    ordered = sorted(
        issues,
        key=lambda issue: (
            str(issue.get("operation", "")),
            str(issue.get("resource_id") or ""),
            reason_code(issue.get("operation"), issue.get("message")),
            str(issue.get("message", "")),
        ),
    )
    duplicates: Counter[tuple[str, str, str]] = Counter()
    result = []
    for issue in ordered:
        reason = reason_code(issue.get("operation"), issue.get("message"))
        trusted_operation = known_operation(service, issue.get("operation"))
        resource_id = (
            issue.get("resource_id") if isinstance(issue.get("resource_id"), str) else None
        )
        identity = (trusted_operation or "", resource_id or "", reason)
        ordinal = duplicates[identity]
        duplicates[identity] += 1
        digest_material = [account_id, region or "", service, *identity, str(ordinal)]
        digest = hashlib.sha256(
            json.dumps(digest_material, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest()[:20]
        result.append(
            {
                "reason_code": reason,
                "explanation": _EXPLANATIONS[reason],
                "operation": trusted_operation,
                "resource_id": resource_id,
                "issue_reference": {
                    "source_field": f"report.coverage.{service}.issues",
                    "id": f"issue-{digest}",
                    "occurrence": ordinal + 1,
                },
            }
        )
    return result
