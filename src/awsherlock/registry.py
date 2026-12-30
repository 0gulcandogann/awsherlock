"""Canonical ordered registry for supported services and security checks."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.access_analyzer import collect_access_analyzer
from awsherlock.collectors.apigateway import collect_apigateway
from awsherlock.collectors.cloudtrail import collect_cloudtrail
from awsherlock.collectors.codebuild import collect_codebuild
from awsherlock.collectors.codepipeline import collect_codepipeline
from awsherlock.collectors.bedrock import collect_bedrock
from awsherlock.collectors.common import CollectionResult
from awsherlock.collectors.config import collect_config
from awsherlock.collectors.containers import collect_ecr, collect_ecs, collect_eks
from awsherlock.collectors.dynamodb import collect_dynamodb
from awsherlock.collectors.ec2 import collect_ec2
from awsherlock.collectors.efs import collect_efs
from awsherlock.collectors.guardduty import collect_guardduty
from awsherlock.collectors.iam import collect_iam
from awsherlock.collectors.kms import collect_kms
from awsherlock.collectors.lambda_service import collect_lambda
from awsherlock.collectors.messaging import collect_sns, collect_sqs
from awsherlock.collectors.rds import collect_rds
from awsherlock.collectors.s3 import collect_s3
from awsherlock.collectors.secrets import collect_secrets
from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.audit import CLOUDTRAIL_RULES, KMS_RULES
from awsherlock.rules.bedrock import BEDROCK_RULES
from awsherlock.rules.containers import ECR_RULES, ECS_RULES, EKS_RULES
from awsherlock.rules.dynamodb import DYNAMODB_RULES
from awsherlock.rules.ec2 import EC2_RULES
from awsherlock.rules.fact_rule import FactRule
from awsherlock.rules.guardduty import GUARDDUTY_RULES
from awsherlock.rules.iam import DIRECT_RULES, IAM_RULES, OWN_RULES, ROOT_RULES
from awsherlock.rules.messaging import APIGATEWAY_RULES, SNS_RULES, SQS_RULES
from awsherlock.rules.pipelines import CODEBUILD_RULES, CODEPIPELINE_RULES
from awsherlock.rules.rds import RDS_RULES
from awsherlock.rules.s3 import S3_RULES
from awsherlock.rules.serverless import LAMBDA_RULES, SECRET_RULES
from awsherlock.rules.trust import TRUST_RULES
from awsherlock.services import SERVICES
from awsherlock.rules.settings import (
    ACL_RULES,
    ANALYZER_RULES,
    CONFIG_RULES,
    EC2_SETTING_RULES,
    EFS_RULES,
    PASSWORD_RULES,
    TLS_RULES,
)

Collector = Callable[[ScanContext], CollectionResult]


class RegisteredEvaluator(Protocol):
    required_fact: str

    def evaluate(self, resource: Resource) -> list[Finding]: ...


class NumberedEvaluator(RegisteredEvaluator, Protocol):
    number: int


@dataclass(frozen=True, kw_only=True)
class CheckSpec:
    """Discovery metadata paired with the existing runtime evaluator."""

    identifier: str
    title: str
    severity: Severity
    service: str
    required_fact: str
    remediation: str
    references: tuple[str, ...]
    scope_limitations: str
    evaluator: RegisteredEvaluator


@dataclass(frozen=True, kw_only=True)
class ServiceSpec:
    """One supported service, its normalized facts and ordered checks."""

    identifier: str
    scope: str
    default_enabled: bool
    collector: Collector
    resource_facts: Mapping[str, frozenset[str]]
    evaluators: tuple[RegisteredEvaluator, ...]
    checks: tuple[CheckSpec, ...]
    completed_operations: tuple[str, ...] = ()


_SCOPES = {
    "iam": "Global IAM policy indicators and opt-in role/user governance; missing facts and incomplete policy joins appear in coverage issues. Declarations and observed callers are separate evidence; effective permissions are not simulated.",
    "s3": "Bucket configuration with known account Block Public Access context; missing bucket facts appear in coverage issues. Effective anonymous access is not evaluated.",
    "ec2": "Regional configuration; identified resources retain valid facts when another fact is invalid, with missing facts in coverage issues. Routes and application controls are not evaluated. Default network ACLs are not judged.",
    "lambda": "Regional function metadata indicators; missing URL, role-policy or runtime facts appear in coverage issues. Function code is not read, and of variables only names that look like a secret are kept, never values.",
    "secretsmanager": "Regional secret metadata indicators; missing rotation, policy or encryption facts appear in coverage issues. Secret values are never read.",
    "cloudtrail": "Regional trail indicators; missing facts appear in coverage issues. CT-004 needs source and read/write context. Full API logging, delivery and retention are unverified.",
    "kms": "Regional key configuration indicators; missing rotation or policy facts appear in coverage issues for discovered keys. AWS-managed key policies are excluded.",
    "rds": "Opt-in regional manual snapshot restore permissions, and encryption, public access, minor upgrades and Availability Zones of DB instances and clusters. Findings are configuration indicators; actual data access, internet reachability, key policy and encryption in transit are not verified.",
    "guardduty": "Opt-in regional detector presence and enabled status. Optional protection plans and other Regions are not verified.",
    "dynamodb": "Opt-in regional table point-in-time recovery status. On-demand backups, restore success and other Regions are not verified.",
    "bedrock": "Opt-in regional Amazon Bedrock Runtime logging and Agents Classic DRAFT configuration indicators. Other inference endpoints, deployed aliases, published versions, effective permissions, reachability, prompts and model content are not evaluated.",
    "codebuild": "Opt-in regional CodeBuild project settings: pull request triggers, names of plaintext variables, public results and attached role policies. Variable values, webhook secrets and buildspecs are never kept. Repository visibility, source-side protections and effective permissions are not evaluated.",
    "codepipeline": "Opt-in regional CodePipeline source type, attached role policies and the CodeBuild projects a pipeline starts. Tokens, approvals, triggers and effective permissions are not evaluated.",
    "config": "Opt-in regional AWS Config recorder: present, running and recording every supported type. Delivery, rules and global resource types are not evaluated.",
    "ecr": "Opt-in regional ECR private repositories: conditionless public policies, scanning of new images and tag overwriting. Images, findings of a scan and the registry policy are not read.",
    "ecs": "Opt-in regional ECS services and the task definitions they use: privileged containers, names of plaintext variables, public addresses and attached task role policies. Variable values are never kept. Tasks started without a service are not seen.",
    "eks": "Opt-in regional EKS cluster endpoint and audit log settings. Nothing inside the cluster is read.",
    "sqs": "Opt-in regional SQS queue policies without conditions and encryption at rest. Messages are never read.",
    "sns": "Opt-in regional SNS topic policies without conditions. Messages and subscribers are not read.",
    "apigateway": "Opt-in regional API Gateway routes without an authorizer or API key, and stages without an access log. Private APIs, APIs with a resource policy and APIs without a stage have no route findings. What an integration checks itself is not known.",
    "efs": "Opt-in regional EFS file systems: encryption at rest. Files, mount targets and file system policies are not read.",
    "accessanalyzer": "Opt-in regional check for an active analyzer of external access. Its findings are not read, and an analyzer in another account of the organization is not seen.",
}
_SCOPES |= {service.identifier: service.scope for service in SERVICES}

_S3_TITLES = (
    "S3 bucket public access safeguards are incomplete",
    "S3 default encryption configuration needs review",
    "S3 bucket versioning is not enabled",
    "S3 server access logging is disabled",
    "S3 bucket policy is classified as public",
)
_S3_REMEDIATION = (
    "Review intended access and enable all four bucket Block Public Access settings.",
    "Review the default encryption configuration and select SSE-S3, SSE-KMS, or DSSE-KMS.",
    "Enable bucket versioning and review lifecycle retention requirements.",
    "Configure an appropriate server access logging destination.",
    "Review the bucket policy and restrict access to intended principals and conditions.",
)


def _check(
    identifier: str,
    service: str,
    evaluator: RegisteredEvaluator,
    severity: Severity,
    references: tuple[str, ...],
    *,
    title: str | None = None,
    remediation: str | None = None,
) -> CheckSpec:
    return CheckSpec(
        identifier=identifier,
        title=title if title is not None else getattr(evaluator, "title"),
        severity=severity,
        service=service,
        required_fact=evaluator.required_fact,
        remediation=remediation if remediation is not None else getattr(evaluator, "remediation"),
        references=references,
        scope_limitations=_SCOPES[service],
        evaluator=evaluator,
    )


def _written(rules: tuple[FactRule, ...]) -> tuple[CheckSpec, ...]:
    """Rules written as data already know everything about their check."""
    return tuple(
        _check(
            f"AWSH-{rule.prefix}-{rule.number:03}",
            rule.service,
            rule,
            rule.severity,
            (rule.reference,),
        )
        for rule in rules
    )


def _numbered(
    service: str,
    prefix: str,
    rules: tuple[NumberedEvaluator, ...],
    severities: tuple[Severity, ...],
    reference: str,
    *,
    remediation: str | None = None,
) -> tuple[CheckSpec, ...]:
    return tuple(
        _check(
            f"AWSH-{prefix}-{rule.number:03}",
            service,
            rule,
            severity,
            (reference,),
            remediation=remediation,
        )
        for rule, severity in zip(rules, severities, strict=True)
    )


_IDENTITY_COMMON = frozenset(
    {
        "identity_requested",
        "identity_profile",
        "identity_approval",
        "identity_policy_context",
        "identity_bindings",
        "identity_activity",
        "identity_analyzer_findings",
    }
)


def _resource_facts(entries: dict[str, set[str] | frozenset[str]]) -> Mapping[str, frozenset[str]]:
    return MappingProxyType({kind: frozenset(facts) for kind, facts in entries.items()})


_IAM_CHECKS = _numbered(
    "iam",
    "IAM",
    IAM_RULES[: -len(ROOT_RULES + PASSWORD_RULES + DIRECT_RULES + TRUST_RULES + OWN_RULES)],
    (
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.HIGH,
    ),
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
) + tuple(
    _check(
        f"AWSH-IAM-{rule.number:03}",
        "iam",
        rule,
        Severity.CRITICAL,
        ("https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html",),
    )
    for rule in ROOT_RULES
)
_IAM_CHECKS += _written(PASSWORD_RULES) + tuple(
    _check(
        f"AWSH-IAM-{rule.number:03}",
        "iam",
        rule,
        Severity.LOW,
        ("https://docs.aws.amazon.com/IAM/latest/UserGuide/id_groups.html",),
    )
    for rule in DIRECT_RULES
)
_IAM_CHECKS += _written(TRUST_RULES) + _written(OWN_RULES)
_S3_CHECKS = tuple(
    _check(
        f"AWSH-S3-{index:03}",
        "s3",
        rule,
        severity,
        (
            (
                "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
                if index == 1
                else "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html"
            ),
        ),
        title=_S3_TITLES[index - 1],
        remediation=_S3_REMEDIATION[index - 1],
    )
    for index, (rule, severity) in enumerate(
        zip(
            S3_RULES[: -len(TLS_RULES + ACL_RULES)],
            (Severity.MEDIUM, Severity.LOW, Severity.MEDIUM, Severity.LOW, Severity.HIGH),
            strict=True,
        ),
        1,
    )
)
_S3_CHECKS += _written(TLS_RULES + ACL_RULES)
_EC2_CHECKS = _numbered(
    "ec2",
    "EC2",
    EC2_RULES[: -len(EC2_SETTING_RULES)],
    (
        Severity.HIGH,
        Severity.HIGH,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.MEDIUM,
    ),
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security.html",
) + _written(EC2_SETTING_RULES)
_LAMBDA_CHECKS = _numbered(
    "lambda",
    "LAMBDA",
    LAMBDA_RULES[:3],
    (Severity.HIGH, Severity.HIGH, Severity.MEDIUM),
    "https://docs.aws.amazon.com/lambda/",
) + _written(LAMBDA_RULES[3:])
_SECRET_CHECKS = _numbered(
    "secretsmanager",
    "SECRET",
    SECRET_RULES,
    (Severity.MEDIUM, Severity.HIGH, Severity.MEDIUM),
    "https://docs.aws.amazon.com/secretsmanager/",
)
_CLOUDTRAIL_CHECKS = _numbered(
    "cloudtrail",
    "CT",
    CLOUDTRAIL_RULES[:-1],
    (Severity.HIGH, Severity.MEDIUM, Severity.MEDIUM, Severity.MEDIUM),
    "https://docs.aws.amazon.com/cloudtrail/",
) + (
    _check(
        "AWSH-CT-005",
        "cloudtrail",
        CLOUDTRAIL_RULES[-1],
        Severity.LOW,
        (CLOUDTRAIL_RULES[-1].reference,),
    ),
)
_KMS_CHECKS = _numbered(
    "kms",
    "KMS",
    KMS_RULES,
    (Severity.MEDIUM, Severity.HIGH),
    "https://docs.aws.amazon.com/kms/",
)
_RDS_CHECKS = (
    _check(
        "AWSH-RDS-001",
        "rds",
        RDS_RULES[0],
        Severity.HIGH,
        (
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.Public.html",
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-share-snapshot.public.html",
        ),
    ),
    _check(
        "AWSH-RDS-002",
        "rds",
        RDS_RULES[1],
        Severity.MEDIUM,
        ("https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",),
    ),
    _check(
        "AWSH-RDS-003",
        "rds",
        RDS_RULES[2],
        Severity.MEDIUM,
        (
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
        ),
    ),
    _check("AWSH-RDS-004", "rds", RDS_RULES[3], Severity.MEDIUM, (RDS_RULES[3].reference,)),
    _check("AWSH-RDS-005", "rds", RDS_RULES[4], Severity.LOW, (RDS_RULES[4].reference,)),
)
_GUARDDUTY_CHECKS = (
    _check(
        "AWSH-GD-001",
        "guardduty",
        GUARDDUTY_RULES[0],
        Severity.MEDIUM,
        ("https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html",),
    ),
)
_DYNAMODB_CHECKS = (
    _check(
        "AWSH-DDB-001",
        "dynamodb",
        DYNAMODB_RULES[0],
        Severity.MEDIUM,
        (
            "https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Point-in-time-recovery.html",
        ),
    ),
)
_BEDROCK_CHECKS = (
    _check(
        "AWSH-BEDROCK-001",
        "bedrock",
        BEDROCK_RULES[0],
        Severity.MEDIUM,
        (
            "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_GetAgent.html",
            "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_GuardrailConfiguration.html",
        ),
    ),
    _check(
        "AWSH-BEDROCK-002",
        "bedrock",
        BEDROCK_RULES[1],
        Severity.LOW,
        (
            "https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html",
            "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetModelInvocationLoggingConfiguration.html",
        ),
    ),
)


_CODEBUILD_CHECKS = _written(CODEBUILD_RULES)
_CODEPIPELINE_CHECKS = _written(CODEPIPELINE_RULES)

SERVICE_SPECS = (
    ServiceSpec(
        identifier="iam",
        scope=_SCOPES["iam"],
        default_enabled=True,
        collector=collect_iam,
        resource_facts=_resource_facts(
            {
                "user": {"attached", "statements", "boundary", "console_mfa"} | _IDENTITY_COMMON,
                "role": {
                    "attached",
                    "statements",
                    "trust",
                    "boundary",
                    "identity_trust",
                    "identity_usage",
                }
                | _IDENTITY_COMMON,
                "group": {"attached", "statements"},
                "policy": {"statements", "attachments"},
                "access_key": {"key_age", "key_stale"},
                "root_user": {"root_keys", "root_mfa"},
                "password_policy": {"password_policy"},
            }
        ),
        evaluators=IAM_RULES,
        checks=_IAM_CHECKS,
    ),
    ServiceSpec(
        identifier="s3",
        scope=_SCOPES["s3"],
        default_enabled=True,
        collector=collect_s3,
        resource_facts=_resource_facts(
            {
                "bucket": {
                    "public_access_block",
                    "account_public_access_block",
                    "encryption",
                    "versioning",
                    "logging",
                    "policy_public",
                    "tls_only",
                    "public_acl",
                }
            }
        ),
        evaluators=S3_RULES,
        checks=_S3_CHECKS,
    ),
    ServiceSpec(
        identifier="ec2",
        scope=_SCOPES["ec2"],
        default_enabled=True,
        collector=collect_ec2,
        resource_facts=_resource_facts(
            {
                "security-group": {"ingress", "name"},
                "instance": {"metadata", "addresses", "name"},
                "volume": {"encrypted", "name"},
                "regional-settings": {"ebs_default_encryption"},
                "vpc": {"flow_logs", "name"},
                "default-security-group": {"default_rules"},
                "network-acl": {"remote_admin"},
                "snapshot": {"public", "name"},
                "image": {"public", "name"},
            }
        ),
        evaluators=EC2_RULES,
        checks=_EC2_CHECKS,
    ),
    ServiceSpec(
        identifier="lambda",
        scope=_SCOPES["lambda"],
        default_enabled=True,
        collector=collect_lambda,
        resource_facts=_resource_facts(
            {
                "function": {
                    "urls",
                    "runtime",
                    "role_policies",
                    "secret_like_names",
                    "policy",
                    "open_services",
                }
            }
        ),
        evaluators=LAMBDA_RULES,
        checks=_LAMBDA_CHECKS,
    ),
    ServiceSpec(
        identifier="secretsmanager",
        scope=_SCOPES["secretsmanager"],
        default_enabled=True,
        collector=collect_secrets,
        resource_facts=_resource_facts({"secret": {"rotation", "policy", "encryption"}}),
        evaluators=SECRET_RULES,
        checks=_SECRET_CHECKS,
    ),
    ServiceSpec(
        identifier="cloudtrail",
        scope=_SCOPES["cloudtrail"],
        default_enabled=True,
        collector=collect_cloudtrail,
        resource_facts=_resource_facts(
            {
                "trail": {
                    "trail_settings",
                    "trail_status",
                    "management_events",
                    "management_excluded_sources",
                    "management_event_types",
                    "kms_encrypted",
                },
                "regional_summary": {"usable_trail"},
            }
        ),
        evaluators=CLOUDTRAIL_RULES,
        checks=_CLOUDTRAIL_CHECKS,
    ),
    ServiceSpec(
        identifier="kms",
        scope=_SCOPES["kms"],
        default_enabled=True,
        collector=collect_kms,
        resource_facts=_resource_facts({"key": {"rotation", "policy"}}),
        evaluators=KMS_RULES,
        checks=_KMS_CHECKS,
    ),
    ServiceSpec(
        identifier="rds",
        scope=_SCOPES["rds"],
        default_enabled=False,
        collector=collect_rds,
        resource_facts=_resource_facts(
            {
                "db-snapshot": {"restore_public"},
                "db-cluster-snapshot": {"restore_public"},
                "db-instance": {
                    "storage_encrypted",
                    "publicly_accessible",
                    "minor_upgrades",
                    "zones",
                },
                "db-cluster-member": {"publicly_accessible", "minor_upgrades"},
                "db-cluster": {"storage_encrypted", "zones"},
            }
        ),
        evaluators=RDS_RULES,
        checks=_RDS_CHECKS,
        completed_operations=("DescribeDBInstances", "DescribeDBClusters"),
    ),
    ServiceSpec(
        identifier="guardduty",
        scope=_SCOPES["guardduty"],
        default_enabled=False,
        collector=collect_guardduty,
        resource_facts=_resource_facts({"regional-summary": {"enabled_detector_present"}}),
        evaluators=GUARDDUTY_RULES,
        checks=_GUARDDUTY_CHECKS,
    ),
    ServiceSpec(
        identifier="dynamodb",
        scope=_SCOPES["dynamodb"],
        default_enabled=False,
        collector=collect_dynamodb,
        resource_facts=_resource_facts({"table": {"pitr_enabled"}}),
        evaluators=DYNAMODB_RULES,
        checks=_DYNAMODB_CHECKS,
    ),
    ServiceSpec(
        identifier="bedrock",
        scope=_SCOPES["bedrock"],
        default_enabled=False,
        collector=collect_bedrock,
        resource_facts=_resource_facts(
            {
                "agent": {
                    "agent_status",
                    "agent_version",
                    "execution_role_arn",
                    "guardrail_configuration",
                    "name",
                },
                "regional-settings": {"model_invocation_logging_configuration"},
            }
        ),
        evaluators=BEDROCK_RULES,
        checks=_BEDROCK_CHECKS,
        completed_operations=("ListAgents",),
    ),
    ServiceSpec(
        identifier="codebuild",
        scope=_SCOPES["codebuild"],
        default_enabled=False,
        collector=collect_codebuild,
        resource_facts=_resource_facts(
            {
                "project": {
                    "pull_request_access",
                    "secret_like_names",
                    "results_public",
                    "service_role",
                    "role_policies",
                }
            }
        ),
        evaluators=CODEBUILD_RULES,
        checks=_CODEBUILD_CHECKS,
    ),
    ServiceSpec(
        identifier="codepipeline",
        scope=_SCOPES["codepipeline"],
        default_enabled=False,
        collector=collect_codepipeline,
        resource_facts=_resource_facts(
            {
                "pipeline": {
                    "legacy_github_source",
                    "build_projects",
                    "service_role",
                    "role_policies",
                }
            }
        ),
        evaluators=CODEPIPELINE_RULES,
        checks=_CODEPIPELINE_CHECKS,
    ),
    ServiceSpec(
        identifier="config",
        scope=_SCOPES["config"],
        default_enabled=False,
        collector=collect_config,
        resource_facts=_resource_facts({"regional-summary": {"recorder"}}),
        evaluators=CONFIG_RULES,
        checks=_written(CONFIG_RULES),
    ),
    ServiceSpec(
        identifier="ecr",
        scope=_SCOPES["ecr"],
        default_enabled=False,
        collector=collect_ecr,
        resource_facts=_resource_facts({"repository": {"policy", "scanned", "mutable_tags"}}),
        evaluators=ECR_RULES,
        checks=_written(ECR_RULES),
    ),
    ServiceSpec(
        identifier="ecs",
        scope=_SCOPES["ecs"],
        default_enabled=False,
        collector=collect_ecs,
        resource_facts=_resource_facts(
            {
                "service": {"public_ip"},
                "task-definition": {"privileged", "secret_like_names", "role_policies"},
            }
        ),
        evaluators=ECS_RULES,
        checks=_written(ECS_RULES),
    ),
    ServiceSpec(
        identifier="eks",
        scope=_SCOPES["eks"],
        default_enabled=False,
        collector=collect_eks,
        resource_facts=_resource_facts({"cluster": {"public_endpoint", "audit_log"}}),
        evaluators=EKS_RULES,
        checks=_written(EKS_RULES),
    ),
    ServiceSpec(
        identifier="sqs",
        scope=_SCOPES["sqs"],
        default_enabled=False,
        collector=collect_sqs,
        resource_facts=_resource_facts({"queue": {"policy", "encrypted", "open_services"}}),
        evaluators=SQS_RULES,
        checks=_written(SQS_RULES),
    ),
    ServiceSpec(
        identifier="sns",
        scope=_SCOPES["sns"],
        default_enabled=False,
        collector=collect_sns,
        resource_facts=_resource_facts({"topic": {"policy", "open_services"}}),
        evaluators=SNS_RULES,
        checks=_written(SNS_RULES),
    ),
    ServiceSpec(
        identifier="apigateway",
        scope=_SCOPES["apigateway"],
        default_enabled=False,
        collector=collect_apigateway,
        resource_facts=_resource_facts({"api": {"open_routes", "unlogged_stages"}}),
        evaluators=APIGATEWAY_RULES,
        checks=_written(APIGATEWAY_RULES),
    ),
    ServiceSpec(
        identifier="efs",
        scope=_SCOPES["efs"],
        default_enabled=False,
        collector=collect_efs,
        resource_facts=_resource_facts({"file-system": {"encrypted", "name"}}),
        evaluators=EFS_RULES,
        checks=_written(EFS_RULES),
    ),
    ServiceSpec(
        identifier="accessanalyzer",
        scope=_SCOPES["accessanalyzer"],
        default_enabled=False,
        collector=collect_access_analyzer,
        resource_facts=_resource_facts({"regional-summary": {"external_analyzer"}}),
        evaluators=ANALYZER_RULES,
        checks=_written(ANALYZER_RULES),
    ),
)

SERVICE_SPECS += tuple(
    ServiceSpec(
        identifier=service.identifier,
        scope=service.scope,
        default_enabled=False,
        collector=service.collector,
        resource_facts=_resource_facts({kind: set(facts) for kind, facts in service.facts.items()}),
        evaluators=service.checks,
        checks=_written(service.checks),
    )
    for service in SERVICES
)
# The same answer in every region, so one scan of these is enough.
WHOLE_ACCOUNT = frozenset({"iam", "s3"}) | {s.identifier for s in SERVICES if s.whole_account}
_SERVICE_INDEX = MappingProxyType({spec.identifier: spec for spec in SERVICE_SPECS})
RESOURCE_FACTS = MappingProxyType(
    {
        (service.identifier, resource_type): facts
        for service in SERVICE_SPECS
        for resource_type, facts in service.resource_facts.items()
    }
)


def _validate_registry() -> None:
    if len(_SERVICE_INDEX) != len(SERVICE_SPECS):
        raise ValueError("Duplicate service identifier")
    checks = check_specs()
    if len({spec.identifier for spec in checks}) != len(checks):
        raise ValueError("Duplicate check identifier")
    for service in SERVICE_SPECS:
        if not service.resource_facts or not service.checks:
            raise ValueError("Service registry entries require facts and checks")
        if any(check.service != service.identifier for check in service.checks):
            raise ValueError("Check service does not match registry owner")
        if len(service.evaluators) != len(service.checks) or any(
            check.evaluator is not evaluator
            for check, evaluator in zip(service.checks, service.evaluators)
        ):
            raise ValueError("Check evaluator differs from registered evaluator tuple")
        if any(check.required_fact != check.evaluator.required_fact for check in service.checks):
            raise ValueError("Check primary fact differs from evaluator")


def service_spec(identifier: str) -> ServiceSpec:
    return _SERVICE_INDEX[identifier]


def check_specs() -> tuple[CheckSpec, ...]:
    return tuple(check for service in SERVICE_SPECS for check in service.checks)


_validate_registry()
