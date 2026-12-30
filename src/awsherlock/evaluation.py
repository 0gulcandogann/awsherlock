"""Shared live/offline evaluation and structured report data."""

from dataclasses import asdict, dataclass, field
from awsherlock.collectors.common import CollectionIssue
from awsherlock.engine import evaluate_rules
from awsherlock.models import Finding, Resource, Severity
from awsherlock.coverage import coverage_status
from awsherlock.registry import service_spec
from awsherlock.snapshot import FACTS, Snapshot

GOVERNANCE_RULES = range(7, 13)  # IAM checks that somebody has to ask for.


@dataclass
class Report:
    metadata: dict
    findings: list[Finding]
    coverage: list[dict]
    identities: list[dict] = field(default_factory=list)
    suppression_audit: list[dict] | None = None
    suppression_matches: dict[int, dict] = field(default_factory=dict)
    # Checks that had something to look at, and lists that were read to the end.
    judged: set[str] = field(default_factory=set)

    @property
    def incomplete(self) -> bool:
        return any(entry["status"] != "COMPLETE" for entry in self.coverage)

    def to_dict(self) -> dict:
        findings = [finding.to_dict() for finding in self.findings]
        for index, suppression in self.suppression_matches.items():
            findings[index]["suppression"] = suppression
        summary = {
            "resources": sum(entry["resources"] for entry in self.coverage),
            "findings": len(self.findings),
            "checks_evaluated": sum(entry["evaluated"] for entry in self.coverage),
            "incomplete": self.incomplete,
            "severity": {
                severity.value: sum(f.severity == severity for f in self.findings)
                for severity in Severity
            },
        }
        if self.suppression_audit is not None:
            summary["suppressed"] = len(self.suppression_matches)
            summary["expired_suppressions"] = sum(
                entry["status"] == "EXPIRED" for entry in self.suppression_audit
            )
        return {
            **({"identities": self.identities} if self.identities else {}),
            **(
                {"suppressions": self.suppression_audit}
                if self.suppression_audit is not None
                else {}
            ),
            "metadata": self.metadata,
            "coverage": self.coverage,
            "findings": findings,
            "summary": summary,
        }


def cloudtrail_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent CloudTrail facts without exporting raw collector payloads."""
    operation = {
        "management_events": "GetEventSelectors",
        "management_excluded_sources": "GetEventSelectors",
        "trail_settings": "TrailSettings",
        "kms_encrypted": "TrailEncryption",
    }.get(fact)
    failed = (
        any(
            issue.operation == operation and issue.resource_id in {None, resource.resource_id}
            for issue in collection_issues
        )
        if operation
        else bool(collection_issues)
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def s3_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Tie absent bucket facts to only that bucket's known read failure."""
    operation = {
        "public_access_block": "GetPublicAccessBlock",
        "encryption": "GetBucketEncryption",
        "versioning": "GetBucketVersioning",
        "logging": "GetBucketLogging",
        "policy_public": "GetBucketPolicyStatus",
        "tls_only": "GetBucketPolicy",
        "public_acl": "GetBucketAcl",
    }[fact]
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def secret_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent secret metadata without exposing policy or key details."""
    operation = {
        "rotation": "RotationMetadata",
        "policy": "GetResourcePolicy",
        "encryption": "DescribeKey",
    }[fact]
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def lambda_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent function facts without exposing code or environment values."""
    operation = {
        "urls": "ListFunctionUrlConfigs",
        "role_policies": "ListAttachedRolePolicies",
        "runtime": "ManagedRuntime (images/unknown runtimes not scanned)",
        "secret_like_names": "FunctionVariables",
        "policy": "GetPolicy",
        "open_services": "GetPolicy",
    }[fact]
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def kms_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent key facts without including policy or key material."""
    operation = {"rotation": "GetKeyRotationStatus", "policy": "GetKeyPolicy"}[fact]
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def ec2_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Relate absent EC2 facts only to a matching resource and normalized read."""
    operation = {
        "ingress": "describe_security_groups",
        "metadata": "describe_instances.metadata",
        "addresses": "describe_instances.addresses",
        "encrypted": "describe_volumes",
        "ebs_default_encryption": "get_ebs_encryption_by_default",
        "flow_logs": "describe_flow_logs",
        "default_rules": "describe_security_groups",
        "remote_admin": "describe_network_acls",
        "public": "describe_snapshots",
    }[fact]
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def rds_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    operation = {
        "db-instance": "DescribeDBInstances",
        "db-cluster-member": "DescribeDBInstances",
        "db-cluster": "DescribeDBClusters",
        "db-snapshot": "DescribeDBSnapshotAttributes",
    }.get(resource.resource_type, "DescribeDBClusterSnapshotAttributes")
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def guardduty_missing_fact_issue(
    resource: Resource, identifier: str, collection_issues: list[CollectionIssue]
) -> dict:
    reason = (
        "a related collection issue is recorded separately"
        if any(issue.operation in {"ListDetectors", "GetDetector"} for issue in collection_issues)
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id,
            "RequiredFact",
            f"{identifier} requires enabled_detector_present; {reason}.",
        )
    )


def dynamodb_missing_fact_issue(
    resource: Resource, identifier: str, collection_issues: list[CollectionIssue]
) -> dict:
    failed = any(
        issue.operation == "DescribeContinuousBackups" and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires pitr_enabled; {reason}."
        )
    )


def setting_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain an absent fact of a service without special cases, without its settings."""
    failed = any(issue.resource_id == resource.resource_id for issue in collection_issues)
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def bedrock_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    operation = (
        "GetAgent"
        if fact == "guardrail_configuration"
        else "GetModelInvocationLoggingConfiguration"
    )
    failed = any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def iam_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent core IAM facts without exposing credential or policy data."""
    operation = {
        "attached": "PolicyNormalization",
        "statements": "PolicyNormalization",
        "console_mfa": "ConsoleMFA",
        "key_stale": "GetAccessKeyLastUsed",
        "root_keys": "GetAccountSummary",
        "root_mfa": "GetAccountSummary",
        "password_policy": "GetAccountPasswordPolicy",
        "trust": "TrustPolicy",
    }.get(fact)
    failed = operation is not None and any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def iam_governance_missing_fact_issue(
    resource: Resource, identifier: str, fact: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Explain absent opt-in identity evidence without exporting raw data."""
    operation = {
        "identity_profile": "IdentityProfile",
        "identity_trust": "RoleTrust",
        "identity_usage": "RoleLastUsed",
    }.get(fact)
    failed = operation is not None and any(
        issue.operation == operation and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent from this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id, "RequiredFact", f"{identifier} requires {fact}; {reason}."
        )
    )


def iam_policy_context_issue(
    resource: Resource, identifier: str, collection_issues: list[CollectionIssue]
) -> dict:
    """Known grants remain findings, but incomplete joins cannot be a PASS."""
    failed = any(
        issue.operation == "IdentityPolicyContext" and issue.resource_id == resource.resource_id
        for issue in collection_issues
    )
    reason = (
        "a related collection issue is recorded separately"
        if failed
        else "the fact is absent or incomplete in this snapshot"
    )
    return asdict(
        CollectionIssue(
            resource.resource_id,
            "RequiredFact",
            f"{identifier} requires complete identity_policy_context; {reason}.",
        )
    )


def finalize_resource_selection(report: Report) -> None:
    """Unmatched selectors are assessed once across all account/region scopes."""
    selected = report.metadata.get("selected_resources", [])
    matched = set(report.metadata.get("matched_resource_selectors", []))
    unmatched = [selector for selector in selected if selector not in matched]
    if unmatched:
        report.coverage.append(
            {
                "account_id": report.metadata["account_id"],
                "service": "selection",
                "status": "NOT_SCANNED",
                "resources": 0,
                "evaluated": 0,
                "not_scanned": 0,
                "findings": 0,
                "issues": [
                    {
                        "resource_id": selector,
                        "operation": "ResourceSelection",
                        "message": "Requested resource was not discovered in the selected scope",
                    }
                    for selector in unmatched
                ],
            }
        )


# Facts that a kind of resource got after a release, and what reads them. A failed read always
# leaves an issue, so without one the scan is from before, and stays as complete as it was.
_ADDED_LATER = {
    ("s3", "bucket", "tls_only"): "GetBucketPolicy",
    ("s3", "bucket", "public_acl"): "GetBucketAcl",
    ("lambda", "function", "open_services"): "GetPolicy",
    ("sqs", "queue", "open_services"): "GetQueueAttributes",
    ("sns", "topic", "open_services"): "GetTopicAttributes",
    ("cloudtrail", "trail", "kms_encrypted"): "TrailEncryption",
    ("rds", "db-instance", "minor_upgrades"): "DescribeDBInstances",
    ("rds", "db-instance", "zones"): "DescribeDBInstances",
}


def evaluate_snapshot(
    snapshot: Snapshot,
    selected_checks: list[str] | None = None,
    selected_resources: list[str] | None = None,
    *,
    report_unmatched: bool = True,
    identity_governance: bool = False,
    identity_inventory: dict | None = None,
) -> Report:
    # Common validation prevents malformed offline data from being treated as PASS.
    metadata = snapshot.to_dict()["metadata"]
    if identity_inventory is not None:
        from awsherlock.identity_config import validate_inventory

        validate_inventory(identity_inventory)
    matched_resources = set()
    if selected_resources is not None:
        metadata["selected_resources"] = list(selected_resources)
    specifications = {service: service_spec(service) for service in snapshot.services}
    identifiers = {
        service: [check.identifier for check in spec.checks]
        for service, spec in specifications.items()
    }
    if selected_checks is not None:
        known = {identifier for entries in identifiers.values() for identifier in entries}
        if not set(selected_checks) <= known:
            raise ValueError("Selected checks are absent from the selected services/snapshot")
        metadata["selected_checks"] = list(selected_checks)
    findings, judged = [], set()
    coverage = []
    identities = []
    for service, collection in snapshot.services.items():
        checks = specifications[service].checks
        judged.update(collection.completed_operations)
        isolated_bedrock_check = None
        relevant_collection_issues = collection.issues
        if service == "bedrock" and selected_checks is not None:
            selected_bedrock_checks = set(selected_checks) & set(identifiers[service])
            if len(selected_bedrock_checks) == 1:
                isolated_bedrock_check = next(iter(selected_bedrock_checks))
                irrelevant_operations = (
                    {"GetModelInvocationLoggingConfiguration"}
                    if isolated_bedrock_check == "AWSH-BEDROCK-001"
                    else {"ListAgents", "GetAgent"}
                )
                relevant_collection_issues = [
                    issue
                    for issue in collection.issues
                    if issue.operation not in irrelevant_operations
                ]
        issues = [asdict(issue) for issue in relevant_collection_issues]
        if (
            service == "rds"
            and (
                selected_checks is None
                or bool({"AWSH-RDS-002", "AWSH-RDS-003"} & set(selected_checks))
            )
            and "DescribeDBInstances" not in collection.completed_operations
            and not any(issue.operation == "DescribeDBInstances" for issue in collection.issues)
        ):
            issues.append(
                asdict(
                    CollectionIssue(
                        None,
                        "RequiredCollection",
                        "AWSH-RDS-002 and AWSH-RDS-003 require completed DescribeDBInstances collection; absent from this snapshot.",
                    )
                )
            )
        if (
            service == "bedrock"
            and (selected_checks is None or "AWSH-BEDROCK-001" in selected_checks)
            and "ListAgents" not in collection.completed_operations
            and not any(issue.operation == "ListAgents" for issue in collection.issues)
        ):
            issues.append(
                asdict(
                    CollectionIssue(
                        None,
                        "RequiredCollection",
                        "AWSH-BEDROCK-001 requires completed ListAgents collection; absent from this snapshot.",
                    )
                )
            )
        excluded = (
            [identifier for identifier in identifiers[service] if identifier not in selected_checks]
            if selected_checks is not None
            else []
        )
        if excluded and isolated_bedrock_check is None:
            issues.append(
                asdict(
                    CollectionIssue(
                        None,
                        "CheckSelection",
                        "Checks excluded by selection: " + ", ".join(excluded),
                    )
                )
            )
        evaluated = missing = found = 0
        for resource in collection.resources:
            governance = (
                identity_governance
                or resource.data.get("identity_requested", False)
                or selected_checks is not None
                and any(
                    identifier.startswith("AWSH-IAM-")
                    and int(identifier.rsplit("-", 1)[1]) in GOVERNANCE_RULES
                    for identifier in selected_checks
                )
            )
            if (
                governance
                and identity_inventory is not None
                and resource.service == "iam"
                and resource.resource_type in {"role", "user"}
            ):
                from dataclasses import replace
                from awsherlock.identity_config import approval_fact

                resource = replace(
                    resource,
                    data={
                        **resource.data,
                        "identity_approval": approval_fact(
                            resource.account_id, resource.resource_arn, identity_inventory
                        ),
                    },
                )
            matches = (
                {resource.resource_id, resource.resource_arn} & set(selected_resources)
                if selected_resources is not None
                else set()
            )
            matched_resources.update(matches)
            resource_excluded = selected_resources is not None and not matches
            if resource_excluded:
                issues.append(
                    asdict(
                        CollectionIssue(
                            resource.resource_id,
                            "ResourceSelection",
                            "Resource excluded by --resources",
                        )
                    )
                )
            if (
                not resource_excluded
                and service == "s3"
                and "account_public_access_block" not in resource.data
            ):
                issues.append(
                    asdict(
                        CollectionIssue(
                            resource.resource_id,
                            "AccountPublicAccessContext",
                            "Account public-access facts are missing; context was not scanned",
                        )
                    )
                )
            allowed = FACTS[(service, resource.resource_type)]
            for check in checks:
                identifier = check.identifier
                rule = check.evaluator
                if service == "iam" and rule.number in GOVERNANCE_RULES:
                    if (
                        not governance
                        or resource.resource_type not in {"role", "user"}
                        or rule.number == 12
                        and resource.resource_type != "role"
                    ):
                        continue
                fact = check.required_fact
                if fact not in allowed:
                    continue
                if resource.resource_type not in getattr(rule, "kinds", (resource.resource_type,)):
                    continue  # Another kind of resource has a fact of this name too.
                if (
                    service == "iam"
                    and fact == "key_stale"
                    and resource.data.get("key_age", {}).get("active") is False
                ):
                    continue
                if (
                    service == "kms"
                    and fact == "policy"
                    and resource.data.get("rotation", {}).get("reason") == "AWS-managed key"
                ):
                    continue
                if identifier in excluded or resource_excluded:
                    if resource_excluded or isolated_bedrock_check is None:
                        missing += 1
                    continue
                added = _ADDED_LATER.get((service, resource.resource_type, fact))
                if (
                    added is not None
                    and fact not in resource.data
                    and not any(
                        (issue.resource_id, issue.operation) == (resource.resource_id, added)
                        for issue in collection.issues
                    )
                ):
                    continue
                if fact not in resource.data:
                    missing += 1
                    if service == "cloudtrail":
                        issues.append(
                            cloudtrail_missing_fact_issue(
                                resource, identifier, fact, collection.issues
                            )
                        )
                    elif service == "s3":
                        issues.append(
                            s3_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "secretsmanager":
                        issues.append(
                            secret_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "lambda":
                        issues.append(
                            lambda_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "kms":
                        issues.append(
                            kms_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "ec2":
                        issues.append(
                            ec2_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "rds":
                        issues.append(
                            rds_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "guardduty":
                        issues.append(
                            guardduty_missing_fact_issue(resource, identifier, collection.issues)
                        )
                    elif service == "dynamodb":
                        issues.append(
                            dynamodb_missing_fact_issue(resource, identifier, collection.issues)
                        )
                    elif service == "bedrock":
                        issues.append(
                            bedrock_missing_fact_issue(
                                resource, identifier, fact, collection.issues
                            )
                        )
                    elif service == "iam" and rule.number not in GOVERNANCE_RULES:
                        issues.append(
                            iam_missing_fact_issue(resource, identifier, fact, collection.issues)
                        )
                    elif service == "iam":
                        issues.append(
                            iam_governance_missing_fact_issue(
                                resource, identifier, fact, collection.issues
                            )
                        )
                    else:
                        issues.append(
                            setting_missing_fact_issue(
                                resource, identifier, fact, collection.issues
                            )
                        )
                    continue
                if (
                    service == "iam"
                    and governance
                    and resource.resource_type in {"role", "user"}
                    and rule.number in {2, 3, 21}
                    and resource.data.get("identity_policy_context", {}).get("complete") is not True
                ):
                    try:
                        known_findings = evaluate_rules([resource], [rule])
                        findings.extend(known_findings)
                        found += len(known_findings)
                    except (ValueError, TypeError, KeyError, AttributeError):
                        issues.append(
                            asdict(
                                CollectionIssue(
                                    resource.resource_id, "RuleEvaluation", "Invalid rule facts"
                                )
                            )
                        )
                    missing += 1
                    issues.append(iam_policy_context_issue(resource, identifier, collection.issues))
                    continue
                if (
                    service == "cloudtrail"
                    and identifier == "AWSH-CT-004"
                    and resource.data[fact] is True
                ):
                    missing_context = [
                        name
                        for name in ("management_excluded_sources", "management_event_types")
                        if name not in resource.data
                    ]
                    if missing_context:
                        missing += 1
                        issues.extend(
                            cloudtrail_missing_fact_issue(
                                resource, identifier, name, collection.issues
                            )
                            for name in missing_context
                        )
                        continue
                try:
                    result = evaluate_rules([resource], [rule])
                    findings.extend(result)
                    found += len(result)
                    evaluated += 1
                    judged.add(identifier)
                except (ValueError, TypeError, KeyError, AttributeError):
                    missing += 1
                    issues.append(
                        asdict(
                            CollectionIssue(
                                resource.resource_id, "RuleEvaluation", "Invalid rule facts"
                            )
                        )
                    )
            if governance and service == "iam" and resource.resource_type in {"role", "user"}:
                from awsherlock.identity_reporting import identity_summary

                identities.append(identity_summary(resource, resource_excluded))
        status = coverage_status(issues, evaluated, missing)
        if (
            not evaluated
            and issues
            and all(
                issue["operation"]
                in {
                    "AccountPublicAccessContext",
                    "CheckSelection",
                    "ResourceSelection",
                    "RequiredFact",
                }
                for issue in issues
            )
        ):
            status = "NOT_SCANNED"
        coverage.append(
            {
                "account_id": snapshot.metadata.account_id,
                "service": service,
                "status": status,
                "resources": len(collection.resources),
                "evaluated": evaluated,
                "not_scanned": missing,
                "findings": found,
                "issues": issues,
            }
        )
    report = Report(metadata, findings, coverage, identities, judged=judged)
    if selected_resources is not None:
        metadata["matched_resource_selectors"] = sorted(matched_resources)
        if report_unmatched:
            finalize_resource_selection(report)
    return report
