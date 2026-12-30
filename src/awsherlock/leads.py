"""Deterministic offline correlations; never an attack-path model."""

from awsherlock.correlation import (
    CorrelationContext,
    CorrelationError,
    CorrelationRule,
    Lead,
    LeadPriority,
    LeadStatement,
    build_correlation_context,
    finding_ref,
    finding_resource_key,
    lead_to_dict,
    merge_leads,
    relationship_ref,
    resource_ref,
    validate_correlation_rules,
)
from awsherlock.evaluation import Report, evaluate_snapshot
from awsherlock.models import RelationshipType
from awsherlock.snapshot import Snapshot

BROAD_IAM_CHECKS = frozenset({"AWSH-IAM-001", "AWSH-IAM-002", "AWSH-IAM-003", "AWSH-IAM-021"})


def _statements(entries: tuple[tuple[str, str], ...]) -> tuple[LeadStatement, ...]:
    return tuple(LeadStatement(code=code, text=text) for code, text in entries)


def _by_resource(context: CorrelationContext, check_id: str) -> dict[tuple, tuple]:
    grouped = {}
    for finding in context.findings_by_check.get(check_id, ()):
        grouped.setdefault(finding_resource_key(finding), []).append(finding)
    return {key: tuple(value) for key, value in grouped.items()}


def _findings_for_reference(context: CorrelationContext, findings: tuple, reference) -> tuple:
    key = (reference.account_id, reference.region or "", reference.service, reference.resource_id)
    same_named = context.resources_by_key.get(key, ())
    return tuple(
        finding
        for finding in findings
        if (
            finding.resource_arn == reference.resource_arn
            if reference.resource_arn is not None
            else finding.resource_arn is None
            and len(same_named) == 1
            and same_named[0].resource_type == reference.resource_type
        )
    )


def _broad_findings(context: CorrelationContext, reference) -> tuple:
    key = (reference.account_id, reference.region or "", reference.service, reference.resource_id)
    findings = tuple(
        finding
        for finding in context.findings_by_resource.get(key, ())
        if finding.id in BROAD_IAM_CHECKS
    )
    return _findings_for_reference(context, findings, reference)


def _role_findings(context: CorrelationContext, reference) -> tuple[tuple, tuple]:
    """Broad findings of a role, else of its policies, and the policies these are about.

    A policy has its finding itself, and nearly every role has one with a wildcard. So a policy
    only counts for a role that can do nearly everything or make itself an administrator.
    """
    broad = _broad_findings(context, reference)
    if broad or reference.resource_arn not in context.powerful_roles:
        return broad, ()
    key = (reference.account_id, reference.region or "", reference.service, reference.resource_id)
    attached = {
        arn
        for role in context.resources_by_key.get(key, ())
        if role.resource_arn == reference.resource_arn
        for arn in role.data.get("attached", ())
    }
    policies = tuple(
        resource
        for resource in context.snapshot.services["iam"].resources
        if resource.resource_type == "policy" and resource.resource_arn in attached
    )
    found = tuple(
        (policy, finding)
        for policy in policies
        for finding in _broad_findings(context, resource_ref(policy))
    )
    named = {policy.resource_arn: resource_ref(policy) for policy, _ in found}
    return tuple(finding for _, finding in found), tuple(named.values())


def _powerful_role(context: CorrelationContext, edges: tuple) -> tuple[tuple, tuple]:
    """The same for a workload whose own finding knows two AWS-managed policies only."""
    findings, policies = [], []
    for edge in edges:
        if edge.target.resource_arn in context.powerful_roles:
            broad, about = _role_findings(context, edge.target)
            findings += broad
            policies += about
    return tuple(findings), tuple(policies)


_BY_ITS_ROLE = (
    "IAM_BROAD_PERMISSION_FINDING",
    "The policies of the role it runs as allow nearly everything, or a way to become "
    "administrator.",
)


def _ordered_coverage(coverage: list[dict]) -> list[dict]:
    ordered = []
    for entry in coverage:
        item = dict(entry)
        item["issues"] = sorted(
            (dict(issue) for issue in entry.get("issues", [])),
            key=lambda issue: (
                issue.get("resource_id") or "",
                issue.get("operation") or "",
                issue.get("message") or "",
            ),
        )
        ordered.append(item)
    return sorted(
        ordered, key=lambda item: (item.get("account_id") or "", item.get("service") or "")
    )


def _lambda_url_broad_role(context: CorrelationContext) -> tuple[Lead, ...]:
    url_findings = _by_resource(context, "AWSH-LAMBDA-001")
    role_findings = _by_resource(context, "AWSH-LAMBDA-002")
    candidates = []
    for key in sorted(url_findings):
        exemplar = url_findings[key][0]
        resource = context.resource_for(
            key, resource_type="function", resource_arn=exemplar.resource_arn
        )
        if resource is None or resource.service != "lambda" or resource.resource_type != "function":
            continue
        subject = resource_ref(resource)
        edges = ()
        if context.snapshot.supports_relationships:
            edges = tuple(
                edge
                for edge in context.relationships_from.get(subject.logical_key, ())
                if edge.relationship_type is RelationshipType.RUNS_AS
                and edge.target.service == "iam"
                and edge.target.resource_type == "role"
            )
        broad, policies = role_findings.get(key, ()), ()
        managed = bool(broad)
        if not managed:
            broad, policies = _powerful_role(context, edges)
        if not broad:
            continue
        candidates.append(
            Lead(
                pattern_id="LAMBDA-URL-BROAD-ROLE",
                subjects=(subject,),
                title="Lambda URL and broad execution-role policy signals are related",
                priority=LeadPriority.HIGH,
                related_resources=(*(edge.target for edge in edges), *policies),
                finding_refs=tuple(finding_ref(item) for item in url_findings[key] + broad),
                relationship_refs=tuple(relationship_ref(edge) for edge in edges),
                observed=_statements(
                    (
                        (
                            "LAMBDA_URL_WITHOUT_IAM_AUTH",
                            "The Lambda Function URL does not require IAM authentication.",
                        ),
                        (
                            (
                                "LAMBDA_BROAD_MANAGED_ROLE_POLICY",
                                "The Lambda execution role has a broad AWS-managed policy signal.",
                            )
                            if managed
                            else _BY_ITS_ROLE
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "NETWORK_REACHABILITY_NOT_EVALUATED",
                            "Network reachability was not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        (
                            "ANONYMOUS_REACHABILITY_NOT_PROVEN",
                            "Anonymous reachability is not proven.",
                        ),
                        ("ATTACK_PATH_NOT_PROVEN", "A confirmed attack path is not proven."),
                        ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                    )
                ),
                why_it_matters="A Function URL configured without IAM authentication and broad execution-role policy signals are worth reviewing together.",
                next_step="Review the Function URL resource policy and reachability, then inspect role boundaries, denies, and effective permissions.",
            )
        )
    return tuple(candidates)


def _public_ec2_imdsv1_broad_role(context: CorrelationContext) -> tuple[Lead, ...]:
    metadata_findings = _by_resource(context, "AWSH-EC2-004")
    public_findings = _by_resource(context, "AWSH-EC2-005")
    candidates = []
    for key in sorted(metadata_findings.keys() & public_findings.keys()):
        exemplar = metadata_findings[key][0]
        resource = context.resource_for(
            key, resource_type="instance", resource_arn=exemplar.resource_arn
        )
        if resource is None or resource.service != "ec2" or resource.resource_type != "instance":
            continue
        subject = resource_ref(resource)
        for edge in context.relationships_from.get(subject.logical_key, ()):
            if (
                edge.relationship_type is not RelationshipType.RUNS_AS
                or edge.target.service != "iam"
                or edge.target.resource_type != "role"
            ):
                continue
            broad, policies = _role_findings(context, edge.target)
            if not broad:
                continue
            candidates.append(
                Lead(
                    pattern_id="PUBLIC-EC2-IMDSV1-BROAD-ROLE",
                    subjects=(subject,),
                    title="Public EC2, IMDSv1, and broad role-permission signals are related",
                    priority=LeadPriority.HIGH,
                    related_resources=(edge.target, *policies),
                    finding_refs=tuple(
                        finding_ref(item)
                        for item in metadata_findings[key] + public_findings[key] + broad
                    ),
                    relationship_refs=(relationship_ref(edge),),
                    observed=_statements(
                        (
                            ("EC2_PUBLIC_ADDRESS", "The EC2 instance has public IP addressing."),
                            ("EC2_IMDSV1_ALLOWED", "The EC2 instance permits IMDSv1."),
                            (
                                "EC2_RUNS_AS_IAM_ROLE",
                                "The EC2 instance is observed running as an IAM role.",
                            ),
                            (
                                (
                                    "IAM_BROAD_PERMISSION_FINDING",
                                    "The exact target role has a broad IAM permission finding.",
                                )
                                if not policies
                                else _BY_ITS_ROLE
                            ),
                        )
                    ),
                    unknown=_statements(
                        (
                            (
                                "APPLICATION_REQUEST_PATH_NOT_EVALUATED",
                                "An application or SSRF request path was not evaluated.",
                            ),
                            (
                                "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                                "Effective IAM permissions were not evaluated.",
                            ),
                            (
                                "NETWORK_REACHABILITY_NOT_EVALUATED",
                                "Effective network reachability was not evaluated.",
                            ),
                        )
                    ),
                    not_proven=_statements(
                        (
                            ("ATTACK_PATH_NOT_PROVEN", "A confirmed attack path is not proven."),
                            ("COMPROMISE_NOT_PROVEN", "Compromise is not proven."),
                            ("CREDENTIAL_ACCESS_NOT_PROVEN", "Credential retrieval is not proven."),
                            ("EFFECTIVE_ACCESS_NOT_PROVEN", "Effective IAM access is not proven."),
                            ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                        )
                    ),
                    why_it_matters="Public addressing, weak metadata controls, and broad role signals on one workload warrant prioritized investigation.",
                    next_step="Verify effective reachability and application request paths, then review IMDS controls and the role's effective permissions.",
                )
            )
    return tuple(candidates)


def _unowned_broad_workload_role(context: CorrelationContext) -> tuple[Lead, ...]:
    unowned = _by_resource(context, "AWSH-IAM-007")
    candidates = []
    for key in sorted(unowned):
        resource = context.resource_for(key, resource_type="role")
        if resource is None or resource.service != "iam" or resource.resource_type != "role":
            continue
        subject = resource_ref(resource)
        role_unowned = _findings_for_reference(context, unowned[key], subject)
        broad = _broad_findings(context, subject)
        if not role_unowned or not broad:
            continue
        edges = tuple(
            edge
            for edge in context.relationships_to.get(subject.logical_key, ())
            if edge.relationship_type is RelationshipType.RUNS_AS
        )
        if not edges:
            continue
        candidates.append(
            Lead(
                pattern_id="UNOWNED-BROAD-IAM-WORKLOAD-ROLE",
                subjects=(subject,),
                title="Unowned workload role has broad IAM permission signals",
                priority=LeadPriority.MEDIUM,
                related_resources=tuple(edge.source for edge in edges),
                finding_refs=tuple(finding_ref(item) for item in role_unowned + broad),
                relationship_refs=tuple(relationship_ref(edge) for edge in edges),
                observed=_statements(
                    (
                        ("IAM_ROLE_OWNER_MISSING", "Owner metadata is missing for the IAM role."),
                        (
                            "IAM_BROAD_PERMISSION_FINDING",
                            "The IAM role has a broad permission finding.",
                        ),
                        (
                            "WORKLOAD_RUNS_AS_IAM_ROLE",
                            "One or more observed workloads run as the IAM role.",
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "EXCLUSIVE_NHI_STATUS_NOT_EVALUATED",
                            "Exclusive non-human use of the role was not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        ("COMPROMISE_NOT_PROVEN", "Compromise is not proven."),
                        ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                    )
                ),
                why_it_matters="An unowned role with broad permission signals is actively associated with observed workloads.",
                next_step="Assign an accountable owner and review each workload association, policy boundary, deny, and effective permission.",
            )
        )
    return tuple(candidates)


def _stale_broad_role(context: CorrelationContext) -> tuple[Lead, ...]:
    stale = _by_resource(context, "AWSH-IAM-009")
    candidates = []
    for key in sorted(stale):
        resource = context.resource_for(key, resource_type="role")
        if resource is None or resource.service != "iam" or resource.resource_type != "role":
            continue
        subject = resource_ref(resource)
        role_stale = _findings_for_reference(context, stale[key], subject)
        broad = _broad_findings(context, subject)
        if not role_stale or not broad:
            continue
        candidates.append(
            Lead(
                pattern_id="STALE-BROAD-IAM-ROLE",
                subjects=(subject,),
                title="Stale IAM role has broad permission signals",
                priority=LeadPriority.MEDIUM,
                finding_refs=tuple(finding_ref(item) for item in role_stale + broad),
                observed=_statements(
                    (
                        ("IAM_ROLE_STALE_USAGE", "The IAM role has a stale usage finding."),
                        (
                            "IAM_BROAD_PERMISSION_FINDING",
                            "The IAM role has a broad permission finding.",
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "CURRENT_BUSINESS_NEED_NOT_EVALUATED",
                            "Current business need for the role was not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        ("COMPROMISE_NOT_PROVEN", "Compromise is not proven."),
                        (
                            "UNNECESSARY_ACCESS_NOT_PROVEN",
                            "Unnecessary effective access is not proven.",
                        ),
                    )
                ),
                why_it_matters="Stale-use and broad-permission signals on one role warrant an ownership and access review.",
                next_step="Confirm current ownership and business need, then inspect boundaries, denies, and effective permissions before retirement.",
            )
        )
    return tuple(candidates)


def _ai_workload_broad_execution_role(context: CorrelationContext) -> tuple[Lead, ...]:
    candidates = []
    approved_sources = {("bedrock", "agent"), ("agentcore", "runtime-version")}
    for edge in context.snapshot.relationships:
        if (
            edge.relationship_type is not RelationshipType.RUNS_AS
            or (edge.source.service, edge.source.resource_type) not in approved_sources
            or edge.target.service != "iam"
            or edge.target.resource_type != "role"
        ):
            continue
        broad = _broad_findings(context, edge.target)
        if not broad:
            continue
        candidates.append(
            Lead(
                pattern_id="AI-WORKLOAD-BROAD-EXECUTION-ROLE",
                subjects=(edge.source,),
                title="AI workload execution role has broad IAM permission signals",
                priority=LeadPriority.MEDIUM,
                related_resources=(edge.target,),
                finding_refs=tuple(finding_ref(item) for item in broad),
                relationship_refs=(relationship_ref(edge),),
                observed=_statements(
                    (
                        (
                            "AI_WORKLOAD_RUNS_AS_IAM_ROLE",
                            "The AI workload is observed running as an IAM role.",
                        ),
                        (
                            "IAM_BROAD_PERMISSION_FINDING",
                            "The exact execution role has a broad IAM permission finding.",
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "WORKLOAD_REACHABILITY_NOT_EVALUATED",
                            "Workload reachability was not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        ("ATTACK_PATH_NOT_PROVEN", "A confirmed attack path is not proven."),
                        ("COMPROMISE_NOT_PROVEN", "Compromise is not proven."),
                        ("EFFECTIVE_ACCESS_NOT_PROVEN", "Effective IAM access is not proven."),
                        ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                    )
                ),
                why_it_matters="An AI workload and broad permission signals on its exact execution role warrant review together.",
                next_step="Review the workload's need for each permission, then inspect role boundaries, denies, and effective permissions.",
            )
        )
    return tuple(candidates)


def _pull_request_build_broad_role(context: CorrelationContext) -> tuple[Lead, ...]:
    entries = _by_resource(context, "AWSH-CB-001")
    roles = _by_resource(context, "AWSH-CB-004")
    candidates = []
    for key in sorted(entries):
        resource = context.resource_for(
            key, resource_type="project", resource_arn=entries[key][0].resource_arn
        )
        if resource is None or resource.service != "codebuild":
            continue
        subject = resource_ref(resource)
        edges = tuple(
            edge
            for edge in context.relationships_from.get(subject.logical_key, ())
            if edge.relationship_type is RelationshipType.RUNS_AS
            and edge.target.service == "iam"
            and edge.target.resource_type == "role"
        )
        broad, policies = roles.get(key, ()), ()
        managed = bool(broad)
        if not managed:
            broad, policies = _powerful_role(context, edges)
        if not broad:
            continue
        candidates.append(
            Lead(
                pattern_id="PIPELINE-ENTRY-BROAD-ROLE",
                subjects=(subject,),
                title="Pull requests can start a build that runs with a broad role",
                priority=LeadPriority.HIGH,
                related_resources=(*(edge.target for edge in edges), *policies),
                finding_refs=tuple(finding_ref(item) for item in entries[key] + broad),
                relationship_refs=tuple(relationship_ref(edge) for edge in edges),
                observed=_statements(
                    (
                        (
                            "PULL_REQUEST_STARTS_BUILD",
                            "A pull request starts the build without approval or a contributor filter.",
                        ),
                        (
                            (
                                "BUILD_BROAD_MANAGED_ROLE_POLICY",
                                "The build role has a broad AWS-managed policy signal.",
                            )
                            if managed
                            else _BY_ITS_ROLE
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "REPOSITORY_VISIBILITY_NOT_EVALUATED",
                            "Whether outsiders can open pull requests was not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        ("ATTACK_PATH_NOT_PROVEN", "A confirmed attack path is not proven."),
                        ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                    )
                ),
                why_it_matters="Code from a pull request may run with a role that has broad AWS access.",
                next_step="Require approval for pull request builds, then reduce the build role to what its builds need.",
            )
        )
    return tuple(candidates)


def _public_ecs_service_broad_role(context: CorrelationContext) -> tuple[Lead, ...]:
    public = _by_resource(context, "AWSH-ECS-003")
    tasks = _by_resource(context, "AWSH-ECS-004")
    candidates = []
    for key in sorted(public):
        resource = context.resource_for(
            key, resource_type="service", resource_arn=public[key][0].resource_arn
        )
        if resource is None or resource.service != "ecs":
            continue
        subject = resource_ref(resource)
        edges = context.relationships_from.get(subject.logical_key, ())
        uses = tuple(
            edge
            for edge in edges
            if edge.relationship_type is RelationshipType.USES
            and (edge.target.service, edge.target.resource_type) == ("ecs", "task-definition")
        )
        runs = tuple(
            edge
            for edge in edges
            if edge.relationship_type is RelationshipType.RUNS_AS
            and (edge.target.service, edge.target.resource_type) == ("iam", "role")
        )
        # AWS-managed policies show on the task definition, all others only in the IAM scan.
        broad = tuple(
            finding
            for edge in uses
            for finding in tasks.get(
                (
                    edge.target.account_id,
                    edge.target.region or "",
                    edge.target.service,
                    edge.target.resource_id,
                ),
                (),
            )
        )
        policies = ()
        for edge in runs:
            own, about = _role_findings(context, edge.target)
            broad, policies = broad + own, policies + about
        if not runs or not broad:
            continue
        linked = uses + runs
        candidates.append(
            Lead(
                pattern_id="PUBLIC-ECS-SERVICE-BROAD-ROLE",
                subjects=(subject,),
                title="ECS service with public addresses runs with a broad role",
                priority=LeadPriority.HIGH,
                related_resources=(*(edge.target for edge in linked), *policies),
                finding_refs=tuple(finding_ref(item) for item in public[key] + broad),
                relationship_refs=tuple(relationship_ref(edge) for edge in linked),
                observed=_statements(
                    (
                        (
                            "ECS_PUBLIC_TASK_ADDRESSES",
                            "Tasks of the ECS service get public IP addresses.",
                        ),
                        (
                            "ECS_RUNS_AS_IAM_ROLE",
                            "The containers of the ECS service run as an IAM role.",
                        ),
                        (
                            "ECS_BROAD_TASK_ROLE",
                            "The role of the containers has a broad policy signal.",
                        ),
                    )
                ),
                unknown=_statements(
                    (
                        (
                            "EFFECTIVE_IAM_PERMISSIONS_NOT_EVALUATED",
                            "Effective IAM permissions were not evaluated.",
                        ),
                        (
                            "NETWORK_REACHABILITY_NOT_EVALUATED",
                            "Security groups and routes in front of the tasks were not evaluated.",
                        ),
                    )
                ),
                not_proven=_statements(
                    (
                        ("ATTACK_PATH_NOT_PROVEN", "A confirmed attack path is not proven."),
                        ("EXPLOITABILITY_NOT_PROVEN", "Exploitability is not proven."),
                    )
                ),
                why_it_matters="A flaw in a container that the internet may reach would also give away its broad AWS access.",
                next_step="Reduce the task role to what the containers need, then check which ports the service's security groups open.",
            )
        )
    return tuple(candidates)


CORRELATION_RULES = (
    CorrelationRule(
        pattern_id="LAMBDA-URL-BROAD-ROLE",
        title="Lambda URL and broad execution-role policy signals are related",
        priority=LeadPriority.HIGH,
        requires_relationships=False,
        correlate=_lambda_url_broad_role,
    ),
    CorrelationRule(
        pattern_id="PUBLIC-EC2-IMDSV1-BROAD-ROLE",
        title="Public EC2, IMDSv1, and broad role-permission signals are related",
        priority=LeadPriority.HIGH,
        requires_relationships=True,
        correlate=_public_ec2_imdsv1_broad_role,
    ),
    CorrelationRule(
        pattern_id="UNOWNED-BROAD-IAM-WORKLOAD-ROLE",
        title="Unowned workload role has broad IAM permission signals",
        priority=LeadPriority.MEDIUM,
        requires_relationships=True,
        correlate=_unowned_broad_workload_role,
    ),
    CorrelationRule(
        pattern_id="STALE-BROAD-IAM-ROLE",
        title="Stale IAM role has broad permission signals",
        priority=LeadPriority.MEDIUM,
        requires_relationships=False,
        correlate=_stale_broad_role,
    ),
    CorrelationRule(
        pattern_id="AI-WORKLOAD-BROAD-EXECUTION-ROLE",
        title="AI workload execution role has broad IAM permission signals",
        priority=LeadPriority.MEDIUM,
        requires_relationships=True,
        correlate=_ai_workload_broad_execution_role,
    ),
    CorrelationRule(
        pattern_id="PIPELINE-ENTRY-BROAD-ROLE",
        title="Pull requests can start a build that runs with a broad role",
        priority=LeadPriority.HIGH,
        requires_relationships=False,
        correlate=_pull_request_build_broad_role,
    ),
    CorrelationRule(
        pattern_id="PUBLIC-ECS-SERVICE-BROAD-ROLE",
        title="ECS service with public addresses runs with a broad role",
        priority=LeadPriority.HIGH,
        requires_relationships=True,
        correlate=_public_ecs_service_broad_role,
    ),
)
validate_correlation_rules(CORRELATION_RULES)


def investigation_leads(snapshot: Snapshot, *, report: Report | None = None) -> dict:
    """Correlate one snapshot using its exact, optionally pre-evaluated report."""
    report = evaluate_snapshot(snapshot) if report is None else report
    context = build_correlation_context(snapshot, report.findings)
    candidates = []
    for rule in CORRELATION_RULES:
        if rule.requires_relationships and not snapshot.supports_relationships:
            continue
        try:
            produced = rule.correlate(context)
            if any(
                lead.pattern_id != rule.pattern_id
                or lead.title != rule.title
                or lead.priority is not rule.priority
                for lead in produced
            ):
                raise CorrelationError("Correlation rule output conflicts with registry metadata")
            candidates.extend(produced)
        except CorrelationError:
            raise
        except Exception as error:
            raise CorrelationError(f"Correlation rule {rule.pattern_id} failed") from error
    leads = merge_leads(candidates)
    priority_counts = {
        priority.value: sum(lead.priority is priority for lead in leads)
        for priority in LeadPriority
    }
    return {
        "schema_version": 2,
        "kind": "investigation-leads",
        "account_id": snapshot.metadata.account_id,
        "region": snapshot.metadata.region,
        "source_snapshot": {
            "scan_id": snapshot.metadata.scan_id,
            "schema_version": snapshot.schema_version,
            "supports_relationships": snapshot.supports_relationships,
        },
        "coverage": _ordered_coverage(report.coverage),
        "incomplete": report.incomplete,
        "leads": [lead_to_dict(lead) for lead in leads],
        "summary": {"leads": len(leads), "priority": priority_counts},
    }
