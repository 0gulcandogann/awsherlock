"""ECR repositories, ECS services with their task definitions, and EKS clusters.

Task definitions contain environment values. None of them may leave this module: only the names
of variables that look like secrets are kept.
"""

from collections import Counter
from collections.abc import Iterable, Iterator
from fnmatch import fnmatchcase
from ipaddress import ip_network
from typing import Any

from botocore.exceptions import ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.codebuild import is_secret_name
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    Once,
    collect_fact,
    error_message,
    items,
    read_region,
    side_by_side,
    text_field,
)
from awsherlock.collectors.pipeline_roles import RolePolicies, reference, runs_as
from awsherlock.models import Relationship, RelationshipEvidence, RelationshipType, Resource
from awsherlock.resource_policy import statements

_SERVICES = 10  # DescribeServices accepts at most 10 names.


def _resource(context: ScanContext, service: str, kind: str, name: str, arn: str) -> Resource:
    return Resource(
        service=service,
        resource_type=kind,
        account_id=context.account_id,
        region=context.region,
        resource_id=name,
        resource_arn=arn,
    )


# ECR


def filter_matches(pattern: str, name: str) -> bool:
    """A filter of the registry: with * it covers the whole name, without it any part."""
    if "*" not in pattern:
        return pattern in name
    # Only * is special here. fnmatch also knows ? and [, which no repository name contains.
    return fnmatchcase(name, pattern)


def _registry_filters(client: Any) -> list[str]:
    """Filters of the rules that scan without being asked."""
    response = client.get_registry_scanning_configuration()
    configuration = response.get("scanningConfiguration") if isinstance(response, dict) else None
    if not isinstance(configuration, dict):
        raise InvalidResponse()
    return [
        text_field(entry.get("filter") if isinstance(entry, dict) else None)
        for rule in configuration.get("rules") or []
        if rule.get("scanFrequency") in {"SCAN_ON_PUSH", "CONTINUOUS_SCAN"}
        for entry in items(rule, "repositoryFilters")
    ]


def _repository_policy(client: Any, name: str) -> list[dict]:
    try:
        response = client.get_repository_policy(repositoryName=name)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "RepositoryPolicyNotFoundException":
            return []
        raise
    return statements(text_field(response.get("policyText") if response else None))


def collect_ecr(context: ScanContext) -> CollectionResult:
    registry = Once()

    def listed(client: Any) -> Iterator[Any]:
        for page in client.get_paginator("describe_repositories").paginate():
            yield from items(page, "repositories")

    def read(client: Any, entry: Any) -> CollectionResult:
        result, name = CollectionResult(), None
        try:
            if not isinstance(entry, dict):
                raise InvalidResponse()
            name = text_field(entry.get("repositoryName"))
            repository = _resource(
                context, "ecr", "repository", name, text_field(entry.get("repositoryArn"))
            )
        except AWS_ERRORS as error:
            result.issues.append(
                CollectionIssue(name, "DescribeRepositories", error_message(error))
            )
            return result
        result.resources.append(repository)

        def scanned() -> bool:
            own = entry.get("imageScanningConfiguration") or {}
            if own.get("scanOnPush") is True:
                return True
            filters = registry.get("filters", lambda: _registry_filters(client))
            return any(filter_matches(pattern, name) for pattern in filters)

        def mutable() -> bool:
            # With exclusions some tags can still be overwritten, or most of them.
            return text_field(entry.get("imageTagMutability")) in {
                "MUTABLE",
                "MUTABLE_WITH_EXCLUSION",
            }

        for fact, operation, value in (
            ("policy", "GetRepositoryPolicy", lambda: _repository_policy(client, name)),
            ("scanned", "GetRegistryScanningConfiguration", scanned),
            ("mutable_tags", "DescribeRepositories", mutable),
        ):
            collect_fact(result, repository, fact, operation, value)
        return result

    return read_region(context, "ecr", "Amazon ECR", "DescribeRepositories", listed, read)


# ECS


def _containers(definition: dict) -> list[dict]:
    containers = items(definition, "containerDefinitions")
    if any(not isinstance(container, dict) for container in containers):
        raise InvalidResponse()
    return containers


def _privileged(definition: dict) -> list[str]:
    return sorted(
        text_field(container.get("name"))
        for container in _containers(definition)
        if container.get("privileged") is True
    )


def _secret_like_names(definition: dict) -> list[str]:
    names = set()
    for container in _containers(definition):
        for variable in container.get("environment") or []:
            if not isinstance(variable, dict):
                raise InvalidResponse()
            name = text_field(variable.get("name"))
            if variable.get("value") and is_secret_name(name):
                names.add(name)
    return sorted(names)


def _read_task_definition(
    context: ScanContext, client: Any, roles: RolePolicies, arn: str, task_roles: dict[str, str]
) -> CollectionResult:
    result = CollectionResult()
    name = arn.rsplit("/", 1)[-1]
    task = _resource(context, "ecs", "task-definition", name, arn)
    result.resources.append(task)
    try:
        response = client.describe_task_definition(taskDefinition=arn)
        definition = response.get("taskDefinition") if isinstance(response, dict) else None
        if not isinstance(definition, dict):
            raise InvalidResponse()
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "DescribeTaskDefinition", error_message(error)))
        return result
    role = definition.get("taskRoleArn")
    if role:
        task_roles[arn] = role
    for fact, operation, value in (
        ("privileged", "DescribeTaskDefinition", lambda: _privileged(definition)),
        ("secret_like_names", "DescribeTaskDefinition", lambda: _secret_like_names(definition)),
        ("role_policies", "ListAttachedRolePolicies", lambda: roles.read(role) if role else []),
    ):
        collect_fact(result, task, fact, operation, value)
    return result


def _public_ip(entry: dict) -> bool:
    network = (entry.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
    return network.get("assignPublicIp") == "ENABLED"


def _links(service: Resource, task: Resource, role: str | None) -> Iterator[Relationship]:
    """What a service starts, and the role its containers get."""
    yield Relationship(
        source=reference(service),
        relationship_type=RelationshipType.USES,
        target=reference(task),
        evidence=(
            RelationshipEvidence(
                service="ecs", fact="task_definition", operation="DescribeServices"
            ),
        ),
    )
    edge = runs_as(service, role, "DescribeTaskDefinition", fact="task_role") if role else None
    if edge is not None:
        yield edge


def collect_ecs(context: ScanContext) -> CollectionResult:
    """Only what services use. A task that is started by hand or by a schedule is not seen."""
    started: list[tuple[Resource, str]] = []  # A service and the task definition it uses.
    clients: list[Any] = []

    def listed(client: Any) -> Iterator[str]:
        clients.append(client)
        for page in client.get_paginator("list_clusters").paginate():
            yield from (text_field(arn) for arn in items(page, "clusterArns"))

    def described(client: Any, cluster: str) -> Iterable[Any]:
        arns = [
            text_field(arn)
            for page in client.get_paginator("list_services").paginate(cluster=cluster)
            for arn in items(page, "serviceArns")
        ]
        for start in range(0, len(arns), _SERVICES):
            part = arns[start : start + _SERVICES]
            yield from items(client.describe_services(cluster=cluster, services=part), "services")

    def read(client: Any, cluster: str) -> CollectionResult:
        result, place = CollectionResult(), cluster.rsplit("/", 1)[-1]
        try:
            for entry in described(client, cluster):
                if not isinstance(entry, dict):
                    raise InvalidResponse()
                name = f"{place}/{text_field(entry.get('serviceName'))}"
                arn = text_field(entry.get("serviceArn"))
                service = _resource(context, "ecs", "service", name, arn)
                result.resources.append(service)
                service.data["public_ip"] = _public_ip(entry)
                if entry.get("taskDefinition"):  # Task sets have their own instead.
                    started.append((service, text_field(entry["taskDefinition"])))
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(place, "DescribeServices", error_message(error)))
        return result

    result = read_region(context, "ecs", "Amazon ECS", "ListClusters", listed, read)
    # ARNs from before 2018 leave the cluster out, so services of two clusters can share one.
    # It is then unknown which of them a link belongs to.
    named = Counter(service.resource_arn for service in result.resources)
    roles, task_roles = RolePolicies(context), {}
    definitions = side_by_side(
        lambda arn: _read_task_definition(context, clients[0], roles, arn, task_roles),
        sorted({arn for _, arn in started}),
    )
    result.add(definitions)
    tasks = {task.resource_arn: task for task in definitions.resources}
    for service, arn in started:
        if named[service.resource_arn] == 1:
            result.relationship_observations += _links(service, tasks[arn], task_roles.get(arn))
    return result


# EKS


def _endpoint(cluster: dict) -> dict:
    network = cluster.get("resourcesVpcConfig")
    if not isinstance(network, dict) or type(network.get("endpointPublicAccess")) is not bool:
        raise InvalidResponse()
    cidrs = network.get("publicAccessCidrs") or []
    try:
        return {
            "public": network["endpointPublicAccess"],
            "cidrs": sorted(str(ip_network(text_field(cidr), strict=False)) for cidr in cidrs),
        }
    except ValueError:
        raise InvalidResponse() from None


def _audit_log(cluster: dict) -> bool:
    entries = (cluster.get("logging") or {}).get("clusterLogging") or []
    if any(not isinstance(entry, dict) for entry in entries):
        raise InvalidResponse()
    return any(
        entry.get("enabled") is True and "audit" in (entry.get("types") or []) for entry in entries
    )


def collect_eks(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[str]:
        for page in client.get_paginator("list_clusters").paginate():
            yield from (text_field(name) for name in items(page, "clusters"))

    def read(client: Any, name: str) -> CollectionResult:
        result = CollectionResult()
        try:
            response = client.describe_cluster(name=name)
            entry = response.get("cluster") if isinstance(response, dict) else None
            if not isinstance(entry, dict):
                raise InvalidResponse()
            cluster = _resource(context, "eks", "cluster", name, text_field(entry.get("arn")))
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, "DescribeCluster", error_message(error)))
            return result
        result.resources.append(cluster)
        for fact, value in (("public_endpoint", _endpoint), ("audit_log", _audit_log)):
            collect_fact(result, cluster, fact, "DescribeCluster", lambda value=value: value(entry))
        return result

    return read_region(context, "eks", "Amazon EKS", "ListClusters", listed, read)
