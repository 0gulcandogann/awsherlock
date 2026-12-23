"""CodePipeline structure: source type, role and the build projects it starts.

Action configuration can hold tokens, so only the project name of a build is read.
"""

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    text_field,
)
from awsherlock.collectors.pipeline_roles import RolePolicies, reference, runs_as
from awsherlock.models import (
    Relationship,
    RelationshipEvidence,
    RelationshipType,
    Resource,
    ResourceRef,
)


def _actions(pipeline: dict) -> list[dict]:
    actions = []
    for stage in items(pipeline, "stages"):
        for action in items(stage, "actions"):
            if not isinstance(action, dict) or not isinstance(action.get("actionTypeId"), dict):
                raise InvalidResponse()
            actions.append(action)
    return actions


def _legacy_github(actions: list[dict]) -> bool:
    return any(
        kind.get("category") == "Source"
        and kind.get("owner") == "ThirdParty"
        and kind.get("provider") == "GitHub"
        for kind in (action["actionTypeId"] for action in actions)
    )


def _build_projects(actions: list[dict], region: str) -> list[dict]:
    projects = {
        (action.get("region") or region, text_field(configuration.get("ProjectName")))
        for action in actions
        if action["actionTypeId"].get("provider") == "CodeBuild"
        and isinstance(configuration := action.get("configuration"), dict)
    }
    return [{"region": place, "project": name} for place, name in sorted(projects)]


def collect_codepipeline(context: ScanContext) -> CollectionResult:
    result = CollectionResult()
    if context.region is None:
        result.issues.append(
            CollectionIssue(None, "Region", "Configure an AWS region for CodePipeline")
        )
        return result
    policies = RolePolicies(context)
    names: list[str] = []
    try:
        client = context.client("codepipeline", region_name=context.region)
        for page in client.get_paginator("list_pipelines").paginate():
            for pipeline in items(page, "pipelines"):
                if not isinstance(pipeline, dict):
                    raise InvalidResponse()
                names.append(text_field(pipeline.get("name")))
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "ListPipelines", error_message(error)))
    for name in dict.fromkeys(names):
        try:
            response = client.get_pipeline(name=name)
            if not isinstance(response, dict) or not isinstance(response.get("pipeline"), dict):
                raise InvalidResponse()
            metadata = response.get("metadata")
            pipeline = response["pipeline"]
            resource = Resource(
                service="codepipeline",
                resource_type="pipeline",
                account_id=context.account_id,
                region=context.region,
                resource_id=name,
                resource_arn=text_field(
                    metadata.get("pipelineArn") if isinstance(metadata, dict) else None
                ),
            )
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, "GetPipeline", error_message(error)))
            continue
        result.resources.append(resource)
        _facts(result, resource, pipeline, policies)
    return result


def _facts(
    result: CollectionResult, resource: Resource, pipeline: dict, policies: RolePolicies
) -> None:
    def fact(key, operation, read):
        collect_fact(result, resource, key, operation, read)

    fact("legacy_github_source", "GetPipeline", lambda: _legacy_github(_actions(pipeline)))
    fact(
        "build_projects",
        "GetPipeline",
        lambda: _build_projects(_actions(pipeline), resource.region),
    )
    fact("service_role", "GetPipeline", lambda: text_field(pipeline.get("roleArn")))
    role = resource.data.get("service_role")
    if role is not None:
        fact("role_policies", "ListAttachedRolePolicies", lambda: policies.read(role))
        edge = runs_as(resource, role, "GetPipeline")
        if edge is not None:
            result.relationship_observations.append(edge)
    for build in resource.data.get("build_projects", []):
        result.relationship_observations.append(
            Relationship(
                source=reference(resource),
                relationship_type=RelationshipType.USES,
                target=ResourceRef(
                    service="codebuild",
                    resource_type="project",
                    account_id=resource.account_id,
                    region=build["region"],
                    resource_id=build["project"],
                    resource_arn=None,
                ),
                evidence=(
                    RelationshipEvidence(
                        service="codepipeline", fact="build_projects", operation="GetPipeline"
                    ),
                ),
            )
        )
