"""CodeBuild project settings.

BatchGetProjects returns plaintext environment values, webhook secrets and inline
buildspecs. None of them may leave this module: only names and settings are kept.
"""

import re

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
from awsherlock.collectors.pipeline_roles import RolePolicies, runs_as
from awsherlock.models import Resource

_BATCH = 100  # BatchGetProjects accepts at most 100 names.
_PULL_REQUEST_EVENTS = {
    "PULL_REQUEST_CREATED",
    "PULL_REQUEST_UPDATED",
    "PULL_REQUEST_REOPENED",
}
_SECRET_NAME = re.compile(
    r"SECRET|PASSWORD|PASSWD|TOKEN|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY", re.IGNORECASE
)
# These names usually point at a secret instead of holding one.
_REFERENCE_NAME = re.compile(r"_(?:ARN|NAME|PATH|URL|URI|REGION|VERSION|TTL)$", re.IGNORECASE)


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name)) and not _REFERENCE_NAME.search(name)


def _limits_contributors(pattern: str) -> bool:
    """Every alternative must be anchored; an unanchored ID also matches longer IDs."""
    if re.fullmatch(r"\^\([0-9]+(?:\|[0-9]+)*\)\$", pattern):
        return True
    return all(re.fullmatch(r"\^[0-9]+\$", part) for part in pattern.split("|"))


def pull_request_access(project: dict) -> str:
    """How a pull request starts a build: none, open, unfiltered, filtered or approval."""
    webhook = project.get("webhook")
    if webhook is None:
        return "none"
    if not isinstance(webhook, dict):
        raise InvalidResponse()
    groups = webhook.get("filterGroups") or []
    if not isinstance(groups, list):
        raise InvalidResponse()
    # Without any filter a webhook reacts to many events, pull requests included.
    starts, limited = not groups, bool(groups)
    for group in groups:
        if not isinstance(group, list) or any(not isinstance(rule, dict) for rule in group):
            raise InvalidResponse()
        events = {
            event.strip()
            for rule in group
            if rule.get("type") == "EVENT"
            for event in text_field(rule.get("pattern")).split(",")
        }
        if not events & _PULL_REQUEST_EVENTS:
            continue
        starts = True
        limited &= any(
            rule.get("type") == "ACTOR_ACCOUNT_ID"
            and rule.get("excludeMatchedPattern") is not True
            and _limits_contributors(text_field(rule.get("pattern")))
            for rule in group
        )
    if not starts:
        return "none"
    policy = webhook.get("pullRequestBuildPolicy")
    if isinstance(policy, dict) and policy.get("requiresCommentApproval") in {
        "ALL_PULL_REQUESTS",
        "FORK_PULL_REQUESTS",
    }:
        return "approval"
    if not groups:
        return "unfiltered"
    return "filtered" if limited else "open"


def secret_like_names(project: dict) -> list[str]:
    """Names, never values, of plaintext variables that look like secrets."""
    environment = project.get("environment")
    if not isinstance(environment, dict):
        raise InvalidResponse()
    names = set()
    for variable in environment.get("environmentVariables") or []:
        if not isinstance(variable, dict):
            raise InvalidResponse()
        name = text_field(variable.get("name"))
        # The API leaves the type out for plaintext, which is the default.
        plaintext = variable.get("type", "PLAINTEXT") == "PLAINTEXT"
        if plaintext and variable.get("value") and is_secret_name(name):
            names.add(name)
    return sorted(names)


def _results_public(project: dict) -> bool:
    visibility = project.get("projectVisibility", "PRIVATE")
    if visibility not in {"PUBLIC_READ", "PRIVATE"}:
        raise InvalidResponse()
    return visibility == "PUBLIC_READ"


def collect_codebuild(context: ScanContext) -> CollectionResult:
    result = CollectionResult()
    if context.region is None:
        result.issues.append(
            CollectionIssue(None, "Region", "Configure an AWS region for CodeBuild")
        )
        return result
    policies = RolePolicies(context)
    names: list[str] = []
    try:
        client = context.client("codebuild", region_name=context.region)
        for page in client.get_paginator("list_projects").paginate():
            names.extend(text_field(name) for name in items(page, "projects"))
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "ListProjects", error_message(error)))
        if not names:
            return result
    names = list(dict.fromkeys(names))
    for start in range(0, len(names), _BATCH):
        batch = names[start : start + _BATCH]
        try:
            projects = items(client.batch_get_projects(names=batch), "projects")
        except AWS_ERRORS as error:
            result.issues.extend(
                CollectionIssue(name, "BatchGetProjects", error_message(error)) for name in batch
            )
            continue
        returned = set()
        for project in projects:
            try:
                if not isinstance(project, dict):
                    raise InvalidResponse()
                name = text_field(project.get("name"))
                resource = Resource(
                    service="codebuild",
                    resource_type="project",
                    account_id=context.account_id,
                    region=context.region,
                    resource_id=name,
                    resource_arn=text_field(project.get("arn")),
                )
            except AWS_ERRORS as error:
                result.issues.append(
                    CollectionIssue(None, "BatchGetProjects", error_message(error))
                )
                continue
            returned.add(name)
            result.resources.append(resource)
            _facts(result, resource, project, policies)
        result.issues.extend(
            CollectionIssue(name, "BatchGetProjects", "Invalid AWS response")
            for name in batch
            if name not in returned
        )
    return result


def _facts(
    result: CollectionResult, resource: Resource, project: dict, policies: RolePolicies
) -> None:
    def fact(key, operation, read):
        collect_fact(result, resource, key, operation, read)

    fact("pull_request_access", "WebhookFilters", lambda: pull_request_access(project))
    fact("secret_like_names", "BatchGetProjects", lambda: secret_like_names(project))
    fact("results_public", "BatchGetProjects", lambda: _results_public(project))
    fact("service_role", "BatchGetProjects", lambda: text_field(project.get("serviceRole")))
    role = resource.data.get("service_role")
    if role is not None:
        fact("role_policies", "ListAttachedRolePolicies", lambda: policies.read(role))
        edge = runs_as(resource, role, "BatchGetProjects")
        if edge is not None:
            result.relationship_observations.append(edge)
