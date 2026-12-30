"""Regional Lambda metadata, no function code or values of variables kept."""

from datetime import date
from typing import Any

from botocore.exceptions import ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    Once,
    collect_fact,
    error_message,
    is_gone,
    items,
    side_by_side,
    text_field,
)
from awsherlock.collectors.codebuild import is_secret_name
from awsherlock.collectors.pipeline_roles import runs_as
from awsherlock.models import Resource
from awsherlock.resource_policy import open_services, statements
from awsherlock.runtime_catalog import runtime_fact


def _attached(context: ScanContext, role: str) -> list[str]:
    policies = []
    pages = context.client("iam").get_paginator("list_attached_role_policies")
    try:
        for page in pages.paginate(RoleName=role.rsplit("/", 1)[-1]):
            for policy in items(page, "AttachedPolicies"):
                if not isinstance(policy, dict):
                    raise InvalidResponse()
                policies.append(text_field(policy.get("PolicyArn")))
    except ClientError as error:
        if not is_gone(error):
            raise
    return policies


def _read_function(
    context: ScanContext, client: Any, roles: Once, today: date, function: Any
) -> CollectionResult:
    result = CollectionResult()
    name = None
    try:
        if not isinstance(function, dict):
            raise InvalidResponse()
        name = text_field(function.get("FunctionName"))
        arn = text_field(function.get("FunctionArn"))
        resource = Resource(
            service="lambda",
            resource_type="function",
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=arn,
        )
        result.resources.append(resource)

        def runtime():
            package = function.get("PackageType")
            if package == "Image":
                # Container runtime inventory requires inspecting images, out of scope.
                raise InvalidResponse()
            if package not in {None, "Zip"}:
                raise InvalidResponse()
            return runtime_fact(text_field(function.get("Runtime")), today)

        collect_fact(
            result,
            resource,
            "runtime",
            "ManagedRuntime (images/unknown runtimes not scanned)",
            runtime,
        )

        def urls():
            auth = []
            # Lists URLs for all aliases as well as the unqualified function.
            for url_page in client.get_paginator("list_function_url_configs").paginate(
                FunctionName=name
            ):
                for config in items(url_page, "FunctionUrlConfigs"):
                    if not isinstance(config, dict) or config.get("AuthType") not in {
                        "NONE",
                        "AWS_IAM",
                    }:
                        raise InvalidResponse()
                    auth.append(
                        {
                            "arn": text_field(config.get("FunctionArn")),
                            "auth": config["AuthType"],
                        }
                    )
            return auth

        collect_fact(result, resource, "urls", "ListFunctionUrlConfigs", urls)

        def document():
            try:
                response = client.get_policy(FunctionName=name)
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
                return None  # Only its own account may call it.
            if not isinstance(response, dict):
                raise InvalidResponse()
            return text_field(response.get("Policy"))

        read = Once()  # Two facts need it, and a refusal is one too.
        for fact, normal in (("policy", statements), ("open_services", open_services)):
            collect_fact(
                result,
                resource,
                fact,
                "GetPolicy",
                lambda normal=normal: normal(read.get("policy", document)),
            )

        def secret_like_names():
            environment = function.get("Environment", {})
            variables = environment.get("Variables", {}) if isinstance(environment, dict) else None
            # Without the right to use its key AWS sends an error in place of the variables.
            if not isinstance(variables, dict) or "Error" in environment:
                raise InvalidResponse()
            return sorted(name for name in variables if is_secret_name(text_field(name)))

        collect_fact(result, resource, "secret_like_names", "FunctionVariables", secret_like_names)

        def role_policies():
            role = text_field(function.get("Role"))
            return list(roles.get(role, lambda: _attached(context, role)))

        collect_fact(result, resource, "role_policies", "ListAttachedRolePolicies", role_policies)
        role = function.get("Role")
        edge = runs_as(resource, role, "ListFunctions") if role else None
        if edge is not None:
            result.relationship_observations.append(edge)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "LambdaMetadata", error_message(error)))
    return result


def collect_lambda(context: ScanContext, *, today: date | None = None) -> CollectionResult:
    if context.region is None:
        issue = CollectionIssue(None, "Region", "Configure an AWS region for Lambda")
        return CollectionResult(issues=[issue])
    client, functions, failed, roles = None, [], [], Once()
    today = today or date.today()
    try:
        client = context.client("lambda", region_name=context.region)
        for page in client.get_paginator("list_functions").paginate():
            functions += items(page, "Functions")
    except AWS_ERRORS as error:
        failed.append(CollectionIssue(None, "ListFunctions", error_message(error)))
    result = side_by_side(
        lambda function: _read_function(context, client, roles, today, function), functions
    )
    result.issues += failed
    return result
