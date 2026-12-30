"""Identity pools of Cognito: whether guests get AWS credentials, and with which role."""

from collections.abc import Iterator
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    read_region,
    text_field,
)
from awsherlock.collectors.pipeline_roles import runs_as
from awsherlock.models import Resource, Severity
from awsherlock.services.spec import Check, Fact, Read, Service

_PAGE = 60  # The most that AWS gives at once. The SDK asks for a number here.


def collect(context: ScanContext) -> CollectionResult:
    def listed(client: Any) -> Iterator[str]:
        pages = client.get_paginator("list_identity_pools").paginate(
            PaginationConfig={"PageSize": _PAGE}
        )
        for page in pages:
            for entry in items(page, "IdentityPools"):
                yield text_field(entry.get("IdentityPoolId") if isinstance(entry, dict) else None)

    def read(client: Any, identifier: str) -> CollectionResult:
        result = CollectionResult()
        try:
            pool = client.describe_identity_pool(IdentityPoolId=identifier)
            if (
                not isinstance(pool, dict)
                or type(pool.get("AllowUnauthenticatedIdentities")) is not bool
            ):
                raise InvalidResponse()
            guests = pool["AllowUnauthenticatedIdentities"]
            resource = Resource(
                service="cognito",
                resource_type="identity-pool",
                account_id=context.account_id,
                region=context.region,
                resource_id=identifier,
                resource_arn=f"arn:{context.partition}:cognito-identity:{context.region}:"
                f"{context.account_id}:identitypool/{identifier}",
                data={"name": text_field(pool.get("IdentityPoolName"))},
            )
        except AWS_ERRORS as error:
            issue = CollectionIssue(identifier, "DescribeIdentityPool", error_message(error))
            result.issues.append(issue)
            return result
        result.resources.append(resource)
        if not guests:
            resource.data["guests"] = {"allowed": False, "role": False}
            return result

        def role() -> dict[str, bool]:
            response = client.get_identity_pool_roles(IdentityPoolId=identifier)
            roles = response.get("Roles", {}) if isinstance(response, dict) else None
            if not isinstance(roles, dict):
                raise InvalidResponse()
            arn = roles.get("unauthenticated")
            if arn is not None and (
                edge := runs_as(resource, text_field(arn), "GetIdentityPoolRoles")
            ):
                result.relationship_observations.append(edge)
            return {"allowed": True, "role": arn is not None}

        collect_fact(result, resource, "guests", "GetIdentityPoolRoles", role)
        return result

    return read_region(
        context, "cognito-identity", "Amazon Cognito", "ListIdentityPools", listed, read
    )


COGNITO = Service(
    identifier="cognito",
    scope="Opt-in regional identity pools of Cognito: whether guests without a sign-in get a role. "
    "What the role may do is on its page with /role. User pools and their users are not read.",
    collector=collect,
    facts={
        "identity-pool": {
            "guests": Fact(
                {"allowed": bool, "role": bool}, "GetIdentityPoolRoles", "What guests may do"
            ),
            "name": Fact(str),
        }
    },
    reads={
        "ListIdentityPools": Read(("cognito-identity:ListIdentityPools",), "Some or all pools"),
        "DescribeIdentityPool": Read(
            ("cognito-identity:DescribeIdentityPool",), "Every setting of a pool"
        ),
        "GetIdentityPoolRoles": Read(("cognito-identity:GetIdentityPoolRoles",)),
    },
    checks=(
        Check(
            "cognito",
            "identity-pool",
            "COGNITO",
            1,
            Severity.MEDIUM,
            "guests",
            "Identity pool gives guests an AWS role",
            "Guest access is on and a role is set for it. The ID of a pool is no secret: every "
            "browser and app that uses it shows it.",
            "Everybody on the internet gets AWS credentials with the rights of that role.",
            "Turn guest access off, or let the role do only what a stranger may do.",
            "https://docs.aws.amazon.com/cognito/latest/developerguide/"
            "identity-pools-security-best-practices.html",
            lambda value: value if value["allowed"] and value["role"] else None,
            steps=(
                "Open the role of the guests with /role, and see whether an app really needs it "
                "before somebody signs in.",
                "If not, turn guest access off in the pool, under User access.",
                "If so, name single resources in the policy of the role. No wildcards, and nothing "
                "that writes or lists.",
            ),
            careful="Apps that use the pool before a sign-in stop working.",
            look=("cognito-identity", "GetIdentityPoolRoles", "IdentityPoolId"),
            from_outside=True,
            entrance="gives its rights to guests, without a sign-in",
        ),
    ),
    kinds={"identity-pool": "identity pool"},
)
