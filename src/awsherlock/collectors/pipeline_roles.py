"""Shared role reads: which exact IAM role a workload, project or pipeline runs as."""

import re

from botocore.exceptions import ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import InvalidResponse, is_gone, items, text_field
from awsherlock.models import (
    Relationship,
    RelationshipEvidence,
    RelationshipType,
    Resource,
    ResourceRef,
)

_ROLE = re.compile(r"arn:aws[a-z-]*:iam::(?P<account>[0-9]{12}):role/(?:[^\s]+/)?(?P<name>[^/\s]+)")
_PROFILE = re.compile(
    r"arn:aws[a-z-]*:iam::(?P<account>[0-9]{12}):instance-profile/(?:[^\s]+/)?(?P<name>[^/\s]+)"
)


class RolePolicies:
    """Attached policy ARNs per role, read once per collection."""

    def __init__(self, context: ScanContext) -> None:
        self._context = context
        self._known: dict[str, list[str]] = {}

    def read(self, role_arn: str) -> list[str]:
        match = _ROLE.fullmatch(role_arn)
        if match is None or match["account"] != self._context.account_id:
            raise InvalidResponse()  # A role in another account cannot be read from here.
        if role_arn not in self._known:
            pages = self._context.client("iam").get_paginator("list_attached_role_policies")
            try:
                self._known[role_arn] = [
                    text_field(policy.get("PolicyArn") if isinstance(policy, dict) else None)
                    for page in pages.paginate(RoleName=match["name"])
                    for policy in items(page, "AttachedPolicies")
                ]
            except ClientError as error:
                if not is_gone(error):
                    raise
                self._known[role_arn] = []
        return list(self._known[role_arn])


class InstanceProfiles:
    """The roles in an instance profile, read once per collection."""

    def __init__(self, context: ScanContext) -> None:
        self._context = context
        self._known: dict[str, list[str]] = {}

    def read(self, instance: dict) -> list[str]:
        attached = instance.get("IamInstanceProfile")
        if attached is None:
            return []
        arn = text_field(attached.get("Arn") if isinstance(attached, dict) else None)
        match = _PROFILE.fullmatch(arn)
        if match is None or match["account"] != self._context.account_id:
            raise InvalidResponse()
        if arn not in self._known:
            response = self._context.client("iam").get_instance_profile(
                InstanceProfileName=match["name"]
            )
            profile = response.get("InstanceProfile") if isinstance(response, dict) else None
            if not isinstance(profile, dict) or profile.get("Arn") != arn:
                raise InvalidResponse()
            self._known[arn] = [
                text_field(role.get("Arn") if isinstance(role, dict) else None)
                for role in items(profile, "Roles")
            ]
        return list(self._known[arn])


def reference(resource: Resource) -> ResourceRef:
    return ResourceRef(
        service=resource.service,
        resource_type=resource.resource_type,
        account_id=resource.account_id,
        region=resource.region,
        resource_id=resource.resource_id,
        resource_arn=resource.resource_arn,
    )


def runs_as(
    resource: Resource, role_arn: str, operation: str, *, fact: str = "service_role"
) -> Relationship | None:
    """Link a resource to its exact role in the same account."""
    match = _ROLE.fullmatch(role_arn) if isinstance(role_arn, str) else None
    if match is None or match["account"] != resource.account_id:
        return None
    return Relationship(
        source=reference(resource),
        relationship_type=RelationshipType.RUNS_AS,
        target=ResourceRef(
            service="iam",
            resource_type="role",
            account_id=resource.account_id,
            region=None,
            resource_id=match["name"],
            resource_arn=role_arn,
        ),
        evidence=(RelationshipEvidence(service=resource.service, fact=fact, operation=operation),),
    )


_FUNCTION = re.compile(
    r"(?P<arn>arn:[a-z0-9-]+:lambda:(?P<region>[a-z0-9-]+):(?P<account>[0-9]{12}):function:"
    r"(?P<name>[A-Za-z0-9_-]{1,64}))(?::[A-Za-z0-9$_-]+)?"
)


def invokes(resource: Resource, function_arn: object, operation: str) -> Relationship | None:
    """Link something to a function of the same account that it calls, without a version."""
    match = _FUNCTION.fullmatch(function_arn) if isinstance(function_arn, str) else None
    if match is None or match["account"] != resource.account_id:
        return None
    return Relationship(
        source=reference(resource),
        relationship_type=RelationshipType.INVOKES,
        target=ResourceRef(
            service="lambda",
            resource_type="function",
            account_id=resource.account_id,
            region=match["region"],
            resource_id=match["name"],
            resource_arn=match["arn"],
        ),
        evidence=(
            RelationshipEvidence(service=resource.service, fact="tool", operation=operation),
        ),
    )
