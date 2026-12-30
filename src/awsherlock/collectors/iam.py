"""Collect IAM policy and credential metadata; never export access key IDs."""

from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    age_days,
    collect_fact,
    error_message,
    is_gone,
    items,
    side_by_side,
    text_field,
)
from awsherlock.iam_facts import policy_statements
from awsherlock.models import Resource
from awsherlock.trust_facts import entrances


def _resource(context: ScanContext, kind: str, name: str, arn: str | None, data: dict) -> Resource:
    return Resource(
        service="iam",
        resource_type=kind,
        account_id=context.account_id,
        region=None,
        resource_id=name,
        resource_arn=arn,
        data=data,
    )


def _user_credentials(
    client: Any, context: ScanContext, user: Resource, result: CollectionResult, now: datetime
) -> None:
    name = user.resource_id
    try:
        try:
            response = client.get_login_profile(UserName=name)
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise
            user.data["console_mfa"] = {"console": False, "mfa": False}
        else:
            if not isinstance(response, dict) or not isinstance(response.get("LoginProfile"), dict):
                raise InvalidResponse()
            if response["LoginProfile"].get("UserName") != name:
                raise InvalidResponse()
            count = 0
            for page in client.get_paginator("list_mfa_devices").paginate(UserName=name):
                devices = items(page, "MFADevices")
                for device in devices:
                    if not isinstance(device, dict):
                        raise InvalidResponse()
                    text_field(device.get("SerialNumber"))
                count += len(devices)
            user.data["console_mfa"] = {"console": True, "mfa": count > 0}
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "ConsoleMFA", error_message(error)))
    try:
        index = 0
        for page in client.get_paginator("list_access_keys").paginate(UserName=name):
            for key in items(page, "AccessKeyMetadata"):
                index += 1
                if not isinstance(key, dict) or key.get("Status") not in {"Active", "Inactive"}:
                    raise InvalidResponse()
                key_id = text_field(key.get("AccessKeyId"))
                age = age_days(key.get("CreateDate"), now)
                data = {"key_age": {"active": key["Status"] == "Active", "days": age}}
                if key["Status"] == "Active":
                    try:
                        response = client.get_access_key_last_used(AccessKeyId=key_id)
                        used = (
                            response.get("AccessKeyLastUsed")
                            if isinstance(response, dict)
                            else None
                        )
                        if not isinstance(used, dict):
                            raise InvalidResponse()
                        last = used.get("LastUsedDate")
                        # AWS returns no date for never-used keys; age provides the lower bound.
                        data["key_stale"] = {
                            "days": age if last is None else age_days(last, now),
                            "never_used": last is None,
                        }
                    except AWS_ERRORS as error:
                        result.issues.append(
                            CollectionIssue(
                                f"{name}/key-{index}", "GetAccessKeyLastUsed", error_message(error)
                            )
                        )
                result.resources.append(
                    _resource(context, "access_key", f"{name}/key-{index}", None, data)
                )
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "ListAccessKeys", error_message(error)))


def _read_entry(
    context: ScanContext,
    client: Any,
    now: datetime,
    kind: str,
    name_key: str,
    inline_key: str,
    entry: Any,
) -> CollectionResult:
    result = CollectionResult()
    name = None
    try:
        if not isinstance(entry, dict):
            raise InvalidResponse()
        name = text_field(entry.get(name_key))
        arn = text_field(entry.get("Arn"))
        resource = _resource(context, kind, name, arn, {})
        result.resources.append(resource)
        try:
            if kind != "policy":
                resource.data["attached"] = [
                    (text_field(p.get("PolicyArn")) if isinstance(p, dict) else text_field(None))
                    for p in items(entry, "AttachedManagedPolicies")
                ]
            # AWS leaves the inline list out when, for example, a user has none.
            omitted = kind != "policy" and inline_key not in entry
            docs = [] if omitted else items(entry, inline_key)
            if kind == "policy":
                docs = [
                    p for p in docs if isinstance(p, dict) and p.get("IsDefaultVersion") is True
                ]
                if len(docs) != 1 or docs[0].get("VersionId") != entry.get("DefaultVersionId"):
                    raise InvalidResponse()
                statements = policy_statements(docs[0].get("Document"))
            else:
                statements = []
                for policy in docs:
                    if not isinstance(policy, dict):
                        raise InvalidResponse()
                    statements.extend(policy_statements(policy.get("PolicyDocument")))
            resource.data["statements"] = statements
            if kind == "policy" and type(entry.get("AttachmentCount")) is int:
                resource.data["attachments"] = entry["AttachmentCount"]  # Boundaries do not count.
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, "PolicyNormalization", error_message(error)))
        boundary = entry.get("PermissionsBoundary") if kind in {"role", "user"} else None
        if isinstance(boundary, dict):  # Most have none, and then there is no such fact.
            resource.data["boundary"] = text_field(boundary.get("PermissionsBoundaryArn"))
        if kind == "role":
            collect_fact(
                result,
                resource,
                "trust",
                "TrustPolicy",
                lambda: entrances(entry.get("AssumeRolePolicyDocument"), context.account_id),
            )
        if kind == "user":
            _user_credentials(client, context, resource, result, now)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(name, "AuthorizationDetails", error_message(error)))
    return result


def _read_root(context: ScanContext, client: Any) -> CollectionResult:
    """The account summary says what credentials the root user has, not what they are."""
    root = _resource(
        context, "root_user", "root", f"arn:{context.partition}:iam::{context.account_id}:root", {}
    )
    result = CollectionResult([root])
    try:
        response = client.get_account_summary()
        summary = response.get("SummaryMap") if isinstance(response, dict) else None
        if not isinstance(summary, dict):
            raise InvalidResponse()
        keys, mfa = summary.get("AccountAccessKeysPresent"), summary.get("AccountMFAEnabled")
        password = summary.get("AccountPasswordPresent", 1)
        if any(type(number) is not int for number in (keys, mfa, password)):
            raise InvalidResponse()
        root.data["root_keys"] = {"present": keys > 0}
        root.data["root_mfa"] = {"sign_in": password > 0, "mfa": mfa > 0}
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue("root", "GetAccountSummary", error_message(error)))
    return result


def _read_password_policy(context: ScanContext, client: Any) -> CollectionResult:
    policy = _resource(context, "password_policy", "password-policy", None, {})
    result = CollectionResult([policy])
    try:
        try:
            response = client.get_account_password_policy()
        except ClientError as error:
            if not is_gone(error):
                raise
            length, remembered = 8, 0  # What AWS asks for without a policy.
        else:
            found = response.get("PasswordPolicy") if isinstance(response, dict) else None
            if not isinstance(found, dict):
                raise InvalidResponse()
            length = found.get("MinimumPasswordLength", 6)
            remembered = found.get("PasswordReusePrevention", 0)
        if type(length) is not int or type(remembered) is not int:
            raise InvalidResponse()
        policy.data["password_policy"] = {"length": length, "remembered": remembered}
    except AWS_ERRORS as error:
        result.issues.append(
            CollectionIssue(policy.resource_id, "GetAccountPasswordPolicy", error_message(error))
        )
    return result


_LISTS = (
    ("user", "UserDetailList", "UserName", "UserPolicyList"),
    ("group", "GroupDetailList", "GroupName", "GroupPolicyList"),
    ("role", "RoleDetailList", "RoleName", "RolePolicyList"),
    ("policy", "Policies", "PolicyName", "PolicyVersionList"),
)


_OWN = ["User", "Group", "Role", "LocalManagedPolicy"]
_LISTING = "GetAccountAuthorizationDetails"


def _entries(client: Any, wanted: list[str]) -> Iterator[tuple]:
    for page in client.get_paginator("get_account_authorization_details").paginate(Filter=wanted):
        # AWS can omit empty lists; at least one recognized list must be present.
        if not isinstance(page, dict) or not any(key in page for _, key, *_ in _LISTS):
            raise InvalidResponse()
        for kind, key, name_key, inline_key in _LISTS:
            for entry in items({key: page.get(key, [])}, key):
                yield kind, name_key, inline_key, entry


def _aws_policies(client: Any) -> list[tuple]:
    """The managed policies of AWS that something here uses, without their documents."""
    return [
        ("aws_policy", entry)
        for page in client.get_paginator("list_policies").paginate(Scope="AWS", OnlyAttached=True)
        for entry in items(page, "Policies")
    ]


def _with_document(client: Any, policy: Any) -> dict:
    """The policy as the large list has it, but with its current version only."""
    if not isinstance(policy, dict):
        raise InvalidResponse()
    response = client.get_policy_version(
        PolicyArn=text_field(policy.get("Arn")),
        VersionId=text_field(policy.get("DefaultVersionId")),
    )
    version = response.get("PolicyVersion") if isinstance(response, dict) else None
    if not isinstance(version, dict):
        raise InvalidResponse()
    return {**policy, "PolicyVersionList": [version]}


def collect_iam(context: ScanContext, *, now: datetime | None = None) -> CollectionResult:
    now = now or datetime.now(timezone.utc)
    failed, root, raw_entries = [], CollectionResult(), {}
    client, one_by_one = None, True

    def listed() -> Iterator[tuple]:
        """The root user first, then every entry as soon as its page is there."""
        nonlocal client, one_by_one
        try:
            client = context.client("iam")
            yield ("root",)
            yield from _entries(client, _OWN)
            # The large list has every old version of these, megabytes that nobody reads.
            try:
                policies = _aws_policies(client)
            except AWS_ERRORS:  # For example, iam:ListPolicies is not allowed.
                one_by_one = False
            else:
                yield from policies
        except AWS_ERRORS as error:
            failed.append(CollectionIssue(None, _LISTING, error_message(error)))

    def read(thing: tuple) -> CollectionResult:
        if thing == ("root",):
            root.add(_read_root(context, client))
            root.add(_read_password_policy(context, client))
            return CollectionResult()  # It goes to the end of the result.
        if thing[0] == "aws_policy":
            nonlocal one_by_one
            try:
                entry = _with_document(client, thing[1])
            except AWS_ERRORS:
                one_by_one = False
                return CollectionResult()
            thing = ("policy", "PolicyName", "PolicyVersionList", entry)
        kind, *_, entry = thing
        part = _read_entry(context, client, now, *thing)
        if part.resources and kind in {"role", "user"}:
            raw_entries[(kind, part.resources[0].resource_id)] = entry
        return part

    # IAM allows fewer requests a second than other services, and every user needs several.
    # With the list itself these are five at once.
    result = side_by_side(read, listed(), at_once=4)
    if not one_by_one and not failed:  # Then take them from the large list after all.
        known = {entry.resource_arn for entry in result.resources}
        try:
            for thing in _entries(client, ["AWSManagedPolicy"]):
                part = read(thing)
                if not known.intersection(entry.resource_arn for entry in part.resources):
                    result.add(part)
        except AWS_ERRORS as error:
            failed.append(CollectionIssue(None, _LISTING, error_message(error)))
    result.add(root)
    result.issues += failed
    if context.identity_options is not None:
        from awsherlock.collectors.identity import enrich_identities

        if client is not None:
            enrich_identities(context, result, raw_entries, now, client)
    return result
