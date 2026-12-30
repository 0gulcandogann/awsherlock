"""Collect general-purpose S3 bucket facts, preserving visible failures."""

from concurrent.futures import ThreadPoolExecutor
import re
from dataclasses import dataclass, field
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.models import JSONValue, Resource
from awsherlock.s3_facts import ACL_PERMISSIONS, PUBLIC_ACCESS_FLAGS, validate_fact
from awsherlock.collectors.common import InvalidResponse, error_message
from awsherlock.resource_policy import requires_tls

_WORKERS = 8  # Below the ten connections a client keeps open.


@dataclass(frozen=True)
class CollectionIssue:
    resource_id: str | None
    operation: str
    message: str


@dataclass
class S3Collection:
    resources: list[Resource] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)


def _message(error: Exception) -> str:
    if isinstance(error, InvalidResponse):
        return "Invalid AWS response"
    return error_message(error)


def _normalize(name: str, response: object) -> JSONValue:
    if not isinstance(response, dict):
        raise InvalidResponse()
    if name == "public_access_block":
        config = response.get("PublicAccessBlockConfiguration")
        if not isinstance(config, dict):
            raise InvalidResponse()
        value = {key: config.get(key) for key in PUBLIC_ACCESS_FLAGS}
    elif name == "encryption":
        config = response.get("ServerSideEncryptionConfiguration")
        if not isinstance(config, dict) or not isinstance(config.get("Rules"), list):
            raise InvalidResponse()
        value = []
        for rule in config["Rules"]:
            default = (
                rule.get("ApplyServerSideEncryptionByDefault") if isinstance(rule, dict) else None
            )
            if not isinstance(default, dict):
                raise InvalidResponse()
            value.append(default.get("SSEAlgorithm"))
    elif name == "versioning":
        if "Status" in response and response["Status"] is None:
            raise InvalidResponse()
        value = response.get("Status")
    elif name == "logging":
        if "LoggingEnabled" not in response:
            value = None
        else:
            config = response["LoggingEnabled"]
            if not isinstance(config, dict):
                raise InvalidResponse()
            value = {
                "TargetBucket": config.get("TargetBucket"),
                "TargetPrefix": config.get("TargetPrefix"),
            }
    else:
        config = response.get("PolicyStatus")
        if not isinstance(config, dict) or type(config.get("IsPublic")) is not bool:
            raise InvalidResponse()
        value = config["IsPublic"]
    try:
        validate_fact(name, value)
    except ValueError:
        raise InvalidResponse() from None
    return value


def _tls_fact(client: Any, name: str, arn: str, account_id: str) -> dict[str, JSONValue]:
    """Two answers about the bucket policy. Nothing else of it leaves this function."""
    try:
        response = client.get_bucket_policy(Bucket=name, ExpectedBucketOwner=account_id)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
            raise
        return {"policy": False, "enforced": False}
    if not isinstance(response, dict):
        raise InvalidResponse()
    return {"policy": True, "enforced": requires_tls(response.get("Policy"), arn)}


_EVERYBODY = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",  # Every AWS account.
}


def _public_acl(client: Any, name: str, account_id: str) -> list[str]:
    """What the ACL of a bucket allows everybody. Who else is named stays here."""
    response = client.get_bucket_acl(Bucket=name, ExpectedBucketOwner=account_id)
    grants = response.get("Grants") if isinstance(response, dict) else None
    if not isinstance(grants, list):
        raise InvalidResponse()
    found = set()
    for grant in grants:
        grantee = grant.get("Grantee") if isinstance(grant, dict) else None
        if not isinstance(grantee, dict) or grant.get("Permission") not in ACL_PERMISSIONS:
            raise InvalidResponse()
        if grantee.get("URI") in _EVERYBODY:
            found.add(grant["Permission"])
    return sorted(found)


def _ignores_acls(*blocks: JSONValue) -> bool:
    """Block Public Access of the bucket or of the account makes public ACLs count for nothing."""
    return any(isinstance(block, dict) and block["IgnorePublicAcls"] for block in blocks)


def _bucket_facts(
    client: Any,
    name: str,
    arn: str,
    account_id: str,
    result: S3Collection,
    account_facts: dict[str, JSONValue],
) -> dict[str, JSONValue]:
    # Missing facts are omitted; confirmed absence is None. Each API is read once.
    requests = (
        (
            "public_access_block",
            "get_public_access_block",
            "GetPublicAccessBlock",
            "NoSuchPublicAccessBlockConfiguration",
        ),
        (
            "encryption",
            "get_bucket_encryption",
            "GetBucketEncryption",
            "ServerSideEncryptionConfigurationNotFoundError",
        ),
        ("versioning", "get_bucket_versioning", "GetBucketVersioning", None),
        ("logging", "get_bucket_logging", "GetBucketLogging", None),
        (
            "policy_public",
            "get_bucket_policy_status",
            "GetBucketPolicyStatus",
            "NoSuchBucketPolicy",
        ),
    )
    facts: dict[str, JSONValue] = {}
    for fact, method, operation, missing_code in requests:
        try:
            response = getattr(client, method)(Bucket=name, ExpectedBucketOwner=account_id)
            facts[fact] = _normalize(fact, response)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if missing_code is not None and code == missing_code:
                facts[fact] = None
            else:
                result.issues.append(CollectionIssue(name, operation, _message(error)))
        except (BotoCoreError, InvalidResponse) as error:
            result.issues.append(CollectionIssue(name, operation, _message(error)))
    account = account_facts.get("account_public_access_block")
    if _ignores_acls(facts.get("public_access_block"), account):
        facts["public_acl"] = []
    else:
        try:
            facts["public_acl"] = _public_acl(client, name, account_id)
        except (ClientError, BotoCoreError, InvalidResponse) as error:
            result.issues.append(CollectionIssue(name, "GetBucketAcl", _message(error)))
    if facts.get("policy_public", True) is None:  # There is no policy, so there is no request.
        facts["tls_only"] = {"policy": False, "enforced": False}
        return facts
    try:
        facts["tls_only"] = _tls_fact(client, name, arn, account_id)
    except (ClientError, BotoCoreError, InvalidResponse) as error:
        result.issues.append(CollectionIssue(name, "GetBucketPolicy", _message(error)))
    return facts


def _account_facts(context: ScanContext, result: S3Collection) -> dict[str, JSONValue]:
    try:
        response = context.client("s3control").get_public_access_block(AccountId=context.account_id)
        return {"account_public_access_block": _normalize("public_access_block", response)}
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return {"account_public_access_block": None}
        message = _message(error)
    except (BotoCoreError, InvalidResponse) as error:
        message = _message(error)
    result.issues.append(CollectionIssue(None, "GetAccountPublicAccessBlock", message))
    return {}


def _collect_bucket(
    context: ScanContext, client: Any, name: str, account_facts: dict[str, JSONValue]
) -> S3Collection:
    result = S3Collection()
    operation = "GetBucketLocation"
    try:
        location = client.get_bucket_location(Bucket=name, ExpectedBucketOwner=context.account_id)
        if not isinstance(location, dict) or "LocationConstraint" not in location:
            raise InvalidResponse()
        region = location["LocationConstraint"]
        region = "us-east-1" if region is None else "eu-west-1" if region == "EU" else region
        if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", region):
            raise InvalidResponse()
        operation = "CreateRegionalClient"
        regional = context.client("s3", region_name=region)  # One per region; the context keeps it.
        arn = f"arn:{context.partition}:s3:::{name}"
        result.resources.append(
            Resource(
                service="s3",
                resource_type="bucket",
                account_id=context.account_id,
                region=region,
                resource_id=name,
                resource_arn=arn,
                data={
                    **_bucket_facts(regional, name, arn, context.account_id, result, account_facts),
                    **account_facts,
                },
            )
        )
    except (ClientError, BotoCoreError, InvalidResponse) as error:
        result.issues.append(CollectionIssue(name, operation, _message(error)))
    return result


def collect_s3(context: ScanContext) -> S3Collection:
    result = S3Collection()
    names: dict[str, None] = {}
    try:
        client = context.client("s3")
        pages = client.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000})
        for page in pages:
            if not isinstance(page, dict) or not isinstance(page.get("Buckets"), list):
                raise InvalidResponse()
            for bucket in page["Buckets"]:
                name = bucket.get("Name") if isinstance(bucket, dict) else None
                if isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{3,255}", name):
                    names[name] = None
                else:
                    result.issues.append(
                        CollectionIssue(None, "ListBuckets", "Invalid bucket name")
                    )
    except (ClientError, BotoCoreError, InvalidResponse) as error:
        result.issues.append(CollectionIssue(None, "ListBuckets", _message(error)))
    if not names:
        return result
    account_facts = _account_facts(context, result)
    # Each bucket needs up to nine requests, so one after another takes minutes in a large account.
    with ThreadPoolExecutor(min(_WORKERS, len(names)), "awsherlock-s3") as pool:
        for found in pool.map(
            lambda name: _collect_bucket(context, client, name, account_facts), names
        ):
            result.resources += found.resources
            result.issues += found.issues
    return result
