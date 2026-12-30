"""CloudFront distributions whose origin is an S3 bucket that does not exist any more."""

from collections.abc import Iterator
import re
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
    read_region,
    text_field,
)
from awsherlock.models import Resource, Severity
from awsherlock.services.spec import Check, Fact, Read, Service

# shop.s3.eu-west-1.amazonaws.com, shop.s3.amazonaws.com and shop.s3-website-eu-west-1...
_BUCKET = re.compile(r"(?P<name>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3[.-][a-z0-9.-]*amazonaws\.com")


def _exists(client: Any, name: str) -> bool:
    """A bucket of somebody else answers that this account may not, which is an answer too."""
    try:
        client.head_bucket(Bucket=name)
    except ClientError as error:
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        code = error.response.get("Error", {}).get("Code")
        if status == 404 or code in {"404", "NoSuchBucket", "NotFound"}:
            return False
        if status in {301, 400, 403} or code in {"301", "400", "403"}:
            return True
        raise
    return True


def collect(context: ScanContext) -> CollectionResult:
    buckets = Once()

    def listed(client: Any) -> Iterator[Any]:
        for page in client.get_paginator("list_distributions").paginate():
            found = page.get("DistributionList") if isinstance(page, dict) else None
            if not isinstance(found, dict) or not isinstance(found.get("Items", []), list):
                raise InvalidResponse()
            yield from found.get("Items", [])

    def read(client: Any, entry: Any) -> CollectionResult:
        result, name = CollectionResult(), None
        try:
            if not isinstance(entry, dict):
                raise InvalidResponse()
            name = text_field(entry.get("Id"))
            distribution = Resource(
                service="cloudfront",
                resource_type="distribution",
                account_id=context.account_id,
                region=None,
                resource_id=name,
                resource_arn=text_field(entry.get("ARN")),
            )
            aliases = entry.get("Aliases", {}).get("Items") or [entry.get("DomainName")]
            distribution.data["name"] = text_field(aliases[0])
            origins = entry["Origins"]["Items"]
            domains = [text_field(origin.get("DomainName")) for origin in origins]
        except (AttributeError, KeyError, TypeError):
            issue = CollectionIssue(name, "ListDistributions", "Invalid AWS response")
            result.issues.append(issue)
            return result
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, "ListDistributions", error_message(error)))
            return result
        result.resources.append(distribution)

        def missing() -> list[str]:
            named = {match["name"] for domain in domains if (match := _BUCKET.fullmatch(domain))}
            s3 = context.client("s3") if named else None
            return sorted(
                bucket
                for bucket in named
                if not buckets.get(bucket, lambda bucket=bucket: _exists(s3, bucket))
            )

        collect_fact(result, distribution, "missing_buckets", "HeadBucket", missing)
        return result

    return read_region(
        context,
        "cloudfront",
        "Amazon CloudFront",
        "ListDistributions",
        listed,
        read,
        region="us-east-1",
    )


CLOUDFRONT = Service(
    identifier="cloudfront",
    scope="Opt-in CloudFront distributions of the account: origins that are S3 buckets and do not "
    "exist. Other origins, certificates, caching and what is served are not looked at.",
    collector=collect,
    facts={
        "distribution": {
            "missing_buckets": Fact([str], "HeadBucket", "Whether the bucket of an origin exists"),
            "name": Fact(str),
        }
    },
    reads={
        "ListDistributions": Read(("cloudfront:ListDistributions",), "Some or all distributions"),
        "HeadBucket": Read(("s3:ListBucket",)),
    },
    checks=(
        Check(
            "cloudfront",
            "distribution",
            "CF",
            1,
            Severity.HIGH,
            "missing_buckets",
            "Distribution serves a bucket that does not exist",
            "An origin of the distribution names an S3 bucket that nobody has. Bucket names are "
            "free for everybody again after a bucket was deleted.",
            "Somebody can create the bucket and serve their own pages under your address.",
            "Remove the origin or the distribution, or create the bucket in your account.",
            "https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "cloudfront-controls.html#cloudfront-12",
            lambda value: value,
            steps=(
                "Create the bucket in your own account now. Nobody else can have the name then.",
                "Find out whether the distribution still serves something people use.",
                "Remove the origin and its behaviors, or disable and delete the distribution with "
                "its DNS record. Then the bucket may go.",
            ),
            careful="Remove the DNS record together with the distribution, or it is left over next.",
            look=("cloudfront", "GetDistributionConfig", "Id"),
            from_outside=True,
        ),
    ),
    whole_account=True,
)
