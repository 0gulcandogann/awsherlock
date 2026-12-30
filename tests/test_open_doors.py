"""Second wave: what strangers can copy, read or make AWS do, and guests who get a role."""

import json

import pytest

from awsherlock.agent.session import Scan
from awsherlock.collectors.common import CollectionResult
from awsherlock.escalation import POSSIBLE_ADMINISTRATOR
from awsherlock.fixes import fix_for
from awsherlock.gaps import explain_gaps
from awsherlock.resource_policy import open_services
from awsherlock.roles import role_stories
from awsherlock.screen import views
from aws_answers import ACCOUNT, REGION, ids, refused, scan
from test_escalation import allow, identity


def gaps(report):
    return explain_gaps((report.metadata["region"], entry) for entry in report.coverage)


EC2 = {
    "DescribeSecurityGroups": {"SecurityGroups": []},
    "DescribeInstances": {"Reservations": []},
    "DescribeVolumes": {"Volumes": []},
    "GetEbsEncryptionByDefault": {"EbsEncryptionByDefault": True},
    "DescribeVpcs": {"Vpcs": []},
    "DescribeNetworkAcls": {"NetworkAcls": []},
    "DescribeSnapshots": {"Snapshots": []},
    "DescribeImages": {"Images": []},
}


def test_public_copies_of_disks_and_machines(tmp_path):
    answers = EC2 | {
        # An emulator lists all of them, whatever it is asked.
        "DescribeSnapshots": {"Snapshots": [{"SnapshotId": "snap-1"}, {"SnapshotId": "snap-2"}]},
        "DescribeSnapshotAttribute": lambda params: {
            "CreateVolumePermissions": (
                [{"Group": "all"}] if params["SnapshotId"] == "snap-1" else [{"UserId": "9" * 12}]
            )
        },
        "DescribeImages": {
            "Images": [
                {"ImageId": "ami-2", "Public": False},
                {"ImageId": "ami-1", "Public": True, "Tags": [{"Key": "Name", "Value": "base"}]},
            ]
        },
    }
    _, report, calls = scan("ec2", answers, tmp_path)
    assert ids(report) == ["AWSH-EC2-012", "AWSH-EC2-013"] and not report.incomplete
    asked = dict(calls)
    assert asked["DescribeSnapshots"]["RestorableByUserIds"] == ["all"]
    assert asked["DescribeImages"]["Owners"] == ["self"]
    snapshot, image = (fix_for(finding).change[0].command() for finding in report.findings)
    assert "modify-snapshot-attribute --snapshot-id snap-1" in snapshot
    assert "Remove=[{Group=all}]" in snapshot and "modify-image-attribute" in image


def test_without_the_permission_nobody_knows(tmp_path):
    _, report, _ = scan(
        "ec2", EC2 | {"DescribeSnapshots": refused("UnauthorizedOperation")}, tmp_path
    )
    assert report.incomplete and ids(report) == []
    assert any("ec2:DescribeSnapshots" in str(gap) for gap in gaps(report))


def document(name):
    return {"DocumentIdentifiers": [{"Name": name}]}


@pytest.mark.parametrize(
    "accounts, found", [(["all"], ["AWSH-SSM-001"]), ([], []), (["999999999999"], [])]
)
def test_documents_of_systems_manager(tmp_path, accounts, found):
    answers = {
        "ListDocuments": document("Setup"),
        "DescribeDocumentPermission": {"AccountIds": accounts},
    }
    snapshot, report, calls = scan("ssm", answers, tmp_path)
    assert ids(report) == found and not report.incomplete
    assert calls[0][1]["Filters"] == [{"Key": "Owner", "Values": ["Self"]}]
    assert "999999999999" not in json.dumps(snapshot.to_dict())


def test_a_document_that_cannot_be_read_is_an_open_question(tmp_path):
    answers = {"ListDocuments": document("Setup"), "DescribeDocumentPermission": refused()}
    _, report, _ = scan("ssm", answers, tmp_path)
    assert report.incomplete and "ssm:DescribeDocumentPermission" in str(gaps(report)[0])


ROLE = f"arn:aws:iam::{ACCOUNT}:role/guests"
POOL = f"{REGION}:11111111-2222-3333-4444-555555555555"


def pool(guests=True, roles=None):
    return {
        "ListIdentityPools": {"IdentityPools": [{"IdentityPoolId": POOL}]},
        "DescribeIdentityPool": {
            "IdentityPoolId": POOL,
            "IdentityPoolName": "shop",
            "AllowUnauthenticatedIdentities": guests,
        },
        "GetIdentityPoolRoles": {"IdentityPoolId": POOL, "Roles": roles or {}},
    }


@pytest.mark.parametrize(
    "guests, roles, found",
    [
        (True, {"unauthenticated": ROLE, "authenticated": ROLE}, ["AWSH-COGNITO-001"]),
        (True, {"authenticated": ROLE}, []),
        (False, {"unauthenticated": ROLE}, []),
    ],
)
def test_guests_of_an_identity_pool(tmp_path, guests, roles, found):
    snapshot, report, calls = scan("cognito", pool(guests, roles), tmp_path)
    assert ids(report) == found and not report.incomplete
    assert len(snapshot.relationships) == len(found)
    assert ("GetIdentityPoolRoles" in dict(calls)) is guests  # Nobody has to ask otherwise.


def test_the_role_of_guests_is_open_on_its_page(tmp_path):
    snapshot, report, _ = scan("cognito", pool(roles={"unauthenticated": ROLE}), tmp_path)
    guests = identity("role", "guests", allow("iam:AttachRolePolicy"))
    from dataclasses import replace

    guests = replace(guests, account_id=ACCOUNT, resource_arn=ROLE)
    guests.data["trust"] = []
    snapshot.services["iam"] = CollectionResult([guests])
    (story,) = role_stories([Scan("scan-1", snapshot, report)])
    assert story.rights == POSSIBLE_ADMINISTRATOR and story.open_ways == 1
    (way,) = story.workloads
    assert "dentity pool shop" in way.text and "without a sign-in" in way.text
    name = views.resource_names(Scan("scan-1", snapshot, report))
    assert name[("cognito", POOL)] == "shop"


def distribution(*domains):
    return {
        "Id": "E1",
        "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/E1",
        "DomainName": "d1.cloudfront.net",
        "Aliases": {"Quantity": 1, "Items": ["www.example.com"]},
        "Origins": {
            "Quantity": len(domains),
            "Items": [{"Id": str(n), "DomainName": name} for n, name in enumerate(domains)],
        },
        **{
            key: value
            for key, value in {
                "Status": "Deployed",
                "Comment": "",
                "Enabled": True,
                "HttpVersion": "http2",
                "PriceClass": "PriceClass_All",
                "WebACLId": "",
                "Staging": False,
                "IsIPV6Enabled": True,
            }.items()
        },
        "LastModifiedTime": "2026-01-01T00:00:00Z",
        "DefaultCacheBehavior": {"TargetOriginId": "0", "ViewerProtocolPolicy": "https-only"},
        "CacheBehaviors": {"Quantity": 0},
        "CustomErrorResponses": {"Quantity": 0},
        "ViewerCertificate": {},
        "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
    }


def front(*domains, head):
    listed = {"Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 1}
    return {
        "ListDistributions": {"DistributionList": {**listed, "Items": [distribution(*domains)]}},
        "HeadBucket": head,
    }


@pytest.mark.parametrize("status, missing", [(404, True), (403, False), (301, False), (200, False)])
def test_a_distribution_without_its_bucket(tmp_path, status, missing):
    head = {} if status == 200 else refused(str(status), status)
    answers = front("shop-old.s3.eu-west-1.amazonaws.com", head=head)
    snapshot, report, _ = scan("cloudfront", answers, tmp_path)
    assert ids(report) == (["AWSH-CF-001"] if missing else []) and not report.incomplete
    if missing:
        assert report.findings[0].evidence == {"missing_buckets": ["shop-old"]}
        assert report.findings[0].region is None


@pytest.mark.parametrize(
    "domain, bucket",
    [
        ("shop.s3.amazonaws.com", "shop"),
        ("my.shop.s3.eu-west-1.amazonaws.com", "my.shop"),
        ("shop.s3-website-eu-west-1.amazonaws.com", "shop"),
        ("shop.s3-website.eu-central-1.amazonaws.com", "shop"),
        ("api.example.com", None),
        ("lb-1.eu-west-1.elb.amazonaws.com", None),
    ],
)
def test_which_origins_are_buckets(tmp_path, domain, bucket):
    _, _, calls = scan("cloudfront", front(domain, head={}), tmp_path)
    assert [params["Bucket"] for name, params in calls if name == "HeadBucket"] == (
        [bucket] if bucket else []
    )


def test_a_bucket_is_asked_for_once_and_an_error_is_no_answer(tmp_path):
    twice = ("shop.s3.amazonaws.com", "shop.s3.eu-west-1.amazonaws.com")
    _, report, calls = scan("cloudfront", front(*twice, head=refused("SlowDown", 503)), tmp_path)
    assert sum(name == "HeadBucket" for name, _ in calls) == 1
    assert report.incomplete and ids(report) == []


def statement(principal, condition=None, effect="Allow"):
    made = {"Effect": effect, "Principal": principal, "Action": "sqs:SendMessage", "Resource": "*"}
    return {"Statement": [made | ({"Condition": condition} if condition else {})]}


S3 = {"Service": "s3.amazonaws.com"}


@pytest.mark.parametrize(
    "policy, services",
    [
        (statement(S3), ["s3.amazonaws.com"]),
        (
            statement({"Service": ["sns.amazonaws.com", "s3.amazonaws.com"]}),
            ["s3.amazonaws.com", "sns.amazonaws.com"],
        ),
        (statement(S3, {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::shop"}}), []),
        (statement(S3, {"StringEquals": {"AWS:SourceAccount": ACCOUNT}}), []),
        (statement(S3, {"Bool": {"aws:SecureTransport": "true"}}), ["s3.amazonaws.com"]),
        (statement(S3, effect="Deny"), []),
        (statement({"AWS": "*"}), []),
        (statement("*"), []),
        (None, []),
    ],
)
def test_services_that_act_for_anybody(policy, services):
    assert open_services(policy) == services


def test_queue_topic_and_function_name_their_source(tmp_path):
    policy = json.dumps(statement(S3))
    queue = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/jobs"
    topic = f"arn:aws:sns:{REGION}:{ACCOUNT}:news"
    answers = {
        "ListQueues": {"QueueUrls": [queue]},
        "GetQueueAttributes": {
            "Attributes": {
                "QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:jobs",
                "Policy": policy,
                "SqsManagedSseEnabled": "true",
            }
        },
        "ListTopics": {"Topics": [{"TopicArn": topic}]},
        "GetTopicAttributes": {"Attributes": {"TopicArn": topic, "Policy": policy}},
        "ListFunctions": {
            "Functions": [
                {
                    "FunctionName": "resize",
                    "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:resize",
                    "Runtime": "python3.13",
                    "Role": ROLE,
                    "PackageType": "Zip",
                }
            ]
        },
        "ListFunctionUrlConfigs": {"FunctionUrlConfigs": []},
        "GetPolicy": {"Policy": policy},
        "ListAttachedRolePolicies": {"AttachedPolicies": []},
    }
    _, report, calls = scan("sqs,sns,lambda", answers, tmp_path)
    assert ids(report) == ["AWSH-LAMBDA-006", "AWSH-SNS-002", "AWSH-SQS-003"]
    assert not report.incomplete and sum(name == "GetPolicy" for name, _ in calls) == 1
    for finding in report.findings:
        assert "aws:SourceArn" in " ".join(fix_for(finding).steps)
