"""What could not be checked, in words that say why and what to do."""

from dataclasses import asdict, replace
import json
from pathlib import Path

import pytest
from rich.console import Console

from awsherlock.agent.session import AgentSession, Scan, coverage_gaps
from awsherlock.agent.tools import build_tools
from awsherlock.collectors.common import CollectionIssue, CollectionResult
from awsherlock.coverage_intelligence import _COLLECTION_OPERATIONS
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.gaps import _PART_OF, _READS, _REASONS, _SETTINGS, explain_gaps
from awsherlock.models import Resource
from awsherlock.registry import SERVICE_SPECS, check_specs
from awsherlock.screen import views
from awsherlock.snapshot import Snapshot, read_snapshot

ROOT = Path(__file__).resolve().parents[1]
DEMO = read_snapshot(ROOT / "examples/demo-investigation-snapshot.json")
SECRET = "arn:aws:iam::999999999999:user/private-marker"
BUCKET = {
    "account_public_access_block": None,
    "public_access_block": None,
    "encryption": ["AES256"],
    "versioning": "Enabled",
    "logging": None,
    "policy_public": False,
}


def bucket(name, *unknown):
    return Resource(
        service="s3",
        resource_type="bucket",
        account_id="000000000000",
        region="eu-west-1",
        resource_id=name,
        resource_arn=f"arn:aws:s3:::{name}",
        data={fact: value for fact, value in BUCKET.items() if fact not in unknown},
    )


def scan(services, region="eu-west-1"):
    results = {
        name: CollectionResult(resources, [CollectionIssue(*issue) for issue in issues])
        for name, (resources, issues) in services.items()
    }
    snapshot = Snapshot(replace(DEMO.metadata, region=region), results)
    return Scan("scan-1", snapshot, evaluate_snapshot(snapshot))


def shown(scans, only=None):
    console = Console(width=100, color_system=None)
    with console.capture() as capture:
        console.print(views.coverage_view(scans, only))
    return " ".join(capture.get().split())


def test_a_denied_read_names_the_setting_the_permission_and_the_buckets():
    names = [f"bucket-{number}" for number in range(5)]
    denied = scan(
        {
            "s3": (
                [bucket(name, "logging") for name in names],
                [(name, "GetBucketLogging", "AccessDenied") for name in names],
            )
        }
    )
    (gap,) = coverage_gaps([denied])
    assert gap.not_checked == (
        "Server access logging (AWSH-S3-004): bucket-0, bucket-1, bucket-2 and 2 more",
    )
    assert gap.why == "AWS denied the request."
    assert gap.what_to_do.startswith("Allow s3:GetBucketLogging for the AWS identity that scans")
    page = shown([denied])
    assert "Not checked Server access logging (AWSH-S3-004)" in page
    assert "Allow s3:GetBucketLogging" in page and "can still have a problem" in page


def test_an_account_setting_is_named_once_with_its_own_permission():
    denied = scan(
        {
            "s3": (
                [bucket(name, "account_public_access_block") for name in ("one", "two")],
                [(None, "GetAccountPublicAccessBlock", "AccessDenied")],
            )
        }
    )
    (gap,) = coverage_gaps([denied])
    assert gap.not_checked == ("Block Public Access of the whole account",)
    assert "s3:GetAccountPublicAccessBlock" in gap.what_to_do


def test_different_reasons_stay_apart_and_absent_settings_blame_nobody():
    mixed = scan(
        {
            "s3": (
                [bucket("slow", "encryption"), bucket("old", "versioning")],
                [("slow", "GetBucketEncryption", "AWS request throttled")],
            )
        }
    )
    throttled, absent = coverage_gaps([mixed])
    assert throttled.not_checked == ("Default encryption (AWSH-S3-002): slow",)
    assert "too many" in throttled.why and "Wait a minute" in throttled.what_to_do
    assert absent.not_checked == ("Versioning (AWSH-S3-003): old",)
    assert "does not say why" in absent.why and "Allow" not in absent.what_to_do


def test_regions_with_the_same_gap_share_it():
    listing = {"ec2": ([], [(None, "describe_volumes", "AccessDenied")])}
    (gap,) = coverage_gaps([scan(listing, region) for region in ("us-east-1", "eu-west-1")])
    assert gap.regions == ("eu-west-1", "us-east-1")
    assert gap.not_checked == ("Some or all volumes",)
    assert str(gap).startswith("ec2 (eu-west-1, us-east-1): Some or all volumes. AWS denied")


def test_a_container_image_is_not_blamed_on_aws():
    function = Resource(
        service="lambda",
        resource_type="function",
        account_id="000000000000",
        region="eu-west-1",
        resource_id="image",
        resource_arn="arn:aws:lambda:eu-west-1:000000000000:function:image",
        data={"urls": [], "role_policies": [], "secret_like_names": [], "policy": []},
    )
    operation = "ManagedRuntime (images/unknown runtimes not scanned)"
    (gap,) = coverage_gaps(
        [scan({"lambda": ([function], [("image", operation, "Invalid AWS response")])})]
    )
    assert gap.not_checked == ("Whether the runtime is deprecated (AWSH-LAMBDA-003): image",)
    assert "container image" in gap.why


def test_text_from_aws_and_unknown_operations_are_never_repeated():
    entry = {
        "service": "s3",
        "status": "PARTIAL",
        "issues": [
            {"resource_id": None, "operation": f"Get {SECRET}", "message": SECRET},
            {"resource_id": None, "operation": "ListBuckets", "message": f"AccessDenied: {SECRET}"},
            {"resource_id": None, "operation": "RequiredFact", "message": SECRET},
        ],
    }
    gaps = explain_gaps([("eu-west-1", entry)])
    assert "A part of this service" in gaps[0].not_checked
    assert "private-marker" not in json.dumps([asdict(gap) for gap in gaps])


def test_incomplete_coverage_is_never_without_a_gap():
    entry = {"service": "kms", "status": "NOT_SCANNED", "issues": []}
    assert explain_gaps([("eu-west-1", entry)])
    assert not explain_gaps([("eu-west-1", {**entry, "status": "COMPLETE"})])


def test_a_long_list_is_cut_and_one_service_shows_the_rest():
    messages = ("AccessDenied", "AWS request throttled", "AWS request timed out")
    many = scan(
        {
            service: ([], [(None, operation, message) for message in messages])
            for service, operation in (
                ("ec2", "describe_volumes"),
                ("kms", "ListKeys"),
                ("lambda", "ListFunctions"),
                ("dynamodb", "ListTables"),
            )
        }
    )
    page = shown([many])
    assert page.count("What to do") == 8
    assert "4 more gaps: lambda (1), dynamodb (3). /coverage lambda shows one service." in page
    assert shown([many], "dynamodb").count("What to do") == 3


def test_the_model_gets_the_same_words():
    session = AgentSession(snapshot=DEMO)
    coverage = {tool.__name__: tool for tool in build_tools(session)}["get_coverage"]
    (gap,) = json.loads(coverage(scan_id="scan-1"))["gaps"]
    assert "Server access logging (AWSH-S3-004): example-demo-bucket" in gap["not_checked"]


def test_every_check_and_operation_has_words():
    for check in check_specs():
        fact = _PART_OF.get(check.required_fact, check.required_fact)
        assert _SETTINGS[check.service][fact]
    for spec in SERVICE_SPECS:
        for operation, read in _READS[spec.identifier].items():
            assert read.subject or read.facts, operation
            assert set(read.facts) <= _SETTINGS[spec.identifier].keys(), operation
    # Older snapshots hold further operations. They fall back to the operation's name.
    for service, operations in _COLLECTION_OPERATIONS.items():
        for operation in operations:
            issue = {"resource_id": None, "operation": operation, "message": "AccessDenied"}
            entry = {"service": service, "status": "ERROR", "issues": [issue]}
            assert explain_gaps([(None, entry)])[0].not_checked


def test_every_permission_is_one_the_documentation_names():
    documented = (ROOT / "docs/reference.md").read_text("utf-8")
    documented += (ROOT / "docs/validation-matrix.md").read_text("utf-8")
    documented += (ROOT / "docs/services.md").read_text("utf-8")
    for reads in _READS.values():
        for read in reads.values():
            assert all(action in documented for action in read.actions), read


@pytest.mark.parametrize("reason", _REASONS)
def test_reasons_are_complete_sentences(reason):
    why, what_to_do = _REASONS[reason]
    filled = what_to_do.format(service="s3", actions="s3:GetBucketLogging")
    assert why.endswith(".") and filled.endswith(".") and "{" not in filled


def test_a_denied_account_summary_names_the_root_user_and_the_action():
    entry = {
        "service": "iam",
        "status": "PARTIAL",
        "issues": [
            {"resource_id": "root", "operation": "GetAccountSummary", "message": "AccessDenied"},
            *(
                {
                    "resource_id": "root",
                    "operation": "RequiredFact",
                    "message": f"{check} requires {fact}; a related collection issue is recorded separately.",
                }
                for check, fact in (("AWSH-IAM-013", "root_keys"), ("AWSH-IAM-014", "root_mfa"))
            ),
        ],
    }
    (gap,) = explain_gaps([("eu-west-1", entry)])
    assert gap.not_checked == (
        "Access keys of the root user (AWSH-IAM-013)",
        "Second factor of the root user (AWSH-IAM-014)",
    )
    assert "Allow iam:GetAccountSummary for" in gap.what_to_do
