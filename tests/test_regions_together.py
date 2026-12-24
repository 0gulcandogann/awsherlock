"""Several regions are scanned side by side, and account-wide services only once."""

from threading import Barrier, Lock
from types import SimpleNamespace

import pytest

from awsherlock import snapshot
from awsherlock.agent.session import AgentSession
from awsherlock.aws.context import ScanContext
from awsherlock.collectors import s3
from awsherlock.collectors.common import CollectionResult
from awsherlock.models import Resource

REGIONS = ["eu-west-1", "us-east-1", "eu-central-1"]


def context(region="eu-west-1", session=None):
    return ScanContext("000000000000", "arn", "aws", None, region, session=session)


@pytest.fixture
def collected(monkeypatch):
    calls, lock = [], Lock()

    def collect(scope, service):
        with lock:
            calls.append((service, scope.region))
        region = None if service in ("iam", "s3") else scope.region
        arn = f"arn:aws:{service}:{region or ''}:000000000000:thing"
        return CollectionResult(
            [
                Resource(
                    service=service,
                    resource_type="thing",
                    account_id="000000000000",
                    region=region,
                    resource_id="thing",
                    resource_arn=arn,
                    data={},
                )
            ],
            [],
            [],
        )

    monkeypatch.setattr(snapshot, "_collect_service", collect)
    return calls


def test_each_region_gets_a_whole_snapshot_and_account_wide_services_run_once(collected):
    steps = []
    made = snapshot.capture_regions(
        [context(region) for region in REGIONS],
        ["iam", "s3", "ec2", "kms"],
        lambda *step: steps.append(step),
        max_workers=2,
    )
    assert [item.metadata.region for item in made] == REGIONS
    assert len({item.metadata.scan_id for item in made}) == 3
    for item in made:
        assert list(item.services) == ["iam", "s3", "ec2", "kms"]
        assert item.services["ec2"].resources[0].region == item.metadata.region
        assert item.services["iam"] is made[0].services["iam"]
    services = [service for service, _ in collected]
    assert services.count("iam") == services.count("s3") == 1
    assert services.count("ec2") == services.count("kms") == 3
    counts = [completed for _, completed, _ in steps]
    assert counts == sorted(counts) and counts[-1] == 8 and {total for *_, total in steps} == {8}


@pytest.mark.parametrize("services", [["iam"], ["ec2"]])
def test_only_account_wide_or_only_regional_services(collected, services):
    made = snapshot.capture_regions([context(region) for region in REGIONS], services)
    assert [item.metadata.region for item in made] == REGIONS
    assert len(collected) == (1 if services == ["iam"] else 3)


def test_regions_really_run_side_by_side(monkeypatch):
    together = Barrier(3, timeout=5)  # Breaks unless three regions are inside at once.

    def collect(scope, service):
        together.wait()
        return CollectionResult([], [], [])

    monkeypatch.setattr(snapshot, "_collect_service", collect)
    assert len(snapshot.capture_regions([context(region) for region in REGIONS], ["ec2"])) == 3


def test_one_failing_region_stops_the_scan(monkeypatch):
    def collect(scope, service):
        if scope.region == "us-east-1":
            raise RuntimeError("broken")
        return CollectionResult([], [], [])

    monkeypatch.setattr(snapshot, "_collect_service", collect)
    with pytest.raises(RuntimeError, match="broken"):
        snapshot.capture_regions([context(region) for region in REGIONS], ["ec2"])


def test_agent_scans_several_regions_in_one_step(monkeypatch):
    collected = []

    def collect(scope, service):
        collected.append(service)
        return CollectionResult([], [], [])

    monkeypatch.setattr(snapshot, "_collect_service", collect)
    session = AgentSession(connect=lambda: context(), regions=REGIONS)
    session.begin_question()
    scans = session.run_scan(["iam", "ec2"])
    assert [scan.snapshot.metadata.region for scan in scans] == REGIONS
    assert [scan.scan_id for scan in scans] == ["scan-1", "scan-2", "scan-3"]
    before = len(collected)
    session.run_scan(["iam", "ec2"], ["us-east-1"])  # Already known, so nothing is read again.
    assert len(collected) == before


def test_buckets_are_read_side_by_side_and_stay_in_order(monkeypatch):
    names = [f"bucket-{number:02}" for number in range(20)]
    together = Barrier(4, timeout=5)

    def location(Bucket, ExpectedBucketOwner):
        together.wait()
        return {"LocationConstraint": None if Bucket != "bucket-07" else 7}

    client = SimpleNamespace(
        get_paginator=lambda name: SimpleNamespace(
            paginate=lambda **options: [
                {"Buckets": [{"Name": name} for name in names[:10]]},
                {"Buckets": [{"Name": name} for name in names[9:]]},
            ]
        ),
        get_bucket_location=location,
    )
    monkeypatch.setattr(ScanContext, "client", lambda self, name, **options: client)
    monkeypatch.setattr(s3, "_account_facts", lambda *rest: {"account_public_access_block": None})
    monkeypatch.setattr(s3, "_bucket_facts", lambda *rest: {"versioning": "Enabled"})
    found = s3.collect_s3(context())
    assert [item.resource_id for item in found.resources] == [n for n in names if n != "bucket-07"]
    assert [issue.resource_id for issue in found.issues] == ["bucket-07"]
    assert found.resources[0].data == {"account_public_access_block": None, "versioning": "Enabled"}
