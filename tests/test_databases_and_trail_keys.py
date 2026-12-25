"""RDS instances and clusters: encryption, upgrades and zones. And the KMS key of a trail."""

from botocore.exceptions import ClientError
import pytest

from awsherlock.collectors.cloudtrail import collect_cloudtrail
from awsherlock.compliance import Status, benchmark
from awsherlock.costs import COSTS
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.fixes import fix_for
from awsherlock.snapshot import capture_snapshot, snapshot_from_dict
from test_rds import ACCOUNT, REGION, InstanceClient, Paginator, collect, instance, report_for


def cluster(name, *, engine="aurora-postgresql", encrypted=True, zones=True, **more):
    return {
        "DBClusterIdentifier": name,
        "DBClusterArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:{name}",
        "Engine": engine,
        "StorageEncrypted": encrypted,
        "MultiAZ": zones,
        **more,
    }


class Client(InstanceClient):
    def __init__(self, instances=(), clusters=(), *, no_clusters=False):
        super().__init__([{"DBInstances": list(instances)}])
        self.clusters, self.no_clusters = clusters, no_clusters

    def get_paginator(self, operation):
        if operation == "describe_db_clusters":
            if self.no_clusters:
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeDBClusters")
            return Paginator([{"DBClusters": [one]} for one in self.clusters], snapshot=False)
        return super().get_paginator(operation)


def judged(*args, **kwargs):
    report, snapshot = report_for(collect(Client(*args, **kwargs)))
    named = {(f.id[-3:], f.resource_id) for f in report.findings if f.id != "AWSH-RDS-001"}
    return named, report, snapshot


def state(number, *reports):
    return next(r for r in benchmark(list(reports)) if r.requirement.number == number)


def test_instances_with_their_own_storage():
    weak = instance("weak", True) | {"AutoMinorVersionUpgrade": False, "MultiAZ": False}
    named, report, _ = judged([weak, instance("good", True)])
    assert named == {("004", "db-instance:weak"), ("005", "db-instance:weak")}
    assert report.coverage[0]["status"] == "COMPLETE"
    assert [state(number, report).status for number in ("2.2.1", "2.2.2", "2.2.3", "2.2.4")] == [
        Status.PASS,
        Status.FAIL,
        Status.PASS,
        Status.FAIL,
    ]


def test_aurora_is_judged_where_its_settings_are():
    # A member repeats the storage of its cluster, and never has a standby of its own.
    member = instance("writer", False, engine="aurora-mysql", cluster="shop", public=True)
    member |= {"MultiAZ": False, "AutoMinorVersionUpgrade": False}
    named, report, _ = judged([member], [cluster("shop", encrypted=False, zones=False)])
    assert named == {
        ("002", "db-cluster:shop"),
        ("003", "db-cluster-member:writer"),
        ("004", "db-cluster-member:writer"),
        ("005", "db-cluster:shop"),
    }
    assert report.coverage[0]["status"] == "COMPLETE"


@pytest.mark.parametrize("kind", ["none", "sse-kms", "sse-rds", None])
def test_a_key_that_aws_owns_is_encryption_too(kind):
    more = {} if kind is None else {"StorageEncryptionType": kind}
    flag = kind == "sse-kms"  # For sse-rds AWS says false, although the data is encrypted.
    named, _, _ = judged([instance("one", flag) | more], [cluster("two", encrypted=flag, **more)])
    missing = {("002", "db-instance:one"), ("002", "db-cluster:two")}
    assert named == (set() if kind in {"sse-kms", "sse-rds"} else missing)


def test_other_services_and_rds_custom_are_not_judged_for_what_they_lack():
    custom = instance("custom", True, engine="custom-oracle-ee")
    del custom["MultiAZ"]
    custom["AutoMinorVersionUpgrade"] = False
    others = [instance("graph", False, engine="neptune"), instance("doc", False, engine="docdb")]
    clusters = [cluster("graph", engine="neptune", encrypted=False), cluster("d", engine="docdb")]
    named, report, _ = judged([custom, *others], clusters)
    assert named == set() and report.coverage[0]["status"] == "COMPLETE"


@pytest.mark.parametrize(
    "broken",
    [
        cluster("x", encrypted="yes"),
        cluster("x", zones=None),
        cluster("x", engine="future-engine"),
        cluster("x") | {"DBClusterArn": "arn:aws:rds:eu-west-1:999999999999:cluster:x"},
        "x",
    ],
)
def test_what_cannot_be_understood_never_passes(broken):
    _, report, _ = judged([], [broken])
    assert report.coverage[0]["status"] == "PARTIAL"
    assert state("2.2.1", report).status is Status.UNKNOWN


def test_without_the_permission_for_clusters_nothing_passes():
    named, report, snapshot = judged([instance("a", False)], no_clusters=True)
    assert named == {("002", "db-instance:a")}
    assert report.coverage[0]["status"] == "PARTIAL"
    assert state("2.2.1", report).status is Status.FAIL
    assert state("2.2.4", report).status is Status.UNKNOWN
    again = evaluate_snapshot(snapshot_from_dict(snapshot.to_dict()))
    assert "DescribeDBClusters" not in again.judged and "DescribeDBInstances" in again.judged


@pytest.mark.parametrize("instances", [[], [instance("a", True)]])
def test_a_scan_from_before_stays_complete_and_does_not_answer(instances):
    _, _, snapshot = judged(instances)
    old = snapshot.to_dict()
    old["services"]["rds"]["completed_operations"] = ["DescribeDBInstances"]
    for resource in old["services"]["rds"]["resources"]:
        for fact in ("zones", "minor_upgrades"):
            resource["data"].pop(fact, None)
    report = evaluate_snapshot(snapshot_from_dict(old))
    assert report.coverage[0]["status"] == "COMPLETE"
    for number in ("2.2.1", "2.2.2", "2.2.3", "2.2.4"):
        result = state(number, report)
        assert result.status is Status.UNKNOWN and "older" in result.why


@pytest.mark.parametrize("operations", [[], ["DescribeDBClusters", "DescribeDBInstances"], ["X"]])
def test_marks_of_a_list_are_only_what_a_scan_writes(operations):
    _, _, snapshot = judged()
    data = snapshot.to_dict()
    data["services"]["rds"]["completed_operations"] = operations
    with pytest.raises(ValueError):
        snapshot_from_dict(data)


def test_fixes_fit_the_kind_of_database():
    weak = instance("one", True) | {"AutoMinorVersionUpgrade": False, "MultiAZ": False}
    member = instance("writer", True, cluster="shop") | {"AutoMinorVersionUpgrade": False}
    _, report, _ = judged([weak, member], [cluster("shop", encrypted=False, zones=False)])
    fixes = {(f.id[-3:], f.resource_id): fix_for(f) for f in report.findings}
    upgrade = fixes["004", "db-instance:one"]
    assert upgrade.change[0].params == {
        "DBInstanceIdentifier": "one",
        "AutoMinorVersionUpgrade": True,
    }
    assert upgrade.undo[0].params["AutoMinorVersionUpgrade"] is False
    assert fixes["005", "db-instance:one"].change[0].params["MultiAZ"] is True
    for key in (
        ("004", "db-cluster-member:writer"),
        ("005", "db-cluster:shop"),
        ("002", "db-cluster:shop"),
    ):
        assert fixes[key].steps and not fixes[key].change
    assert fixes["002", "db-cluster:shop"].check[0].operation == "DescribeDBClusters"
    assert fixes["002", "db-cluster:shop"].check[0].params == {"DBClusterIdentifier": "shop"}
    assert "$27 a month" in str(COSTS["AWSH-RDS-005"])


@pytest.mark.parametrize(
    "key,expected", [(None, True), ("arn:aws:kms:eu-west-1:1:key/a", False), ("", None), (7, None)]
)
def test_key_of_a_trail(audit_context, key, expected):
    trail = audit_context.client("cloudtrail").describe_trails()["trailList"][0]
    trail.pop("KmsKeyId", None)
    if key is not None:
        trail["KmsKeyId"] = key
    resource = collect_cloudtrail(audit_context).resources[0]
    snapshot = capture_snapshot(audit_context, ["cloudtrail"])
    report = evaluate_snapshot(snapshot)
    assert resource.data.get("kms_encrypted") is (None if expected is None else not expected)
    assert any(f.id == "AWSH-CT-005" for f in report.findings) is bool(expected)
    if expected is None:
        assert report.coverage[0]["status"] == "PARTIAL"
        assert state("3.5", report).status is not Status.PASS
        return
    assert state("3.5", report).status is (Status.FAIL if expected else Status.PASS)
    assert "arn:aws:kms" not in str(snapshot.to_dict())  # Only whether there is one.

    old = snapshot.to_dict()
    for entry in old["services"]["cloudtrail"]["resources"]:
        entry["data"].pop("kms_encrypted", None)
    before = evaluate_snapshot(snapshot_from_dict(old))
    assert before.coverage[0]["status"] == report.coverage[0]["status"]
    assert "older" in state("3.5", before).why
