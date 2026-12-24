"""A service with public addresses and the broad role of its tasks belong together."""

import json

import pytest

from awsherlock.collectors.common import CollectionResult
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.investigation import build_evidence_pack
from awsherlock.investigation_engine import build_investigations
from awsherlock.lead_delta import compare_lead_delta
from awsherlock.leads import investigation_leads
from awsherlock.snapshot import Snapshot, snapshot_from_dict
from test_account_and_platform_services import ACCOUNT, ADMIN, DENIED, REGION, Session, scan
from test_codebuild_codepipeline import Client, pipeline, project
from test_codebuild_codepipeline import scan as scan_pipelines
from test_leads_v2 import role

PATTERN = "PUBLIC-ECS-SERVICE-BROAD-ROLE"
BASE = f"arn:aws:ecs:{REGION}:{ACCOUNT}"
TASK = f"{BASE}:task-definition/web:7"


def session(
    *, public=True, policies=(ADMIN,), definition=TASK, task_role="web", names=None, old_arns=False
):
    """One service in each cluster of `names`."""
    names = names or {"main": ["shop"]}
    kept = {"containerDefinitions": [{"name": "app"}]}
    if task_role:
        kept["taskRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/{task_role}"

    def listed(cluster):
        place = cluster.rsplit("/", 1)[-1]
        prefix = f"{BASE}:service/" if old_arns else f"{BASE}:service/{place}/"
        return {"serviceArns": [prefix + name for name in names[place]]}

    def described(cluster, services):
        return {
            "services": [
                {
                    "serviceName": arn.rsplit("/", 1)[-1],
                    "serviceArn": arn,
                    "taskDefinition": definition,
                    "networkConfiguration": {
                        "awsvpcConfiguration": {
                            "assignPublicIp": "ENABLED" if public else "DISABLED"
                        }
                    },
                }
                for arn in services
            ]
        }

    attached = (
        policies
        if isinstance(policies, Exception)
        else {"AttachedPolicies": [{"PolicyArn": arn} for arn in policies]}
    )
    return Session(
        ecs={
            "list_clusters": {"clusterArns": [f"{BASE}:cluster/{name}" for name in names]},
            "list_services": listed,
            "describe_services": described,
            "describe_task_definition": {"taskDefinition": kept},
        },
        iam={"list_attached_role_policies": attached},
    )


def leads(snapshot):
    return [
        lead for lead in investigation_leads(snapshot)["leads"] if lead["pattern_id"] == PATTERN
    ]


def with_role(snapshot, **changes):
    """The same scan with the role of the tasks, as a scan of IAM would have it."""
    iam = CollectionResult(resources=[role("web", **changes)])
    return Snapshot(snapshot.metadata, {**snapshot.services, "iam": iam}, snapshot.relationships, 2)


def test_public_service_with_a_broad_role_is_one_lead():
    snapshot, report = scan(session(), "ecs")
    assert {
        (edge.source.resource_id, edge.relationship_type.value, edge.target.resource_id)
        for edge in snapshot.relationships
    } == {("main/shop", "USES", "web:7"), ("main/shop", "RUNS_AS", "web")}
    (lead,) = leads(snapshot)
    assert lead["priority"] == "HIGH"
    assert [item["resource_id"] for item in lead["subjects"]] == ["main/shop"]
    assert {item["resource_id"] for item in lead["related_resources"]} == {"web", "web:7"}
    assert {item["check_id"] for item in lead["findings"]} == {"AWSH-ECS-003", "AWSH-ECS-004"}
    saved = snapshot_from_dict(json.loads(json.dumps(snapshot.to_dict())))
    assert leads(saved) == [lead]


def test_the_lead_becomes_an_investigation_and_an_evidence_pack():
    snapshot, report = scan(session(), "ecs")
    (item,) = build_investigations(snapshot, report=report).investigations
    assert (item.pattern_id, item.priority, item.priority_status) == (
        PATTERN,
        "HIGH",
        "PROVISIONAL",
    )
    assert item.priority_score == 5
    assert "PROVENANCE_FIELD_UNAVAILABLE" not in {gap.code for gap in item.coverage_gaps}
    pack = build_evidence_pack(snapshot, item.lead_id)
    evidence = {entry["check_id"]: entry["evidence"] for entry in pack["findings"]}
    assert evidence == {
        "AWSH-ECS-003": {"public_ip": {"assign_public_ip": True}},
        "AWSH-ECS-004": {"role_policies": [ADMIN]},
    }
    operations = {
        entry["operation"] for edge in pack["relationships"] for entry in edge["evidence"]
    }
    assert operations == {"DescribeServices", "DescribeTaskDefinition"}


def test_a_failed_read_next_to_the_lead_keeps_its_name():
    snapshot, _ = scan(session(policies=()), "ecs")
    denied, _ = scan(session(policies=DENIED), "ecs")
    snapshot.services["ecs"].issues.extend(denied.services["ecs"].issues)
    snapshot = with_role(snapshot)
    (lead,) = leads(snapshot)
    (issue,) = [
        issue
        for row in build_evidence_pack(snapshot, lead["lead_id"])["coverage"]
        for issue in row["issues"]
        if row["service"] == "ecs"
    ]
    assert (issue["operation"], issue["resource_id"]) == ("ListAttachedRolePolicies", "web:7")


@pytest.mark.parametrize(
    "changes",
    [
        {"public": False},
        {"policies": ()},
        {"task_role": None},
        {"task_role": None, "policies": DENIED},
        {"policies": DENIED},
    ],
)
def test_one_half_alone_is_no_lead(changes):
    snapshot, _ = scan(session(**changes), "ecs")
    assert leads(snapshot) == []


@pytest.mark.parametrize("check", ["AWSH-IAM-001", "AWSH-IAM-002", "AWSH-IAM-003"])
def test_a_policy_only_the_iam_scan_sees_counts_too(check):
    snapshot, _ = scan(session(policies=()), "ecs")
    snapshot = with_role(snapshot, broad_check=check)
    (lead,) = leads(snapshot)
    assert {item["check_id"] for item in lead["findings"]} == {"AWSH-ECS-003", check}
    assert build_evidence_pack(snapshot, lead["lead_id"])["findings"]


def test_a_broad_role_with_another_name_does_not_count():
    snapshot, _ = scan(session(policies=()), "ecs")
    iam = CollectionResult(resources=[role("other")])
    snapshot = Snapshot(
        snapshot.metadata, {**snapshot.services, "iam": iam}, snapshot.relationships, 2
    )
    assert leads(snapshot) == []


def test_services_that_share_a_task_definition_each_get_a_lead():
    snapshot, _ = scan(session(names={"main": ["shop", "admin"], "test": ["shop"]}), "ecs")
    assert sorted(lead["subjects"][0]["resource_id"] for lead in leads(snapshot)) == [
        "main/admin",
        "main/shop",
        "test/shop",
    ]


def test_the_short_arns_from_before_2018():
    snapshot, _ = scan(session(old_arns=True), "ecs")
    (item,) = build_investigations(snapshot).investigations
    assert item.priority_status == "PROVISIONAL"
    # They leave the cluster out, so two services can have the same one. Then nothing is linked.
    snapshot, report = scan(session(old_arns=True, names={"a": ["shop"], "b": ["shop"]}), "ecs")
    assert snapshot.relationships == () and leads(snapshot) == []
    assert [finding.id for finding in report.findings].count("AWSH-ECS-003") == 2


def test_a_shared_short_arn_counts_even_without_a_task_definition():
    fake = session(old_arns=True, names={"a": ["shop"], "b": ["shop"]})
    described = fake.services["ecs"].answers["describe_services"]

    def with_task_sets(cluster, services):
        answer = described(cluster, services)
        if cluster.endswith("/b"):
            del answer["services"][0]["taskDefinition"]
        return answer

    fake.services["ecs"].answers["describe_services"] = with_task_sets
    snapshot, _ = scan(fake, "ecs")
    assert snapshot.relationships == () and leads(snapshot) == []


def test_what_changed_between_two_scans():
    before, _ = scan(session(), "ecs")

    def state(after):
        delta = compare_lead_delta(
            before, after, evaluate_snapshot(before), evaluate_snapshot(after)
        )
        (row,) = [row for row in delta["changes"] if row["pattern_id"] == PATTERN]
        return row["state"]

    assert state(scan(session(), "ecs")[0]) == "STILL_OBSERVED"
    assert state(scan(session(public=False), "ecs")[0]) == "NO_LONGER_OBSERVED"
    # The role may still be broad through a policy that this scan does not read.
    assert state(scan(session(policies=()), "ecs")[0]) == "UNKNOWN"


def test_the_pipeline_lead_can_be_exported():
    snapshot, report = scan_pipelines(Client([project()], [pipeline()]))
    (lead,) = investigation_leads(snapshot, report=report)["leads"]
    pack = build_evidence_pack(snapshot, lead["lead_id"])
    assert {entry["check_id"] for entry in pack["findings"]} == {"AWSH-CB-001", "AWSH-CB-004"}
    assert "PROVENANCE_FIELD_UNAVAILABLE" not in pack["limitations"]


@pytest.mark.parametrize("workload", ["pipeline", "service"])
def test_an_unowned_role_of_a_pipeline_or_service_is_not_blocked(workload):
    if workload == "service":
        snapshot, _ = scan(session(public=False, policies=()), "ecs")
        name = "web"
    else:
        snapshot, _ = scan_pipelines(Client([], [pipeline()]), ["codepipeline"])
        name = "pipeline"
    iam = CollectionResult(resources=[role(name, unowned=True)])
    snapshot = Snapshot(
        snapshot.metadata, {**snapshot.services, "iam": iam}, snapshot.relationships, 2
    )
    items = build_investigations(snapshot).investigations
    (item,) = [item for item in items if item.pattern_id == "UNOWNED-BROAD-IAM-WORKLOAD-ROLE"]
    assert item.priority_status == "PROVISIONAL"
