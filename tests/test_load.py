"""Load growth and scaling: collection with fake AWS clients, rules, files and output."""

from collections import Counter
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
from types import SimpleNamespace

from botocore.exceptions import ClientError
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from awsherlock.agent import exchange
from awsherlock.agent.citations import check_citations
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.aws.context import ScanContext
from awsherlock.catalog import describe_check
from awsherlock.cli import app
from awsherlock.load.collect import measure
from awsherlock.load.models import (
    DAYS,
    LoadError,
    LoadIssue,
    Measurement,
    Subject,
    measurements_to_json,
    read_measurements,
)
from awsherlock.load.rules import CHECKS, evaluate, report_to_dict, sparkline, trends
from awsherlock.snapshot import read_snapshot

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DEMO, SNAPSHOT = EXAMPLES / "demo-load.json", EXAMPLES / "demo-investigation-snapshot.json"
NOW = datetime(2026, 12, 23, 10, 30, tzinfo=UTC)
ACCOUNT, REGION = "000000000000", "eu-west-1"


def denied(operation):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "secret detail"}}, operation)


class Fake:
    """Answers every client; `values` maps a metric to its value on each of the 14 days."""

    def __init__(self, functions=1):
        self.events = Mock()  # Where a real session takes handlers.
        self.values = {}
        self.calls = []
        self.fail = {}
        self.pages = {
            "list_functions": {
                "Functions": [
                    {
                        "FunctionName": f"job-{n}",
                        "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:job-{n}",
                        "Timeout": 10,
                    }
                    for n in range(functions)
                ]
            },
            "list_tables": {"TableNames": ["orders"]},
            "describe_scalable_targets": {
                "ScalableTargets": [
                    {
                        "ResourceId": "table/orders",
                        "ScalableDimension": "dynamodb:table:ReadCapacityUnits",
                        "MaxCapacity": 400,
                    }
                ]
            },
            "describe_db_instances": {
                "DBInstances": [
                    {
                        "DBInstanceIdentifier": name,
                        "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:{name}",
                        "Engine": engine,
                        "AllocatedStorage": 100,
                    }
                    for name, engine in (("a", "postgres"), ("b", "aurora-mysql"), ("c", "docdb"))
                ]
            },
            "describe_auto_scaling_groups": {
                "AutoScalingGroups": [
                    {
                        "AutoScalingGroupName": "web",
                        "AutoScalingGroupARN": "arn:web",
                        "MinSize": 1,
                        "MaxSize": 4,
                        "DesiredCapacity": 2,
                    }
                ]
            },
            "describe_policies": {"ScalingPolicies": [{"AutoScalingGroupName": "web"}]},
            "list_projects": {"projects": ["deploy"]},
        }

    def client(self, service, **options):
        assert options["region_name"] == REGION
        return self

    def check(self, operation):
        self.calls.append(operation)
        if operation in self.fail:
            raise self.fail[operation]

    def get_paginator(self, operation):
        def paginate(**arguments):
            self.check(operation)
            return [self.pages[operation]]

        return SimpleNamespace(paginate=paginate)

    def get_account_settings(self):
        self.check("get_account_settings")
        return {"AccountLimit": {"ConcurrentExecutions": 1000}}

    def get_function_concurrency(self, FunctionName):
        self.check("get_function_concurrency")
        return {"ReservedConcurrentExecutions": 50}

    def describe_table(self, TableName):
        self.check("describe_table")
        return {
            "Table": {
                "TableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TableName}",
                "ProvisionedThroughput": {"ReadCapacityUnits": 100, "WriteCapacityUnits": 50},
            }
        }

    def get_metric_statistics(self, **arguments):
        self.check("get_metric_statistics")
        assert DAYS * 86400 / arguments["Period"] <= 1440
        assert arguments["EndTime"] - arguments["StartTime"] == timedelta(days=DAYS)
        statistic = arguments["Statistics"][0]
        days = self.values.get(arguments["MetricName"], [])
        points = [
            {
                "Timestamp": arguments["StartTime"] + timedelta(days=day, hours=hour),
                statistic: value,
            }
            for day, value in enumerate(days)
            for hour in (3, 1)
        ]
        return {"Datapoints": points[::-1]}  # CloudWatch does not sort its answer.


def run(fake, **options):
    context = ScanContext(ACCOUNT, "arn:aws:iam::0:user/x", "aws", None, REGION, fake)
    return measure(context, now=NOW, **options)


def by_name(measurement):
    return {(subject.service, subject.name): subject for subject in measurement.subjects}


def test_every_service_is_measured_by_day():
    fake = Fake()
    fake.values = {
        "Invocations": list(range(14)),
        "ConcurrentExecutions": [5] * 14,
        "ConsumedReadCapacityUnits": [90_000] * 14,
        "FreeStorageSpace": [40 * 2**30] * 14,
    }
    result = run(fake)
    found = by_name(result)
    assert result.issues == [] and result.requests == fake.calls.count("get_metric_statistics")
    function = found["lambda", "job-0"]
    assert function.series["invocations"] == [2 * day for day in range(14)]
    assert function.series["duration_ms"] == [None] * 14
    assert function.settings == {"timeout_seconds": 10, "reserved": 50}
    assert found["lambda", "all functions"].settings == {"concurrency_limit": 1000}
    table = found["dynamodb", "orders"]
    assert table.series["read_units"] == [100.0] * 14
    assert table.settings["read_max"] == 400 and table.settings["write_max"] is None
    assert "storage_gib" in found["rds", "a"].settings
    assert found["rds", "b"].settings == {} and ("rds", "c") not in found
    assert found["autoscaling", "web"].settings["policies"] == 1
    assert found["codebuild", "deploy"].arn.endswith(":project/deploy")


def test_only_free_read_operations_are_used():
    fake = Fake()
    run(fake)
    assert all(name.startswith(("get_", "list_", "describe_")) for name in fake.calls)
    source = Path(measure.__code__.co_filename).read_text(encoding="utf-8")
    assert "get_metric_data" not in source  # Always charged.


def test_missing_cloudwatch_permission_is_one_clear_gap():
    fake = Fake(functions=20)
    fake.fail["get_metric_statistics"] = denied("GetMetricStatistics")
    result = run(fake)
    messages = [issue.describe() for issue in result.issues]
    assert len(messages) == 1 and "SecurityAudit does not include it" in messages[0]
    assert "secret detail" not in messages[0]
    assert result.incomplete and evaluate(result) == []


def test_other_failures_stay_visible_and_do_not_stop_the_rest():
    fake = Fake()
    fake.fail = {
        "list_tables": denied("ListTables"),
        "get_function_concurrency": denied("GetFunctionConcurrency"),
        "describe_policies": denied("DescribePolicies"),
    }
    result = run(fake)
    text = " ".join(result.gaps())
    assert "Listing tables: AccessDenied" in text and "GetFunctionConcurrency" in text
    assert by_name(result)["autoscaling", "web"].settings["policies"] is None
    assert ("codebuild", "deploy") in by_name(result)


@pytest.mark.parametrize("bad", ["many", -1, float("nan"), True])
def test_invalid_metric_values_are_a_gap(bad):
    fake = Fake()
    fake.values["Invocations"] = [bad] * 14
    result = run(fake)
    assert "Invalid AWS response" in " ".join(result.gaps())
    assert "invocations" not in by_name(result)["lambda", "job-0"].series


def test_large_accounts_are_bounded_and_say_so():
    result = run(Fake(functions=7), limit=3)
    assert Counter(subject.kind for subject in result.subjects)["function"] == 3
    assert "Measured 3 of 7 functions" in " ".join(result.gaps())


def rule_ids(subject):
    measurement = Measurement(ACCOUNT, REGION, "now", subjects=[subject])
    return {
        finding.check.identifier[-1]: (finding.severity.value, finding.detail)
        for finding in evaluate(measurement)
    }


def line(start, end):
    return [start + (end - start) * day / 13 for day in range(14)]


def function(settings=None, **series):
    return Subject("lambda", "function", "f", "arn:f", settings or {}, series)


def test_refused_requests():
    quiet = [0.0] * 13
    assert rule_ids(function(throttles=[9.0] + quiet)) == {}  # Older than a week.
    calls = [1000.0] * 14
    assert rule_ids(function(throttles=quiet + [5.0], invocations=calls))["1"][0] == "MEDIUM"
    assert rule_ids(function(throttles=quiet + [900.0], invocations=calls))["1"][0] == "HIGH"
    off = function({"reserved": 0}, throttles=quiet + [900.0])
    assert "1" not in rule_ids(off)  # Zero reserved concurrency is a switch.


def test_closeness_to_a_limit():
    settings = {"reserved": 100}
    assert rule_ids(function(settings, concurrency=[70.0] * 14)) == {}
    assert rule_ids(function(settings, concurrency=[80.0] * 14))["2"][0] == "MEDIUM"
    severity, detail = rule_ids(function(settings, concurrency=[96.0] * 14))["2"]
    assert severity == "HIGH" and "96% of the 100 limit" in detail
    database = Subject("rds", "instance", "db", "arn:db", {}, {"cpu": [99.0] * 14})
    assert rule_ids(database)["2"][0] == "MEDIUM"


def test_forecast_needs_a_clear_trend():
    settings = {"concurrency_limit": 1000}
    severity, detail = rule_ids(function(settings, concurrency=line(200, 700)))["3"]
    assert severity == "MEDIUM" and "about 8 days away (estimate)" in detail
    noisy = [100.0, 700.0] * 7
    assert "3" not in rule_ids(function(settings, concurrency=noisy))
    assert "3" not in rule_ids(function(settings, concurrency=line(700, 200)))
    short = [None] * 6 + line(200, 700)[6:]
    assert "3" not in rule_ids(function(settings, concurrency=short))


def table(**settings):
    base = {
        "provisioned": True,
        "scaling_known": True,
        "read_capacity": 100,
        "read_max": None,
        "write_capacity": 100,
        "write_max": 500,
    }
    return Subject("dynamodb", "table", "t", "arn:t", base | settings, {"read_units": [60.0] * 14})


def test_busy_resources_that_cannot_scale():
    assert rule_ids(table())["4"][1] == "Provisioned read capacity has no automatic scaling"
    assert "4" not in rule_ids(table(read_max=400))
    assert "4" not in rule_ids(table(scaling_known=False))  # Unknown is not "off".
    assert "4" not in rule_ids(table(provisioned=False))

    def group(cpu=60.0, **settings):
        base = {"min": 1, "max": 4, "desired": 2, "policies": 1}
        return Subject("autoscaling", "group", "g", None, base | settings, {"cpu": [cpu] * 14})

    assert rule_ids(group()) == {}
    assert "no scaling policy" in rule_ids(group(policies=0))["4"][1]
    assert "4" not in rule_ids(group(policies=None))
    assert "fixed at 2" in rule_ids(group(min=2, max=2))["4"][1]
    assert rule_ids(group(cpu=5.0, min=2, max=2)) == {}
    assert "maximum of 4" in rule_ids(group(desired=4))["2"][1]


def test_growth_needs_volume_and_two_full_weeks():
    week = [100.0] * 7
    assert "grew 100%" in rule_ids(function(invocations=week + [200.0] * 7))["5"][1]
    assert rule_ids(function(invocations=[1.0] * 7 + [9.0] * 7)) == {}
    assert rule_ids(function(invocations=[0.0] * 7 + [900.0] * 7)) == {}
    assert rule_ids(function(invocations=week + [140.0] * 7)) == {}


def test_timeout_queue_and_storage():
    slow = function({"timeout_seconds": 10}, duration_ms=[9500.0] * 14)
    assert "9.5 s of a 10 s timeout" in rule_ids(slow)["6"][1]
    project = Subject("codebuild", "project", "p", "arn:p", {}, {"queued_seconds": [90.0] * 14})
    assert rule_ids(project)["7"][0] == "LOW"
    database = Subject(
        "rds",
        "instance",
        "db",
        "arn:db",
        {"storage_gib": 100, "storage_max_gib": None},
        {"free_storage_bytes": [30.0 * 2**30] * 14},
    )
    assert trends(database)["storage_gib"].used == pytest.approx(0.7)
    assert rule_ids(database)["4"][1] == "Storage autoscaling is off"
    database.settings["storage_max_gib"] = 1000
    assert rule_ids(database) == {}


def test_demo_joins_load_with_security_and_uses_every_check():
    session = AgentSession(snapshot=read_snapshot(SNAPSHOT))
    document = report_to_dict(read_measurements(DEMO), session.scans.values())
    first = document["findings"][0]
    assert first["resource"] == "example-webhook-handler"
    assert {"AWSH-LAMBDA-001", "AWSH-LAMBDA-002"} <= {
        link["check_id"] for link in first["security_findings"]
    }
    seen = {finding["check_id"] for finding in document["findings"]}
    assert seen == {check.identifier for check in CHECKS} - {"AWSH-LOAD-006"}
    assert all(
        not row["security_findings"] for row in document["findings"] if row["service"] == "rds"
    )


def test_saved_measurements_read_back_exactly(tmp_path):
    result = run(Fake())
    path = tmp_path / "load.json"
    path.write_text(measurements_to_json([result]), encoding="utf-8")
    assert read_measurements(path) == [result]


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(kind="other"),
        lambda d: d["measurements"][0].update(requests="1"),
        lambda d: d["measurements"][0]["subjects"][0]["series"].update(concurrency=[1]),
        lambda d: d["measurements"][0]["subjects"][0]["series"].update(concurrency=["1"] * 14),
        lambda d: d["measurements"][0]["subjects"][0].pop("name"),
        lambda d: d.update(measurements={}),
        lambda d: d.update(measurements=[None]),
    ],
)
def test_changed_files_are_refused_or_empty(tmp_path, change):
    document = json.loads(DEMO.read_text(encoding="utf-8"))
    change(document)
    path = tmp_path / "load.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    if document["measurements"] == {}:
        assert read_measurements(path) == []
        return
    with pytest.raises(LoadError, match="not a load file"):
        read_measurements(path)


def test_sparkline_shows_shape_and_missing_days():
    assert sparkline([0, 5, None, 10]) == "▁▄·▇"
    assert sparkline([0, 0]) == "▁▁"


def live(monkeypatch, fake, **options):
    context = ScanContext(ACCOUNT, "arn:aws:iam::0:user/x", "aws", None, REGION, fake)
    return AgentSession(connect=lambda: context, regions=[REGION], **options)


def test_the_agent_can_measure_within_its_limits(monkeypatch):
    fake = Fake()
    fake.values["ConcurrentExecutions"] = [49] * 14
    session = live(monkeypatch, fake, max_scans=1)
    tool = {item.__name__: item for item in build_tools(session)}["measure_load"]
    document = json.loads(tool())
    assert document["total"] == 1 and document["findings"][0]["check_id"] == "AWSH-LOAD-002"
    count = len(fake.calls)
    tool()
    assert len(fake.calls) == count  # Measured once per session.
    with pytest.raises(AgentError, match="limit"):
        tool(refresh=True)
    with pytest.raises(AgentError, match="not allowed"):
        tool(["us-east-1"])
    citations = check_citations("[AWSH-LOAD-002] and [AWSH-LOAD-007]", session)
    assert citations.unbacked == ("AWSH-LOAD-007",)


def test_measurements_and_gaps_cross_to_another_program(tmp_path):
    session = AgentSession(snapshot=read_snapshot(SNAPSHOT))
    names = [tool.__name__ for tool in build_tools(session)]
    assert "measure_load" not in names
    session.loads = {
        REGION: Measurement(ACCOUNT, REGION, "now", issues=[LoadIssue("rds", "AccessDenied")])
    }
    session.measure_load()
    exchange.save(session, tmp_path)
    other = AgentSession()
    exchange.load(other, tmp_path)
    assert other.loads == session.loads
    assert "load, eu-west-1: rds: AccessDenied" in other.gaps()
    session.begin_question()
    assert not any(gap.startswith("load") for gap in session.gaps())


def command(*arguments):
    return CliRunner().invoke(app, ["load", *map(str, arguments)])


def test_command_reads_a_file_joins_a_snapshot_and_fails_on_request(tmp_path):
    result = command("--from", DEMO, "--snapshot", SNAPSHOT)
    text = " ".join(result.output.split())
    assert result.exit_code == 0 and "Peak load is close to the limit" in text
    assert "Also HIGH: Lambda URL does not require IAM authentication" in text
    assert "Not evaluated: causes and cost" in text
    assert command("--from", DEMO, "--fail-on", "high").exit_code == 3
    document = json.loads(command("--from", DEMO, "--output", "json").stdout)
    assert document["kind"] == "load-report" and document["scopes"][0]["cloudwatch_requests"] == 17


def test_command_measures_saves_and_never_overwrites(tmp_path, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(
        "awsherlock.agent.command.create_scan_context",
        lambda *args, **kwargs: ScanContext(ACCOUNT, "arn", "aws", None, REGION, fake),
    )
    path = tmp_path / "load.json"
    result = command("--regions", REGION, "--save", path)
    assert result.exit_code == 0 and len(read_measurements(path)) == 1
    before = path.read_bytes()
    assert command("--regions", REGION, "--save", path).exit_code == 1
    assert path.read_bytes() == before
    fake.fail["list_projects"] = denied("ListProjects")
    assert command("--regions", REGION).exit_code == 1


@pytest.mark.parametrize(
    "arguments", [["--output", "xml"], ["--fail-on", "low"], ["--from", DEMO, "--profile", "x"]]
)
def test_command_refuses_unclear_options(arguments):
    assert command(*arguments).exit_code == 2


def test_checks_are_explained():
    assert "CloudWatch" in describe_check("awsh-load-003")["Required fact"]
