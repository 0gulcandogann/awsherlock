"""Findings by the CIS AWS Foundations Benchmark: strict about what counts as passed."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from awsherlock.cli import app
from awsherlock.compliance import REQUIREMENTS, SERVICES, Status, benchmark, to_dict
from awsherlock.registry import SERVICE_SPECS

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"
CHECKS = {check.identifier: spec.identifier for spec in SERVICE_SPECS for check in spec.checks}


def report(*findings, **states):
    coverage = {service: "COMPLETE" for service in SERVICES} | states
    return SimpleNamespace(
        findings=list(findings),
        judged={*CHECKS, "DescribeDBClusters"},
        coverage=[{"service": name, "status": state} for name, state in coverage.items() if state],
    )


def finding(check, resource="thing", region="eu-west-1", **evidence):
    return SimpleNamespace(id=check, resource_id=resource, region=region, evidence=evidence)


def status(number, *reports):
    result = next(r for r in benchmark(list(reports)) if r.requirement.number == number)
    return result.status


def test_requirements_use_real_checks_of_their_service():
    assert len({item.number for item in REQUIREMENTS}) == len(REQUIREMENTS) == 28
    for item in REQUIREMENTS:
        assert {CHECKS[check] for check in item.checks} == {item.service}
    assert {item.service for item in REQUIREMENTS} == set(SERVICES)


def test_complete_and_clean_passes_except_where_our_check_is_narrower():
    states = {r.requirement.number: r.status for r in benchmark([report()])}
    assert {number for number, state in states.items() if state is Status.UNKNOWN} == {
        "1.11",
        "3.3",
        "5.2",
    }
    assert Status.FAIL not in states.values()


@pytest.mark.parametrize("state", [None, "PARTIAL", "NOT_SCANNED", "ERROR"])
def test_an_incomplete_reading_never_passes(state):
    assert status("2.1.4", report(s3=state)) is Status.UNKNOWN
    assert status("2.1.4", report(), report(s3=state)) is Status.UNKNOWN
    assert status("2.1.4", report(finding("AWSH-S3-001"), s3=state)) is Status.FAIL


def test_no_report_is_unknown():
    assert {result.status for result in benchmark([])} == {Status.UNKNOWN}


@pytest.mark.parametrize(
    "cidrs,ipv4,ipv6",
    [
        (["0.0.0.0/0"], Status.FAIL, Status.PASS),
        (["::/0"], Status.PASS, Status.FAIL),
        (["0.0.0.0/0", "::/0"], Status.FAIL, Status.FAIL),
    ],
)
def test_open_ports_count_for_the_network_they_are_open_to(cidrs, ipv4, ipv6):
    entry = report(finding("AWSH-EC2-001", ingress=[{"cidrs": cidrs}]))
    assert (status("5.3", entry), status("5.4", entry)) == (ipv4, ipv6)


def test_global_findings_of_several_regions_count_once():
    twice = [report(finding("AWSH-IAM-004", "ann", None)) for _ in range(2)]
    result = next(r for r in benchmark(twice) if r.requirement.number == "1.9")
    assert result.status is Status.FAIL and len(result.findings) == 1


def test_command():
    run = CliRunner().invoke(app, ["cis", str(DEMO)], env={"COLUMNS": "200"})
    assert run.exit_code == 0 and "not a certification" in run.output
    assert "UNKNOWN 2.2.1" in run.output and "rds was not scanned" in run.output
    data = json.loads(CliRunner().invoke(app, ["cis", str(DEMO), "--output", "json"]).output)
    imds = next(row for row in data["requirements"] if row["number"] == "5.7")
    assert imds["status"] == "FAIL" and imds["resources"] == ["i-00000000000000001"]
    assert sum(data["summary"].values()) == 28 and data == json.loads(json.dumps(data))
    assert to_dict([])["requirements"] == []
    assert CliRunner().invoke(app, ["cis", "missing.json"]).exit_code == 1


def test_command_refuses_two_accounts(tmp_path):
    text = DEMO.read_text(encoding="utf-8").replace("000000000000", "111122223333")
    other = tmp_path / "other.json"
    other.write_text(text, encoding="utf-8")
    run = CliRunner().invoke(app, ["cis", str(DEMO), str(other)])
    assert run.exit_code != 0 and "different accounts" in run.output


def test_without_a_trail_there_are_no_validated_log_files():
    none = finding("AWSH-CT-001")
    assert status("3.1", report(none)) is Status.FAIL
    assert status("3.2", report(none)) is Status.UNKNOWN
    assert status("3.2", report(none), report()) is Status.PASS  # Another region has one.
    assert status("3.2", report(none, finding("AWSH-CT-003"))) is Status.FAIL
