"""Nobody should learn from the bill what a correction costs."""

import re

import pytest

from awsherlock.agent.session import AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.costs import COSTS, READ, REGION
from awsherlock.fixes import fix_for, to_markdown
from awsherlock.registry import check_specs
from awsherlock.screen import views
from test_fixes import DEMO, finding, read_snapshot
from test_screen import at_width

# Operations that start something AWS charges for.
CHARGED = {"CreateFlowLogs", "CreateDetector", "UpdateContinuousBackups", "EnableKeyRotation"}
CHARGED |= {"PutBucketVersioning", "PutBucketLogging"}


@pytest.mark.parametrize("check", sorted(COSTS))
def test_a_cost_has_an_amount_its_date_and_the_page_of_aws(check):
    shown = fix_for(finding(check)).cost
    assert re.search(r"\$\d", shown) and READ in shown and REGION in shown
    assert re.search(r"https://aws\.amazon\.com/[a-z0-9-]+/pricing/$", shown)


def test_costs_belong_to_checks_and_no_charged_operation_is_silent():
    checks = {spec.identifier for spec in check_specs()}
    assert set(COSTS) <= checks
    for check in checks:
        fix = fix_for(finding(check))
        started = {call.operation for call in fix.change} & CHARGED
        assert fix.cost or not started, (check, started)


def test_nothing_says_that_something_is_billed_without_saying_how_much():
    for spec in check_specs():
        fix = fix_for(finding(spec.identifier))
        text = " ".join((fix.careful, spec.remediation, *fix.steps))
        assert fix.cost or not re.search(r"\bbilled\b|\bNAT\b", text), (spec.identifier, text)


def test_the_cost_is_on_the_page_in_the_file_and_for_the_model():
    found = finding("AWSH-ECS-003")
    fix = fix_for(found)
    assert "about $38 a month" in fix.cost
    assert "about $38 a month" in " ".join(
        " ".join(at_width(views.fix_view(found, fix), 100)).split()
    )
    assert f"**Cost:** {fix.cost}" in to_markdown(found, fix)
    session = AgentSession(snapshot=read_snapshot(DEMO))
    findings = session.scans["scan-1"].report.findings
    index = next(at for at, item in enumerate(findings) if item.id == "AWSH-S3-003")
    tool = next(tool for tool in build_tools(session) if tool.__name__ == "get_fix")
    assert "$0.0245 a month" in tool("scan-1", index)


def test_what_is_free_has_no_cost():
    for check in ("AWSH-IAM-013", "AWSH-S3-001", "AWSH-EC2-007", "AWSH-SQS-002"):
        assert fix_for(finding(check)).cost == ""
