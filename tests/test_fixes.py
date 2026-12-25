"""Corrections for findings, held against AWS's own definition of every operation."""

import json
from pathlib import Path
import re
import shlex

from botocore import xform_name
import botocore.session
from botocore.validate import ParamValidator
import pytest
from typer.testing import CliRunner

from awsherlock.agent import prompt
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.cli import app
from awsherlock.fixes import _CLI_NAMES, _WRITERS, Fix, fix_for, to_markdown
from awsherlock.models import Finding, Severity
from awsherlock.registry import SERVICE_SPECS
from awsherlock.snapshot import read_snapshot

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"
ACCOUNT, REGION = "000000000000", "eu-west-1"
SDK = botocore.session.get_session()
CHECKS = {check.identifier: spec for spec in SERVICE_SPECS for check in spec.checks}

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:hook"
SSH = {"protocol": "tcp", "from": 22, "to": 22, "cidrs": ["0.0.0.0/0", "::/0"]}
FILLED = {"YOUR-POLICY-ARN": ADMIN, "ACCESS-KEY-ID": "A" * 20}
SPECIAL = {  # Check: (resource ID, ARN, evidence) where the ordinary ones do not fit.
    "AWSH-IAM-001": ("app", f"arn:aws:iam::{ACCOUNT}:role/app", {"attached": [ADMIN]}),
    "AWSH-S3-006": ("shop", "arn:aws:s3:::shop", {}),
    "AWSH-IAM-005": ("ann/key-0", None, {}),
    "AWSH-IAM-006": ("ann/key-0", None, {}),
    "AWSH-EC2-001": ("sg-0a1b", None, {"ingress": [SSH]}),
    "AWSH-EC2-002": ("sg-0a1b", None, {"ingress": [{**SSH, "from": 3389, "to": 3389}]}),
    "AWSH-EC2-003": ("sg-0a1b", None, {"ingress": [{**SSH, "protocol": "-1"}]}),
    "AWSH-EC2-004": ("i-0a1b", None, {}),
    "AWSH-EC2-009": (
        "sg-0a1b",
        None,
        {"default_rules": {"vpc": "vpc-0a1b", "inbound": 1, "outbound": 1, "untouched": True}},
    ),
    "AWSH-LAMBDA-001": ("hook", FUNCTION, {"urls": [{"arn": FUNCTION, "auth": "NONE"}]}),
    "AWSH-RDS-001": ("db-cluster-snapshot:shop-1", None, {}),
    "AWSH-RDS-002": ("db-instance:shop", None, {}),
    "AWSH-RDS-003": ("db-instance:shop", None, {}),
    "AWSH-RDS-004": ("db-instance:shop", None, {}),
    "AWSH-RDS-005": ("db-instance:shop", None, {}),
    "AWSH-DDB-001": ("table:orders", None, {}),
    "AWSH-ECS-003": ("main/web", None, {}),
    "AWSH-ECS-001": ("web:7", None, {}),
    "AWSH-APIGW-001": ("shop/a1b2c3", None, {}),
    "AWSH-CB-003": ("site", f"arn:aws:codebuild:{REGION}:{ACCOUNT}:project/site", {}),
}


def finding(check, **changes):
    resource_id, arn, evidence = SPECIAL.get(
        check, ("thing-1", f"arn:aws:iam::{ACCOUNT}:user/thing-1", {})
    )
    service = CHECKS[check].identifier
    values = {
        "id": check,
        "title": "Title",
        "description": "Text",
        "severity": Severity.HIGH,
        "service": service,
        "account_id": ACCOUNT,
        "region": None if service == "iam" else REGION,
        "resource_id": resource_id,
        "resource_arn": arn,
        "evidence": evidence,
        "risk": "Risk",
        "remediation": "Advice",
    }
    return Finding(**{**values, **changes})


def test_every_check_has_a_fix():
    assert set(_WRITERS) == set(CHECKS)


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_aws_knows_every_operation_and_parameter(check):
    fix = fix_for(finding(check))
    assert fix.change or fix.steps
    assert "characters that a shell" not in " ".join(fix.steps)
    for call in (*fix.check, *fix.change, *fix.undo):
        model = SDK.get_service_model(call.service).operation_model(call.operation)
        filled = {
            name: FILLED.get(value, value) if isinstance(value, str) else value
            for name, value in call.params.items()
        }  # What a person puts in.
        if model.input_shape is None:  # An operation without any parameter.
            assert not call.params
            continue
        report = ParamValidator().validate(filled, model.input_shape)
        assert not report.has_errors(), report.generate_report()
        for name, value in call.params.items():
            allowed = model.input_shape.members[name].metadata.get("enum")
            assert allowed is None or value in allowed, (name, value)
        words = shlex.split(call.command())
        assert words[:2] == ["aws", _CLI_NAMES.get(call.service, call.service)]
        options = {f"--{xform_name(name, '-')}" for name in model.input_shape.members}
        used = {word.replace("--no-", "--", 1) for word in words if word.startswith("--")}
        assert used - {"--region"} <= options
        assert ("--region" in words) == (CHECKS[check].identifier != "iam")
    for call in fix.check:  # Looking first must never change anything.
        assert re.match(r"(Get|List|Describe|BatchGet|Generate)", call.operation)


def test_demo_findings_have_exact_commands():
    session = AgentSession(snapshot=read_snapshot(DEMO))
    commands = {
        item.id: [call.command() for call in fix_for(item).change]
        for item in session.scans["scan-1"].report.findings
    }
    assert commands["AWSH-S3-003"] == [
        "aws s3api put-bucket-versioning --bucket example-demo-bucket "
        '--versioning-configuration "Status=Enabled" --region eu-central-1'
    ]
    assert commands["AWSH-IAM-001"][-1].startswith(
        "aws iam detach-role-policy --role-name example-"
    )
    assert commands["AWSH-EC2-005"] == []


def test_open_ports_keep_other_rules_and_ask_for_your_range():
    add, remove = (call.command() for call in fix_for(finding("AWSH-EC2-001")).change)
    assert "authorize-security-group-ingress" in add and "CidrIp=YOUR-RANGE/32" in add
    assert (
        '"IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}],'
        'Ipv6Ranges=[{CidrIpv6=::/0}]"' in remove
    )
    every = fix_for(finding("AWSH-EC2-003")).change[1].command()
    assert "IpProtocol=-1,IpRanges" in every and "FromPort" not in every


def test_undo_restores_what_was_there():
    before = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    known = fix_for(finding("AWSH-S3-001", evidence={"public_access_block": before})).undo[0]
    assert known.params["PublicAccessBlockConfiguration"] == before
    unknown = fix_for(finding("AWSH-S3-001", evidence={"public_access_block": None})).undo[0]
    assert unknown.operation == "DeletePublicAccessBlock"


@pytest.mark.parametrize(
    "name", ['x"; rm -rf /; "', "$(whoami)", "`id`", "a\nb", "%PATH%", "a|b", "a&b", "a'b", "é"]
)
def test_names_that_a_shell_could_act_on_get_no_command(name):
    for check in ("AWSH-S3-001", "AWSH-S3-005", "AWSH-SECRET-001", "AWSH-RDS-003"):
        fix = fix_for(finding(check, resource_id=name))
        assert fix == Fix(steps=fix.steps) and "Advice" in fix.steps
        text = to_markdown(finding(check, resource_id=name), fix)
        assert "```" not in text


def test_a_hostile_arn_is_refused_too():
    evidence = {"urls": [{"arn": f"{FUNCTION}$(id)", "auth": "NONE"}]}
    assert not fix_for(finding("AWSH-LAMBDA-001", evidence=evidence)).change


def test_command_writes_markdown_and_filters():
    def run(*options):
        return CliRunner().invoke(app, ["fix", str(DEMO), *options])

    assert run().output.count("\n## ") == 8
    one = run("--check", "AWSH-S3-003").output
    assert one.count("\n## ") == 1 and "put-bucket-versioning" in one
    assert run("--resource", "example-batch-role").output.count("\n## ") == 1
    nothing = run("--check", "AWSH-S3-005")
    assert nothing.exit_code == 1 and "No finding matches" in nothing.output
    assert CliRunner().invoke(app, ["fix", "missing.json"]).exit_code == 1


def test_agent_gets_the_same_commands_and_is_told_to_use_them():
    session = AgentSession(snapshot=read_snapshot(DEMO))
    session.begin_question()
    tools = {tool.__name__: tool for tool in build_tools(session)}
    index = next(
        index
        for index, item in enumerate(session.scans["scan-1"].report.findings)
        if item.id == "AWSH-EC2-004"
    )
    answer = json.loads(tools["get_fix"]("scan-1", index))
    assert answer["change"][0].startswith("aws ec2 modify-instance-metadata-options")
    assert answer["careful"] and answer["undo"] and answer["check_id"] == "AWSH-EC2-004"
    with pytest.raises(AgentError):
        tools["get_fix"]("scan-1", 99)
    assert "call get_fix" in prompt.SYSTEM_PROMPT
