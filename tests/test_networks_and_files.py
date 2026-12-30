"""Default security groups, network ACLs and EFS."""

import pytest

from awsherlock.compliance import Status, benchmark
from awsherlock.fixes import fix_for
from awsherlock.rules.settings import EC2_SETTING_RULES
from awsherlock.snapshot import snapshot_from_dict
from awsherlock.evaluation import evaluate_snapshot
from test_account_and_platform_services import DENIED, REGION, Session, facts, found, gaps, scan

SELF = [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-0default"}]}]
ANYWHERE = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]


def group(name="default", inbound=(), outbound=(), number="sg-0default"):
    return {
        "GroupId": number,
        "GroupName": name,
        "VpcId": "vpc-0a",
        "IpPermissions": list(inbound),
        "IpPermissionsEgress": list(outbound),
    }


def entry(number, action="allow", protocol="6", ports=(22, 22), cidr="0.0.0.0/0", egress=False):
    value = {
        "RuleNumber": number,
        "RuleAction": action,
        "Protocol": protocol,
        "Egress": egress,
        ("Ipv6CidrBlock" if ":" in cidr else "CidrBlock"): cidr,
    }
    if ports and protocol != "-1":
        value["PortRange"] = {"From": ports[0], "To": ports[1]}
    return value


def acl(*entries, default=False, name="acl-0a"):
    closing = entry(32767, "deny", "-1")
    return {"NetworkAclId": name, "IsDefault": default, "Entries": [*entries, closing]}


def ec2(groups=(), acls=(), vpcs=("vpc-0a",)):
    return Session(
        ec2={
            "describe_security_groups": {"SecurityGroups": list(groups)},
            "describe_instances": {"Reservations": []},
            "describe_volumes": {"Volumes": []},
            "get_ebs_encryption_by_default": {"EbsEncryptionByDefault": True},
            "describe_vpcs": {"Vpcs": [{"VpcId": vpc} for vpc in vpcs]},
            "describe_flow_logs": {
                "FlowLogs": [{"ResourceId": vpc, "FlowLogStatus": "ACTIVE"} for vpc in vpcs]
            },
            "describe_snapshots": {"Snapshots": []},
            "describe_images": {"Images": []},
            "describe_network_acls": (
                acls if isinstance(acls, Exception) else {"NetworkAcls": list(acls)}
            ),
        }
    )


def state(number, *reports):
    return next(item for item in benchmark(list(reports)) if item.requirement.number == number)


# Default security groups


def test_a_default_group_as_aws_creates_it():
    snapshot, report = scan(ec2([group(inbound=SELF, outbound=ANYWHERE)]), "ec2")
    assert found(report) == [("AWSH-EC2-009", "sg-0default")]
    (finding,) = report.findings
    assert finding.severity.value == "LOW"
    assert finding.evidence == {
        "default_rules": {"vpc": "vpc-0a", "inbound": 1, "outbound": 1, "untouched": True}
    }
    fix = fix_for(finding)
    assert [call.operation for call in fix.change] == [
        "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress",
    ]
    assert len(fix.undo) == 2 and "vpc-0a" in fix.terraform
    assert state("5.5", report).status is Status.FAIL


@pytest.mark.parametrize(
    "inbound,outbound",
    [
        (SELF, []),
        ([], ANYWHERE),
        (SELF, [*ANYWHERE, {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]),
        ([{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-other"}]}], ANYWHERE),
        (
            [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": []}],
            ANYWHERE,
        ),
    ],
)
def test_changed_default_groups_get_steps_and_no_command(inbound, outbound):
    _, report = scan(ec2([group(inbound=inbound, outbound=outbound)]), "ec2")
    (finding,) = [item for item in report.findings if item.id == "AWSH-EC2-009"]
    fix = fix_for(finding)
    assert not fix.change and fix.steps and fix.check


def test_an_empty_default_group_and_other_groups_are_fine():
    groups = [group(), group("web", SELF, ANYWHERE, "sg-0web")]
    snapshot, report = scan(ec2(groups), "ec2")
    assert found(report) == []
    assert state("5.5", report).status is Status.PASS


# Network ACLs


@pytest.mark.parametrize(
    "entries,open_ports",
    [
        ([entry(100, protocol="-1")], [(22, 100), (3389, 100)]),
        ([entry(100)], [(22, 100)]),
        ([entry(100, ports=(3000, 4000), cidr="::/0")], [(3389, 100)]),
        ([entry(100, "deny"), entry(200, protocol="-1")], [(3389, 200)]),
        # The order in the answer does not matter, the numbers do.
        ([entry(200, "deny"), entry(100)], [(22, 100)]),
        # Refusing one network leaves the others.
        ([entry(100, "deny", cidr="198.51.100.0/24"), entry(200)], [(22, 200)]),
        # The deny is about the other kind of address.
        ([entry(100, "deny", cidr="::/0"), entry(200)], [(22, 200)]),
        ([entry(100, "deny", protocol="17"), entry(200)], [(22, 200)]),
        ([entry(100, "deny", protocol="-1"), entry(200)], []),
        ([entry(100, cidr="10.0.0.0/8")], []),
        ([entry(100, ports=(80, 80)), entry(110, ports=(443, 443))], []),
        ([entry(100, protocol="17", ports=(22, 22))], []),
        ([entry(100, protocol="1", ports=None)], []),
        ([entry(100, protocol="-1", egress=True)], []),
        ([], []),
    ],
)
def test_the_first_rule_that_fits_decides(entries, open_ports):
    snapshot, report = scan(ec2(acls=[acl(*entries)]), "ec2")
    kept = facts(snapshot, "ec2")["acl-0a"]["remote_admin"]
    assert [(item["port"], item["rule"]) for item in kept["open"]] == open_ports
    assert found(report) == ([("AWSH-EC2-010", "acl-0a")] if open_ports else [])
    assert state("5.2", report).status is (Status.FAIL if open_ports else Status.UNKNOWN)
    for finding in report.findings:
        assert fix_for(finding).steps


def test_the_default_acl_is_no_finding_and_never_a_pass():
    _, report = scan(ec2(acls=[acl(entry(100, protocol="-1"), default=True)]), "ec2")
    assert found(report) == []
    result = state("5.2", report)
    assert result.status is Status.UNKNOWN and "default network ACL" in result.why


def test_reads_that_fail_or_make_no_sense_are_named():
    _, report = scan(ec2(acls=DENIED), "ec2")
    assert report.incomplete
    assert any("ec2:DescribeNetworkAcls" in gap.what_to_do for gap in gaps(report))
    broken = acl({**entry(100), "PortRange": {"From": 5}})
    snapshot, report = scan(ec2(acls=[broken]), "ec2")
    assert report.incomplete and "remote_admin" not in facts(snapshot, "ec2")["acl-0a"]


# Scans from before


def test_an_older_scan_stays_complete_and_does_not_pass():
    snapshot, _ = scan(ec2([group()], [acl()]), "ec2")
    data = snapshot.to_dict()
    data["services"]["ec2"]["resources"] = [
        item
        for item in data["services"]["ec2"]["resources"]
        if item["resource_type"] not in {"default-security-group", "network-acl"}
    ]
    older = evaluate_snapshot(snapshot_from_dict(data))
    assert not older.incomplete
    assert state("5.5", older).status is Status.UNKNOWN
    empty = scan(ec2(vpcs=()), "ec2")[1]
    assert state("5.5", empty).status is Status.PASS  # A region without a VPC has no group.
    assert state("5.5", empty, older).status is Status.UNKNOWN


# EFS


def file_system(name, encrypted, life="available"):
    return {
        "FileSystemId": name,
        "FileSystemArn": f"arn:aws:elasticfilesystem:{REGION}:123456789012:file-system/{name}",
        "Encrypted": encrypted,
        "LifeCycleState": life,
        "Name": "never-kept",
    }


def test_file_systems():
    pages = [
        {"FileSystems": [file_system("fs-0a", False), file_system("fs-0b", True)]},
        {"FileSystems": [file_system("fs-0c", False, "deleted"), file_system("fs-0d", None)]},
    ]
    snapshot, report = scan(Session(efs={"describe_file_systems": pages}), "efs")
    assert found(report) == [("AWSH-EFS-001", "fs-0a")]
    assert facts(snapshot, "efs") == {
        "fs-0a": {"encrypted": False},
        "fs-0b": {"encrypted": True},
    } | {"fs-0d": {}}
    assert report.incomplete and "never-kept" not in str(snapshot.to_dict())
    assert fix_for(report.findings[0]).steps
    assert state("2.3.1", report).status is Status.FAIL


@pytest.mark.parametrize(
    "answer,expected", [({"FileSystems": []}, Status.PASS), (DENIED, Status.UNKNOWN)]
)
def test_no_file_system_and_no_permission(answer, expected):
    _, report = scan(Session(efs={"describe_file_systems": answer}), "efs")
    assert state("2.3.1", report).status is expected
    if expected is Status.UNKNOWN:
        assert "elasticfilesystem:DescribeFileSystems" in gaps(report)[0].what_to_do


def test_nothing_new_is_louder_than_low_in_a_default_scan():
    new = [rule for rule in EC2_SETTING_RULES if rule.number in {9, 10}]
    assert [rule.severity.value for rule in new] == ["LOW", "LOW"]
