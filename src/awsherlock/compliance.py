"""Findings arranged by the CIS AWS Foundations Benchmark, version 5.0.0.

Requirement numbers come from AWS's own table for Security Hub, read on 2026-12-24:
https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html
The benchmark has more requirements than a read-only scan of these services can answer, so this
is a help for an audit and never a statement of compliance.
"""

from dataclasses import dataclass
from enum import StrEnum

from awsherlock.evaluation import Report
from awsherlock.models import Finding

BENCHMARK = "CIS AWS Foundations Benchmark 5.0.0"
SERVICES = ("iam", "s3", "ec2", "cloudtrail", "config", "kms", "rds", "efs", "accessanalyzer")
_IPV4, _IPV6 = "0.0.0.0/0", "::/0"


class Status(StrEnum):
    FAIL = "FAIL"
    PASS = "PASS"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Requirement:
    number: str
    title: str  # In our words; the benchmark's text belongs to CIS.
    service: str
    checks: tuple[str, ...]
    limit: str = ""  # What our checks leave open. Such a requirement never passes.
    network: str = ""  # Only findings that are about this network.
    nothing: str = ""  # The check that reports that there is nothing to judge.
    # A check or list that is in every scan since this requirement can be answered.
    since: str = ""
    beside: str = ""  # Wherever this check had something to judge, ours must have had too.


@dataclass(frozen=True)
class Result:
    requirement: Requirement
    status: Status
    findings: tuple[Finding, ...]
    why: str = ""


REQUIREMENTS = (
    Requirement(
        "1.3", "The root user has no access keys", "iam", ("AWSH-IAM-013",), since="AWSH-IAM-013"
    ),
    Requirement(
        "1.4", "The root user has a second factor", "iam", ("AWSH-IAM-014",), since="AWSH-IAM-014"
    ),
    Requirement(
        "1.7",
        "Passwords have at least 14 characters",
        "iam",
        ("AWSH-IAM-015",),
        since="AWSH-IAM-015",
    ),
    Requirement(
        "1.8",
        "Old passwords cannot be used again",
        "iam",
        ("AWSH-IAM-016",),
        since="AWSH-IAM-016",
    ),
    Requirement("1.9", "Console users have a second factor", "iam", ("AWSH-IAM-004",)),
    Requirement(
        "1.11",
        "Credentials unused for 45 days are disabled",
        "iam",
        ("AWSH-IAM-006",),
        "AWSherlock reports access keys after 90 days and does not read when a password was used.",
    ),
    Requirement("1.13", "Access keys are replaced within 90 days", "iam", ("AWSH-IAM-005",)),
    Requirement(
        "1.14", "Users get permissions only through groups or roles", "iam", ("AWSH-IAM-017",)
    ),
    Requirement(
        "1.19",
        "Access Analyzer looks for access from outside",
        "accessanalyzer",
        ("AWSH-AA-001",),
    ),
    Requirement(
        "2.1.1",
        "S3 buckets refuse requests without TLS",
        "s3",
        ("AWSH-S3-006",),
        beside="AWSH-S3-005",  # Both look at every bucket.
    ),
    Requirement("2.1.4", "S3 buckets block public access", "s3", ("AWSH-S3-001",)),
    # Before clusters were read, a scan could not know about Aurora.
    Requirement(
        "2.2.1", "Databases are encrypted", "rds", ("AWSH-RDS-002",), since="DescribeDBClusters"
    ),
    Requirement(
        "2.2.2",
        "Databases install minor upgrades by themselves",
        "rds",
        ("AWSH-RDS-004",),
        since="DescribeDBClusters",
    ),
    Requirement(
        "2.2.3", "Databases are not public", "rds", ("AWSH-RDS-003",), since="DescribeDBClusters"
    ),
    Requirement(
        "2.2.4",
        "Databases run in several Availability Zones",
        "rds",
        ("AWSH-RDS-005",),
        since="DescribeDBClusters",
    ),
    Requirement("2.3.1", "EFS file systems are encrypted", "efs", ("AWSH-EFS-001",)),
    Requirement(
        "3.1",
        "A multi-region trail records management events",
        "cloudtrail",
        ("AWSH-CT-001", "AWSH-CT-002", "AWSH-CT-004"),
    ),
    Requirement(
        "3.2",
        "Trail log files are validated",
        "cloudtrail",
        ("AWSH-CT-003",),
        nothing="AWSH-CT-001",
    ),
    Requirement(
        "3.3",
        "AWS Config records in every region",
        "config",
        ("AWSH-CONFIG-001",),
        "AWSherlock does not check global resource types, the role of the recorder and where the "
        "records go.",
    ),
    Requirement(
        "3.5",
        "Trail log files are encrypted with a KMS key",
        "cloudtrail",
        ("AWSH-CT-005",),
        nothing="AWSH-CT-001",
        beside="AWSH-CT-003",  # Both look at every trail.
    ),
    Requirement("3.6", "KMS keys rotate", "kms", ("AWSH-KMS-001",)),
    Requirement(
        "3.7",
        "VPCs keep flow logs",
        "ec2",
        ("AWSH-EC2-008",),
        since="AWSH-EC2-007",
    ),
    Requirement(
        "5.1.1",
        "New EBS volumes are encrypted by default",
        "ec2",
        ("AWSH-EC2-007",),
        since="AWSH-EC2-007",
    ),
    Requirement(
        "5.2",
        "Network ACLs close remote administration to everybody",
        "ec2",
        ("AWSH-EC2-010",),
        "AWSherlock, like Security Hub, does not judge a default network ACL. AWS creates it open.",
    ),
    Requirement(
        "5.3",
        "No remote administration from any IPv4 address",
        "ec2",
        ("AWSH-EC2-001", "AWSH-EC2-002"),
        network=_IPV4,
    ),
    Requirement(
        "5.4",
        "No remote administration from any IPv6 address",
        "ec2",
        ("AWSH-EC2-001", "AWSH-EC2-002"),
        network=_IPV6,
    ),
    Requirement(
        "5.5",
        "Default security groups have no rules",
        "ec2",
        ("AWSH-EC2-009",),
        since="AWSH-EC2-007",
        beside="AWSH-EC2-008",  # Every VPC has a default group.
    ),
    Requirement("5.7", "Instances require IMDSv2", "ec2", ("AWSH-EC2-004",)),
)


def _about(finding: Finding, requirement: Requirement) -> bool:
    if finding.id not in requirement.checks:
        return False
    if not requirement.network:
        return True
    rules = finding.evidence.get("ingress")
    return isinstance(rules, list) and any(
        requirement.network in rule.get("cidrs", ()) for rule in rules
    )


def _asked(requirement: Requirement, report: Report) -> bool:
    """Whether the scan is new enough to answer this requirement."""
    if requirement.since and requirement.since not in report.judged:
        return False
    return requirement.beside not in report.judged or set(requirement.checks) <= report.judged


def benchmark(reports: list[Report]) -> list[Result]:
    """One result per requirement over all scanned regions of an account."""
    results = []
    for requirement in REQUIREMENTS:
        coverage = [
            {row["service"]: row["status"] for row in report.coverage} for report in reports
        ]
        states = [entry.get(requirement.service) for entry in coverage]
        found = {}
        for report in reports:
            for finding in report.findings:
                if _about(finding, requirement):
                    found[finding.id, finding.region, finding.resource_id] = finding
        if found:
            status, why = Status.FAIL, requirement.limit
        elif not states or None in states:
            status, why = Status.UNKNOWN, f"{requirement.service} was not scanned."
        elif any(state != "COMPLETE" for state in states):
            status, why = Status.UNKNOWN, f"{requirement.service} was only partly read."
        elif requirement.limit:
            status, why = Status.UNKNOWN, requirement.limit
        elif (requirement.since or requirement.beside) and not all(
            _asked(requirement, report) for report in reports
        ):
            status, why = Status.UNKNOWN, "The scan is older than this check. Scan again."
        elif requirement.nothing and all(
            any(finding.id == requirement.nothing for finding in report.findings)
            for report in reports
        ):
            status, why = Status.UNKNOWN, "There is no usable trail to check."
        else:
            status, why = Status.PASS, ""
        results.append(Result(requirement, status, tuple(found.values()), why))
    return results


LIMITS = (
    f"Covers {len(REQUIREMENTS)} requirements in the scanned regions. The others, such as a "
    "support role and security contacts, are not read. This is not a certification."
)


def to_dict(results: list[Result]) -> dict:
    return {
        "schema_version": 1,
        "kind": "benchmark",
        "benchmark": BENCHMARK,
        "summary": {
            status.value: sum(result.status is status for result in results) for status in Status
        },
        "requirements": [
            {
                "number": result.requirement.number,
                "title": result.requirement.title,
                "status": result.status.value,
                "checks": list(result.requirement.checks),
                "resources": sorted({finding.resource_id for finding in result.findings}),
                "why": result.why,
            }
            for result in results
        ],
        "limits": LIMITS,
    }
