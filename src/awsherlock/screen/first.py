"""Where to begin after a scan, in one sentence that says only what the scan read."""

from awsherlock.agent.session import Scan
from awsherlock.leads import investigation_leads
from awsherlock.models import Severity
from awsherlock.screen.views import FindingItem, LeadItem, ordered_findings

_WORTH_IT = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
_SENTENCES = {
    "LAMBDA-URL-BROAD-ROLE": "{it} has a web address without a sign-in and runs as {role}.",
    "PUBLIC-EC2-IMDSV1-BROAD-ROLE": "{it} has a public address, still allows the old way to its "
    "keys (IMDSv1) and runs as {role}.",
    "UNOWNED-BROAD-IAM-WORKLOAD-ROLE": "{it} has broad rights, {user} runs as it, and nobody is "
    "named as its owner.",
    "STALE-BROAD-IAM-ROLE": "{it} has broad rights and has not been used for a long time.",
    "AI-WORKLOAD-BROAD-EXECUTION-ROLE": "{it} is an AI workload and runs as {role}.",
    "PIPELINE-ENTRY-BROAD-ROLE": "A pull request can start {it}, which runs as {role}.",
    "PUBLIC-ECS-SERVICE-BROAD-ROLE": "{it} gives its tasks a public address and runs as {role}.",
}


def sentence(lead: dict, names: dict[tuple[str, str], str] | None = None) -> str:
    first = lead["subjects"][0]
    known = (names or {}).get((first.get("service"), first["resource_id"]))
    related = lead["related_resources"]
    role = next((entry for entry in related if entry["resource_type"] == "role"), None)
    broad = (
        f"{role['resource_id']}, a role with broad rights" if role else "a role with broad rights"
    )
    return _SENTENCES[lead["pattern_id"]].format(
        it=f"{known} ({first['resource_id']})" if known else first["resource_id"],
        role=broad,
        user=related[0]["resource_id"] if related else "something",
    )


def first_step(scans: list[Scan]) -> FindingItem | LeadItem | None:
    """Something critical, else what belongs together, else the worst finding worth a look."""
    findings = [item for item in ordered_findings(scans) if item.finding.severity in _WORTH_IT]
    if findings and findings[0].finding.severity is Severity.CRITICAL:
        return findings[0]
    open_ones = {(item.finding.id, item.finding.resource_id) for item in ordered_findings(scans)}
    for scan in scans:
        for lead in investigation_leads(scan.snapshot, report=scan.report)["leads"]:
            if any((f["check_id"], f["resource_id"]) in open_ones for f in lead["findings"]):
                return LeadItem(scan, lead)
    return findings[0] if findings else None
