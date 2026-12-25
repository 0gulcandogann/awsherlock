"""CloudTrail and KMS risk indicators."""

from dataclasses import dataclass
from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.fact_rule import FactRule


@dataclass(frozen=True)
class AuditRule:
    service: str
    number: int
    required_fact: str
    title: str
    remediation: str

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != self.service:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required audit facts were not collected")
        value = resource.data[self.required_fact]
        if self.service == "cloudtrail":
            prefix = "CT"
            if self.number == 1:
                matches = {"usable": False} if value is False else []
            elif self.number == 4:
                if value is True and any(
                    fact not in resource.data
                    for fact in ("management_excluded_sources", "management_event_types")
                ):
                    raise ValueError("Management selector context was not collected")
                excluded = resource.data.get("management_excluded_sources", [])
                event_types = resource.data.get(
                    "management_event_types", {"read": False, "write": False}
                )
                matches = (
                    {
                        "management_events": value,
                        "excluded_sources": excluded,
                        "read_events": event_types["read"],
                        "write_events": event_types["write"],
                    }
                    if (value is False or excluded or not all(event_types.values()))
                    else []
                )
            elif self.number == 2:
                matches = (
                    value
                    if not value["IsMultiRegionTrail"] or not value["IncludeGlobalServiceEvents"]
                    else []
                )
            else:
                matches = value if not value["LogFileValidationEnabled"] else []
        else:
            prefix = "KMS"
            if self.number == 1:
                matches = value if value["eligible"] and not value["enabled"] else []
            else:
                matches = [s for s in value if s["effect"] == "Allow" and s["broad_principal"]]
        if not matches:
            return []
        return [
            Finding(
                id=f"AWSH-{prefix}-{self.number:03}",
                title=self.title,
                description=self.title
                + ". Review this configuration indicator in its account and regional context.",
                severity=(
                    Severity.HIGH
                    if self.service == "cloudtrail" and self.number == 1
                    else Severity.MEDIUM
                ),
                service=self.service,
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: matches},
                risk="Audit gaps or overly broad access can weaken detection and protection.",
                remediation=self.remediation,
                references=[f"https://docs.aws.amazon.com/{self.service}/"],
            )
        ]


CLOUDTRAIL_RULES = (
    AuditRule(
        "cloudtrail",
        1,
        "usable_trail",
        "No usable CloudTrail trail visible in scanned region",
        "Review logging state, S3 destination and delivery errors; configure an appropriate trail.",
    ),
    AuditRule(
        "cloudtrail",
        2,
        "trail_settings",
        "CloudTrail multi-region or global event logging is incomplete",
        "Review regional coverage and global service event logging.",
    ),
    AuditRule(
        "cloudtrail",
        3,
        "trail_settings",
        "CloudTrail log file validation is disabled",
        "Enable log file validation and validate delivered log integrity.",
    ),
    AuditRule(
        "cloudtrail",
        4,
        "management_events",
        "CloudTrail management-event logging is incomplete",
        "Review basic or advanced selectors; include both read and write management events and intended KMS/RDS Data API sources.",
    ),
    FactRule(
        "cloudtrail",
        "trail",
        "CT",
        5,
        Severity.LOW,
        "kms_encrypted",
        "CloudTrail log files are not encrypted with a KMS key",
        "The trail names no KMS key. S3 still encrypts the files with keys of its own (SSE-S3).",
        "Whoever may read the bucket can read the logs. With a KMS key they need a second "
        "permission, which you can take away.",
        "Give the trail a KMS key whose policy lets CloudTrail use it.",
        "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/"
        "encrypting-cloudtrail-log-files-with-aws-kms.html",
        lambda value: {"kms_key": False} if value is False else None,
    ),
)
KMS_RULES = (
    AuditRule(
        "kms",
        1,
        "rotation",
        "Eligible KMS key automatic rotation is disabled",
        "Review your rotation policy and enable automatic rotation when appropriate.",
    ),
    AuditRule(
        "kms",
        2,
        "policy",
        "KMS key policy allows a broad principal",
        "Review broad principals together with conditions and denies; Resource * alone is not a vulnerability.",
    ),
)
