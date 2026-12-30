"""What AWS charges after a correction, so that nobody learns it from the bill.

The figures come from AWS's own price list for one region and one month, and every text says so.
AWS changes prices and they differ by region, therefore the page of the service is always named.
Looking up the price of the scanned region would need another permission.
"""

from dataclasses import dataclass

from awsherlock.services import SERVICES

READ = "December 2026"
REGION = "Frankfurt (eu-central-1)"
_HOURS = 730  # A month, the way AWS counts it.


@dataclass(frozen=True)
class Cost:
    text: str
    page: str

    def __str__(self) -> str:
        return f"{self.text} Price in {REGION}, {READ}. Yours: https://aws.amazon.com/{self.page}/"


def _month(hourly: float) -> str:
    return f"about ${hourly * _HOURS:.0f} a month"


_LOGS = "$0.63 for each GB written to CloudWatch Logs, and $0.03 a month for each GB kept."
_SECRET = (
    "Secrets Manager takes $0.40 a month for each secret. Standard parameters in Parameter Store "
    "are free."
)
_NAT = (
    f"A NAT gateway costs $0.052 an hour, {_month(0.052)}, and $0.052 for each GB. A public IPv4 "
    f"address costs $0.005 an hour, {_month(0.005)}."
)

COSTS = {
    "AWSH-S3-003": Cost(
        "Old versions are stored like other objects: $0.0245 a month for each GB.", "s3/pricing"
    ),
    "AWSH-S3-004": Cost(
        "The logs are stored like other objects: $0.0245 a month for each GB.", "s3/pricing"
    ),
    "AWSH-EC2-005": Cost(_NAT, "vpc/pricing"),
    "AWSH-EC2-008": Cost(
        "$0.285 for each GB of logs delivered to S3, and $0.0245 a month for each GB kept.",
        "cloudwatch/pricing",
    ),
    "AWSH-CT-001": Cost(
        "The first copy of management events is free. S3 stores it for $0.0245 a month for each GB.",
        "cloudtrail/pricing",
    ),
    "AWSH-CT-005": Cost(
        "A key costs $1 a month, and 10,000 requests to it cost $0.03.", "kms/pricing"
    ),
    "AWSH-RDS-005": Cost(
        "The second database costs as much as the first. For a db.t4g.micro with PostgreSQL that "
        f"is $0.037 instead of $0.019 an hour, {_month(0.037)}. Storage counts twice as well.",
        "rds/pricing",
    ),
    "AWSH-KMS-001": Cost(
        "A key costs $1 a month. Its first and its second rotation add $1 a month each, later "
        "ones nothing.",
        "kms/pricing",
    ),
    "AWSH-GD-001": Cost(
        "$4.60 for a million CloudTrail events, and $1.15 for each GB of flow and DNS logs. New "
        "accounts try it for free first.",
        "guardduty/pricing",
    ),
    "AWSH-DDB-001": Cost(
        "$0.2448 a month for each GB in the table. An empty table costs nothing.",
        "dynamodb/pricing",
    ),
    "AWSH-BEDROCK-002": Cost(_LOGS, "cloudwatch/pricing"),
    "AWSH-CB-002": Cost(_SECRET, "secrets-manager/pricing"),
    "AWSH-ECR-002": Cost(
        "Basic scanning is free. Enhanced scanning costs $0.11 for each new image, and more for "
        "scanning it again.",
        "inspector/pricing",
    ),
    "AWSH-LAMBDA-004": Cost(_SECRET, "secrets-manager/pricing"),
    "AWSH-ECS-002": Cost(_SECRET, "secrets-manager/pricing"),
    "AWSH-ECS-003": Cost(_NAT, "vpc/pricing"),
    "AWSH-EFS-001": Cost(
        "$0.36 a month for each GB of Standard storage, twice for as long as both file systems exist.",
        "efs/pricing",
    ),
    "AWSH-EKS-002": Cost(_LOGS, "cloudwatch/pricing"),
    "AWSH-APIGW-002": Cost(_LOGS, "cloudwatch/pricing"),
    "AWSH-CONFIG-001": Cost(
        "$0.003 for each recorded change, or $0.012 for each changed resource and day if it "
        "records daily. Rules cost extra.",
        "config/pricing",
    ),
}
COSTS |= {
    check.identifier: Cost(*check.cost)
    for service in SERVICES
    for check in service.checks
    if check.cost
}
