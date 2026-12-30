"""EC2 configuration indicators; routing and effective reachability are not assessed."""

from dataclasses import dataclass
from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.settings import EC2_SETTING_RULES


@dataclass(frozen=True)
class EC2Rule:
    number: int
    required_fact: str
    title: str
    risk: str
    remediation: str
    ports: tuple[int, ...] = ()

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "ec2":
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required EC2 facts were not collected")
        value = resource.data[self.required_fact]
        if self.ports:
            matches = [
                permission
                for permission in value
                if any(cidr in {"0.0.0.0/0", "::/0"} for cidr in permission["cidrs"])
                and (
                    permission["protocol"] == "-1"
                    or (
                        permission["protocol"]
                        in ({"tcp", "6"} if self.number == 1 else {"tcp", "6", "udp", "17"})
                        and any(
                            permission["from"] <= port <= permission["to"] for port in self.ports
                        )
                    )
                )
            ]
        elif self.number == 4:
            matches = (
                value if value["endpoint"] == "enabled" and value["tokens"] == "optional" else []
            )
        elif self.number == 5:
            matches = value
        else:
            matches = {"encrypted": False} if value is False else []
        if not matches:
            return []
        return [
            Finding(
                id=f"AWSH-EC2-{self.number:03}",
                title=self.title,
                description=self.title + ". "
                "This is configuration evidence; network routes, NACLs, and application controls are not evaluated.",
                severity=Severity.MEDIUM if self.number in {4, 5, 6} else Severity.HIGH,
                service="ec2",
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: matches},
                risk=self.risk,
                remediation=self.remediation,
                references=[
                    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security.html"
                ],
            )
        ]


DATABASE_PORTS = (
    *(1433, 1434, 1521, 2483, 2484, 3306, 5432, 5439, 5984, 6379, 7000, 7001, 9042, 9160, 9200),
    *(9300, 11211, 27017, 27018, 50000),
)
_NARROWER = "Allow only the addresses that need it, or use {instead}."
EC2_RULES = (
    EC2Rule(
        1,
        "ingress",
        "Security group permits internet-wide SSH",
        "Everybody can try keys and known flaws of SSH on the machines in this group.",
        _NARROWER.format(instead="Session Manager and close the port"),
        (22,),
    ),
    EC2Rule(
        2,
        "ingress",
        "Security group permits internet-wide RDP",
        "Everybody can try passwords and known flaws of RDP on the machines in this group.",
        _NARROWER.format(instead="Session Manager and close the port"),
        (3389,),
    ),
    EC2Rule(
        3,
        "ingress",
        "Security group permits internet-wide database access",
        "Everybody can try to sign in to the databases in this group.",
        "Allow only the security groups of the applications that use the database.",
        DATABASE_PORTS,
    ),
    EC2Rule(
        4,
        "metadata",
        "Instance permits IMDSv1",
        "A flaw that makes the application fetch an address can give away the keys of its role.",
        "Require IMDSv2 once nothing on the instance uses the old way any more.",
    ),
    EC2Rule(
        5,
        "addresses",
        "Instance has public IPv4 or IPv6 addressing",
        "What its security groups open can be reached from the internet.",
        "Put a load balancer in front, or move it to a private subnet.",
    ),
    EC2Rule(
        6,
        "encrypted",
        "EBS volume is not encrypted",
        "The data can be read from a copy or a shared snapshot of the volume.",
        "Replace the volume with an encrypted copy.",
    ),
)
EC2_RULES += EC2_SETTING_RULES
