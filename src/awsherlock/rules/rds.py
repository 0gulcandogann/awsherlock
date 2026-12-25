"""Rules for RDS snapshots, DB instances and DB clusters."""

from dataclasses import dataclass

from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.fact_rule import FactRule


@dataclass(frozen=True)
class PublicManualSnapshotRule:
    number: int = 1
    required_fact: str = "restore_public"
    title: str = "Manual RDS snapshot is publicly restorable"
    remediation: str = (
        "Review intended sharing and remove public restore permission from the manual snapshot."
    )

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "rds" or resource.resource_type not in {
            "db-snapshot",
            "db-cluster-snapshot",
        }:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("RDS snapshot sharing fact was not collected")
        if resource.data[self.required_fact] is not True:
            return []
        return [
            Finding(
                id="AWSH-RDS-001",
                title=self.title,
                description="The manual snapshot grants public restore access; an actual copy or data read was not observed.",
                severity=Severity.HIGH,
                service="rds",
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={"snapshot_type": resource.resource_type, "restore_public": True},
                risk="Any AWS account may copy or restore this snapshot.",
                remediation=self.remediation,
                references=[
                    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.Public.html",
                    "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-share-snapshot.public.html",
                ],
            )
        ]


@dataclass(frozen=True)
class UnencryptedDBInstanceRule:
    number: int = 2
    required_fact: str = "storage_encrypted"
    title: str = "RDS database storage encryption is disabled"
    remediation: str = (
        "Review encryption requirements and plan an encrypted replacement or restore path for this database."
    )

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "rds" or resource.resource_type not in {"db-instance", "db-cluster"}:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("RDS DB instance encryption fact was not collected")
        if resource.data[self.required_fact] is not False:
            return []
        return [
            Finding(
                id="AWSH-RDS-002",
                title=self.title,
                description="This DB instance or DB cluster reports that its storage is not encrypted, not even with a key that AWS owns.",
                severity=Severity.MEDIUM,
                service="rds",
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={"storage_encrypted": False},
                risk="Data stored by this database lacks RDS storage encryption at rest.",
                remediation=self.remediation,
                references=[
                    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html"
                ],
            )
        ]


@dataclass(frozen=True)
class PubliclyAccessibleDBInstanceRule:
    number: int = 3
    required_fact: str = "publicly_accessible"
    title: str = "RDS DB instance public-access setting is enabled"
    remediation: str = (
        "Review intended connectivity and disable the public-access setting if it is unnecessary."
    )

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "rds" or resource.resource_type not in {
            "db-instance",
            "db-cluster-member",
        }:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("RDS DB instance public-access fact was not collected")
        if resource.data[self.required_fact] is not True:
            return []
        return [
            Finding(
                id="AWSH-RDS-003",
                title=self.title,
                description="The DB instance public-access setting is enabled; internet reachability was not verified.",
                severity=Severity.MEDIUM,
                service="rds",
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={"publicly_accessible": True},
                risk="A public-access configuration warrants review with subnet, route and security-group controls.",
                remediation=self.remediation,
                references=[
                    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"
                ],
            )
        ]


RDS_RULES = (
    PublicManualSnapshotRule(),
    UnencryptedDBInstanceRule(),
    PubliclyAccessibleDBInstanceRule(),
    FactRule(
        "rds",
        "db-instance",
        "RDS",
        4,
        Severity.MEDIUM,
        "minor_upgrades",
        "Database does not install minor upgrades by itself",
        "Automatic minor version upgrades are off for this DB instance. For Aurora every instance "
        "and the cluster have this setting, and only the one of the instance is read.",
        "Corrections of security holes in the database engine wait until somebody installs them.",
        "Turn on automatic minor version upgrades and choose a maintenance window that suits you.",
        "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/"
        "USER_UpgradeDBInstance.Upgrading.html",
        lambda value: {"automatic": False} if value == "manual" else None,
        also=("db-cluster-member",),
    ),
    FactRule(
        "rds",
        "db-instance",
        "RDS",
        5,
        Severity.LOW,
        "zones",
        "Database runs in one Availability Zone",
        "AWS reports no standby or reader in another Availability Zone.",
        "If this zone fails, the database is gone until the zone is back or a backup is "
        "restored. For a test database this can be fine.",
        "Use a Multi-AZ deployment for databases that must stay available.",
        "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html",
        lambda value: {"zones": value} if value == "one" else None,
        also=("db-cluster",),
    ),
)
