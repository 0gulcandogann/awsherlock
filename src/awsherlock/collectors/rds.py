"""Read account-owned RDS snapshots, DB instances and DB clusters."""

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    text_field,
)
from awsherlock.models import Resource

SNAPSHOT_KINDS = (
    (
        "db-snapshot",
        "describe_db_snapshots",
        "DBSnapshots",
        "DBSnapshotIdentifier",
        "DBSnapshotArn",
        "describe_db_snapshot_attributes",
        "DBSnapshotAttributesResult",
        "DBSnapshotAttributes",
        "DBSnapshotIdentifier",
        "DescribeDBSnapshots",
        "DescribeDBSnapshotAttributes",
    ),
    (
        "db-cluster-snapshot",
        "describe_db_cluster_snapshots",
        "DBClusterSnapshots",
        "DBClusterSnapshotIdentifier",
        "DBClusterSnapshotArn",
        "describe_db_cluster_snapshot_attributes",
        "DBClusterSnapshotAttributesResult",
        "DBClusterSnapshotAttributes",
        "DBClusterSnapshotIdentifier",
        "DescribeDBClusterSnapshots",
        "DescribeDBClusterSnapshotAttributes",
    ),
)


def _restore_public(response: object, result_key: str, attributes_key: str) -> bool:
    if not isinstance(response, dict) or not isinstance(response.get(result_key), dict):
        raise InvalidResponse()
    attributes = items(response[result_key], attributes_key)
    restore = [
        entry
        for entry in attributes
        if isinstance(entry, dict) and entry.get("AttributeName") == "restore"
    ]
    if len(restore) != 1 or not isinstance(restore[0].get("AttributeValues"), list):
        raise InvalidResponse()
    values = restore[0]["AttributeValues"]
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise InvalidResponse()
    return "all" in values


def _rds_instance_engine(engine: str) -> bool:
    return engine in {"mysql", "mariadb", "postgres"} or engine.startswith(
        ("db2-", "oracle-", "sqlserver-", "custom-oracle-", "custom-sqlserver-")
    )


def _database(entry: object, prefix: str, kind: str, context: ScanContext) -> tuple[str, str]:
    """The name and ARN of an instance or cluster that belongs to this account and region."""
    if not isinstance(entry, dict):
        raise InvalidResponse()
    name = text_field(entry.get(f"{prefix}Identifier"))
    arn = text_field(entry.get(f"{prefix}Arn"))
    if arn.split(":", 6) != [
        "arn",
        context.partition,
        "rds",
        context.region,
        context.account_id,
        kind,
        name,
    ]:
        raise InvalidResponse()
    return name, arn


def _flag(entry: dict, key: str) -> bool:
    if type(entry.get(key)) is not bool:
        raise InvalidResponse()
    return entry[key]


def _encrypted(entry: dict) -> bool:
    # With a key that AWS owns, StorageEncrypted is false although the storage is encrypted.
    return _flag(entry, "StorageEncrypted") or entry.get("StorageEncryptionType") == "sse-rds"


def _zones(entry: dict) -> str:
    return "several" if _flag(entry, "MultiAZ") else "one"


def _minor_upgrades(entry: dict) -> str:
    return "automatic" if _flag(entry, "AutoMinorVersionUpgrade") else "manual"


def _collect_databases(
    client: object, context: ScanContext, result: CollectionResult, *, clusters: bool
) -> None:
    """DB instances, or the DB clusters that some of them belong to."""
    operation = "DescribeDBClusters" if clusters else "DescribeDBInstances"
    method = "describe_db_clusters" if clusters else "describe_db_instances"
    prefix, arn_kind = ("DBCluster", "cluster") if clusters else ("DBInstance", "db")
    seen: set[str] = set()
    try:
        for page in client.get_paginator(method).paginate():
            for entry in items(page, f"{prefix}s"):
                resource_id: str | None = None
                try:
                    if isinstance(entry, dict) and isinstance(
                        entry.get(f"{prefix}Identifier"), str
                    ):
                        resource_id = f"db-{prefix[2:].lower()}:{entry[f'{prefix}Identifier']}"
                    name, arn = _database(entry, prefix, arn_kind, context)
                    engine = text_field(entry.get("Engine"))
                    if name in seen:
                        raise InvalidResponse()
                    seen.add(name)
                    if engine.startswith(("docdb", "neptune")):
                        continue  # The same requests list them, but they are other services.
                    aurora = engine.startswith("aurora")
                    if not aurora and not _rds_instance_engine(engine):
                        raise InvalidResponse()
                    kind = "db-cluster" if clusters else "db-instance"
                    if not clusters and (aurora or entry.get("DBClusterIdentifier") is not None):
                        kind = "db-cluster-member"  # Its storage and zones are the cluster's.
                    resource_id = f"{kind}:{name}"
                    resource = Resource(
                        service="rds",
                        resource_type=kind,
                        account_id=context.account_id,
                        region=context.region,
                        resource_id=resource_id,
                        resource_arn=arn,
                    )
                    result.resources.append(resource)
                    facts = {}
                    if kind != "db-cluster-member":
                        facts |= {"storage_encrypted": _encrypted, "zones": _zones}
                    if not clusters:
                        facts["publicly_accessible"] = lambda one: _flag(one, "PubliclyAccessible")
                        facts["minor_upgrades"] = _minor_upgrades
                    if engine.startswith("custom-"):  # RDS Custom has neither setting.
                        resource.data.update(zones="unsupported", minor_upgrades="unsupported")
                        facts = {
                            key: read for key, read in facts.items() if key not in resource.data
                        }
                    for fact, read in facts.items():
                        collect_fact(
                            result, resource, fact, operation, lambda read=read: read(entry)
                        )
                except AWS_ERRORS as error:
                    result.issues.append(
                        CollectionIssue(resource_id, operation, error_message(error))
                    )
        result.completed_operations.append(operation)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, operation, error_message(error)))


def collect_rds(context: ScanContext) -> CollectionResult:
    result = CollectionResult()
    if context.region is None:
        result.issues.append(CollectionIssue(None, "Region", "Configure an AWS region for RDS"))
        return result
    try:
        client = context.client("rds", region_name=context.region)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "RDSClient", error_message(error)))
        return result
    for (
        kind,
        list_method,
        list_key,
        id_key,
        arn_key,
        attributes_method,
        result_key,
        attributes_key,
        request_key,
        list_operation,
        attributes_operation,
    ) in SNAPSHOT_KINDS:
        try:
            pages = client.get_paginator(list_method).paginate(SnapshotType="manual")
            for page in pages:
                for snapshot in items(page, list_key):
                    try:
                        if not isinstance(snapshot, dict):
                            raise InvalidResponse()
                        name = text_field(snapshot.get(id_key))
                        arn = text_field(snapshot.get(arn_key))
                        arn_parts = arn.split(":", 6)
                        if (
                            len(arn_parts) != 7
                            or arn_parts[0] != "arn"
                            or arn_parts[1] != context.partition
                            or arn_parts[2] != "rds"
                            or arn_parts[3] != context.region
                            or arn_parts[4] != context.account_id
                            or arn_parts[5]
                            != ("snapshot" if kind == "db-snapshot" else "cluster-snapshot")
                            or arn_parts[6] != name
                        ):
                            raise InvalidResponse()
                        resource = Resource(
                            service="rds",
                            resource_type=kind,
                            account_id=context.account_id,
                            region=context.region,
                            resource_id=f"{kind}:{name}",
                            resource_arn=arn,
                        )
                        result.resources.append(resource)

                        def read_attributes():
                            response = getattr(client, attributes_method)(**{request_key: name})
                            return _restore_public(response, result_key, attributes_key)

                        collect_fact(
                            result,
                            resource,
                            "restore_public",
                            attributes_operation,
                            read_attributes,
                        )
                    except AWS_ERRORS as error:
                        result.issues.append(
                            CollectionIssue(None, list_operation, error_message(error))
                        )
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(None, list_operation, error_message(error)))
    _collect_databases(client, context, result, clusters=False)
    _collect_databases(client, context, result, clusters=True)
    return result
