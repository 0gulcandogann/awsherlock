"""Regional EC2 inventory normalized without user data or instance secrets."""

from dataclasses import replace
from ipaddress import ip_address, ip_network
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    Once,
    collect_fact,
    error_message,
    items,
    side_by_side,
    text_field,
)
from awsherlock.collectors.pipeline_roles import InstanceProfiles, runs_as
from awsherlock.models import Resource


def name_fact(entry: dict) -> dict:
    """What people call it: its Name tag, or the name of a group. No other tag is kept."""
    tags = entry.get("Tags") if isinstance(entry.get("Tags"), list) else []
    named = [tag.get("Value") for tag in tags if isinstance(tag, dict) and tag.get("Key") == "Name"]
    name = entry.get("GroupName") or (named[0] if named else None)
    return {"name": name.strip()} if isinstance(name, str) and name.strip() else {}


def ingress_facts(entry: dict) -> dict:
    permissions = []
    for permission in items(entry, "IpPermissions"):
        if not isinstance(permission, dict):
            raise InvalidResponse()
        protocol = text_field(permission.get("IpProtocol"))
        start, end = permission.get("FromPort"), permission.get("ToPort")
        if protocol in {"tcp", "udp", "6", "17"} and (
            type(start) is not int or type(end) is not int or not 0 <= start <= end <= 65535
        ):
            raise InvalidResponse()
        cidrs = []
        for key, field in (("IpRanges", "CidrIp"), ("Ipv6Ranges", "CidrIpv6")):
            for item in items({key: permission.get(key, [])}, key):
                if not isinstance(item, dict):
                    raise InvalidResponse()
                try:
                    cidrs.append(str(ip_network(text_field(item.get(field)), strict=False)))
                except ValueError:
                    raise InvalidResponse() from None
        permissions.append({"protocol": protocol, "from": start, "to": end, "cidrs": cidrs})
    return {"ingress": permissions}


def instance_metadata_fact(entry: dict) -> dict:
    options = entry.get("MetadataOptions")
    if (
        not isinstance(options, dict)
        or options.get("HttpEndpoint") not in {"enabled", "disabled"}
        or options.get("HttpTokens") not in {"optional", "required"}
    ):
        raise InvalidResponse()
    return {"endpoint": options["HttpEndpoint"], "tokens": options["HttpTokens"]}


def instance_addresses_fact(entry: dict) -> list[str]:
    addresses = []
    if entry.get("PublicIpAddress"):
        addresses.append(entry["PublicIpAddress"])
    for interface in items(entry, "NetworkInterfaces"):
        if not isinstance(interface, dict):
            raise InvalidResponse()
        association = interface.get("Association", {})
        if not isinstance(association, dict):
            raise InvalidResponse()
        if association.get("PublicIp"):
            addresses.append(association["PublicIp"])
        for address in items({"v6": interface.get("Ipv6Addresses", [])}, "v6"):
            if not isinstance(address, dict):
                raise InvalidResponse()
            addresses.append(address.get("Ipv6Address"))
    try:
        parsed = [ip_address(text_field(address)) for address in addresses]
        return sorted(
            {str(address) for address in parsed if address.version == 4 or address.is_global}
        )
    except ValueError:
        raise InvalidResponse() from None


def instance_facts(entry: dict) -> dict:
    return {"metadata": instance_metadata_fact(entry), "addresses": instance_addresses_fact(entry)}


def volume_facts(entry: dict) -> dict:
    if type(entry.get("Encrypted")) is not bool:
        raise InvalidResponse()
    return {"encrypted": entry["Encrypted"]}


_PEERS = ("UserIdGroupPairs", "IpRanges", "Ipv6Ranges", "PrefixListIds")


def _all_traffic_with(rules: list, kind: str, key: str, value: Any) -> bool:
    """Whether there is one single rule, about all traffic, with this one peer."""
    if len(rules) != 1 or not isinstance(rules[0], dict) or rules[0].get("IpProtocol") != "-1":
        return False
    peers = [(name, peer) for name in _PEERS for peer in rules[0].get(name) or []]
    return len(peers) == 1 and peers[0][0] == kind and peers[0][1].get(key) == value


def default_group_fact(entry: dict) -> dict:
    """What the default security group of a VPC still allows."""
    inbound, outbound = items(entry, "IpPermissions"), items(entry, "IpPermissionsEgress")
    return {
        "vpc": text_field(entry.get("VpcId")),
        "inbound": len(inbound),
        "outbound": len(outbound),
        # As AWS creates it: its members reach each other, and they may connect to everything.
        "untouched": _all_traffic_with(inbound, "UserIdGroupPairs", "GroupId", entry.get("GroupId"))
        and _all_traffic_with(outbound, "IpRanges", "CidrIp", "0.0.0.0/0"),
    }


_ANYBODY = ("0.0.0.0/0", "::/0")
_REMOTE_ADMIN = (22, 3389)


def remote_admin_fact(entry: dict) -> dict:
    """Where a network ACL lets everybody reach SSH or RDP. The lowest rule that fits decides."""
    if type(entry.get("IsDefault")) is not bool:
        raise InvalidResponse()
    rules = []
    for rule in items(entry, "Entries"):
        if not isinstance(rule, dict) or type(rule.get("Egress")) is not bool:
            raise InvalidResponse()
        if rule["Egress"]:
            continue
        number, action = rule.get("RuleNumber"), rule.get("RuleAction")
        protocol, first, last = text_field(rule.get("Protocol")), 0, 65535
        if type(number) is not int or action not in {"allow", "deny"}:
            raise InvalidResponse()
        if protocol == "6":
            ports = rule.get("PortRange")
            first, last = (ports.get("From"), ports.get("To")) if ports else (None, None)
            if type(first) is not int or type(last) is not int:
                raise InvalidResponse()
        elif protocol != "-1":
            continue  # SSH and RDP are about TCP here.
        cidr = rule.get("CidrBlock") or rule.get("Ipv6CidrBlock")
        if cidr in _ANYBODY:
            rules.append((number, action, cidr, first, last))
    found = []
    for port in _REMOTE_ADMIN:
        for network in _ANYBODY:
            fitting = [
                (number, action)
                for number, action, cidr, first, last in rules
                if cidr == network and first <= port <= last
            ]
            if fitting and min(fitting)[1] == "allow":
                found.append({"port": port, "cidr": network, "rule": min(fitting)[0]})
    return {"default": entry["IsDefault"], "open": found}


def _covered_vpcs(client: Any) -> set[str]:
    """VPCs with an active flow log of their own."""
    return {
        text_field(log.get("ResourceId") if isinstance(log, dict) else None)
        for page in client.get_paginator("describe_flow_logs").paginate()
        for log in items(page, "FlowLogs")
        if log.get("FlowLogStatus") == "ACTIVE"
    }


def _read_settings(context: ScanContext, client: Any) -> CollectionResult:
    """What belongs to the region or its networks and not to a single machine."""

    def resource(kind: str, name: str, arn: str | None) -> Resource:
        return Resource(
            service="ec2",
            resource_type=kind,
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=arn,
        )

    def encrypted() -> bool:
        response = client.get_ebs_encryption_by_default()
        value = response.get("EbsEncryptionByDefault") if isinstance(response, dict) else None
        if type(value) is not bool:
            raise InvalidResponse()
        return value

    region = resource("regional-settings", f"ec2:{context.region}", None)
    result, logs = CollectionResult([region]), Once()
    collect_fact(
        result, region, "ebs_default_encryption", "get_ebs_encryption_by_default", encrypted
    )
    try:
        for page in client.get_paginator("describe_vpcs").paginate():
            for entry in items(page, "Vpcs"):
                name = text_field(entry.get("VpcId") if isinstance(entry, dict) else None)
                place = f"arn:{context.partition}:ec2:{context.region}:{context.account_id}"
                vpc = resource("vpc", name, f"{place}:vpc/{name}")
                vpc.data.update(name_fact(entry))
                result.resources.append(vpc)
                collect_fact(
                    result,
                    vpc,
                    "flow_logs",
                    "describe_flow_logs",
                    lambda: name in logs.get("vpcs", lambda: _covered_vpcs(client)),
                )
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "describe_vpcs", error_message(error)))
    try:
        for page in client.get_paginator("describe_network_acls").paginate():
            for entry in items(page, "NetworkAcls"):
                name = text_field(entry.get("NetworkAclId") if isinstance(entry, dict) else None)
                place = f"arn:{context.partition}:ec2:{context.region}:{context.account_id}"
                acl = resource("network-acl", name, f"{place}:network-acl/{name}")
                result.resources.append(acl)
                collect_fact(
                    result,
                    acl,
                    "remote_admin",
                    "describe_network_acls",
                    lambda: remote_admin_fact(entry),
                )
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "describe_network_acls", error_message(error)))
    return result


def _snapshot_is_public(client: Any, entry: dict) -> bool:
    """AWS lists only the public ones when asked so. Not everything that speaks its language does."""
    response = client.describe_snapshot_attribute(
        SnapshotId=text_field(entry.get("SnapshotId")), Attribute="createVolumePermission"
    )
    granted = items(response, "CreateVolumePermissions")
    return any(isinstance(grant, dict) and grant.get("Group") == "all" for grant in granted)


def _image_is_public(client: Any, entry: dict) -> bool:
    return entry.get("Public") is True


# Only the public ones are asked for. An account can have thousands of the others.
_PUBLIC_COPIES = (
    (
        "snapshot",
        "describe_snapshots",
        "Snapshots",
        "SnapshotId",
        {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]},
        _snapshot_is_public,
    ),
    (
        "image",
        "describe_images",
        "Images",
        "ImageId",
        {"Owners": ["self"], "Filters": [{"Name": "is-public", "Values": ["true"]}]},
        _image_is_public,
    ),
)


def _read_public_copies(context: ScanContext, client: Any) -> CollectionResult:
    """Snapshots and images that every AWS account can copy."""
    result = CollectionResult()
    for kind, method, key, id_key, only, is_public in _PUBLIC_COPIES:

        def read(entry: Any) -> CollectionResult:
            part, name = CollectionResult(), None
            try:
                if not isinstance(entry, dict):
                    raise InvalidResponse()
                name = text_field(entry.get(id_key))
                if not is_public(client, entry):
                    return part
                place = f"{context.region}:{context.account_id}"
                part.resources.append(
                    Resource(
                        service="ec2",
                        resource_type=kind,
                        account_id=context.account_id,
                        region=context.region,
                        resource_id=name,
                        resource_arn=f"arn:{context.partition}:ec2:{place}:{kind}/{name}",
                        data={**name_fact(entry), "public": True},
                    )
                )
            except AWS_ERRORS as error:
                part.issues.append(CollectionIssue(name, method, error_message(error)))
            return part

        entries = []
        try:
            for page in client.get_paginator(method).paginate(**only):
                entries += items(page, key)
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(None, method, error_message(error)))
        result.add(side_by_side(read, entries))
    return result


def collect_ec2(context: ScanContext) -> CollectionResult:
    result = CollectionResult()
    if context.region is None:
        result.issues.append(CollectionIssue(None, "Region", "Configure an AWS region for EC2"))
        return result
    try:
        client = context.client("ec2", region_name=context.region)
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(None, "EC2Client", error_message(error)))
        return result
    profiles = InstanceProfiles(context)
    for method, key, kind, id_key, normalize in (
        ("describe_security_groups", "SecurityGroups", "security-group", "GroupId", ingress_facts),
        ("describe_instances", "Reservations", "instance", "InstanceId", instance_facts),
        ("describe_volumes", "Volumes", "volume", "VolumeId", volume_facts),
    ):
        seen = set()
        try:
            for page in client.get_paginator(method).paginate():
                entries = items(page, key)
                if kind == "instance":
                    entries = [
                        entry
                        for reservation in entries
                        for entry in items(reservation, "Instances")
                    ]
                for entry in entries:
                    resource_id = None
                    try:
                        if not isinstance(entry, dict):
                            raise InvalidResponse()
                        resource_id = text_field(entry.get(id_key))
                        if resource_id in seen:
                            continue
                        seen.add(resource_id)
                        if (
                            kind == "instance"
                            and entry.get("State", {}).get("Name") == "terminated"
                        ):
                            continue
                        resource = Resource(
                            service="ec2",
                            resource_type=kind,
                            account_id=context.account_id,
                            region=context.region,
                            resource_id=resource_id,
                            resource_arn=f"arn:{context.partition}:ec2:{context.region}:{context.account_id}:{kind}/{resource_id}",
                            data=name_fact(entry),
                        )
                        result.resources.append(resource)
                        if kind == "instance":
                            collect_fact(
                                result,
                                resource,
                                "metadata",
                                "describe_instances.metadata",
                                lambda: instance_metadata_fact(entry),
                            )
                            collect_fact(
                                result,
                                resource,
                                "addresses",
                                "describe_instances.addresses",
                                lambda: instance_addresses_fact(entry),
                            )
                            try:
                                edges = [
                                    runs_as(resource, role, "GetInstanceProfile")
                                    for role in profiles.read(entry)
                                ]
                            except AWS_ERRORS as error:
                                result.issues.append(
                                    CollectionIssue(
                                        resource_id, "GetInstanceProfile", error_message(error)
                                    )
                                )
                            else:
                                result.relationship_observations += filter(None, edges)
                        else:
                            fact = "ingress" if kind == "security-group" else "encrypted"
                            collect_fact(
                                result, resource, fact, method, lambda: normalize(entry)[fact]
                            )
                        if kind == "security-group" and entry.get("GroupName") == "default":
                            # Of its own kind, so that scans from before stay complete.
                            default = replace(
                                resource, resource_type="default-security-group", data={}
                            )
                            result.resources.append(default)
                            collect_fact(
                                result,
                                default,
                                "default_rules",
                                method,
                                lambda: default_group_fact(entry),
                            )
                    except AWS_ERRORS as error:
                        result.issues.append(
                            CollectionIssue(resource_id, method, error_message(error))
                        )
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(None, method, error_message(error)))
    result.add(_read_settings(context, client))
    result.add(_read_public_copies(context, client))
    return result
