"""Write down how to correct a finding. AWSherlock never runs any of it.

Each step is an AWS operation with its parameters, so tests can hold it against AWS's own
definitions and against an emulator. Names come from the scanned account and may be chosen by
other people; a name that could mean something to a shell gets no command.
"""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
import re
from typing import Any

from botocore import xform_name

from awsherlock.costs import COSTS
from awsherlock.models import Finding
from awsherlock.services import SERVICES

_VALUE = re.compile(r"[A-Za-z0-9_+=,.@:/ -]{1,1024}")
_BARE = re.compile(r"[A-Za-z0-9_.:/][A-Za-z0-9_.:/-]*")
_CLI_NAMES = {"s3": "s3api"}


class UnsafeName(ValueError):
    """A resource name that must not be put into a command."""


@dataclass(frozen=True)
class Call:
    """One AWS operation. Words in capitals, such as YOUR-RANGE, are for the person to fill in."""

    service: str
    operation: str
    params: dict[str, Any] = field(default_factory=dict)
    region: str | None = None

    def command(self) -> str:
        words = ["aws", _CLI_NAMES.get(self.service, self.service), xform_name(self.operation, "-")]
        for name, value in self.params.items():
            option = f"--{xform_name(name, '-')}"
            if isinstance(value, bool):
                words.append(option if value else option.replace("--", "--no-", 1))
            elif isinstance(value, list):
                words += [option, *(_quoted(_shorthand(item)) for item in value)]
            else:
                words += [option, _quoted(_shorthand(value))]
        if self.region:
            words += ["--region", _quoted(self.region)]
        return " ".join(words)


@dataclass(frozen=True)
class Fix:
    """Without a change, the steps say what a person has to decide."""

    careful: str = ""
    cost: str = ""  # What AWS charges from then on, if anything.
    check: tuple[Call, ...] = ()
    change: tuple[Call, ...] = ()
    undo: tuple[Call, ...] = ()
    terraform: str = ""
    steps: tuple[str, ...] = ()


def _plain(value: str) -> str:
    if not _VALUE.fullmatch(value):
        raise UnsafeName(value)
    return value


def _shorthand(value: Any, *, inner: bool = False) -> str:
    """The AWS CLI's short form, which bash and PowerShell read the same way."""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, dict):
        text = ",".join(f"{key}={_shorthand(item, inner=True)}" for key, item in value.items())
        return f"{{{text}}}" if inner else text
    if isinstance(value, list):
        return f"[{','.join(_shorthand(item, inner=True) for item in value)}]"
    return _plain(str(value))


def _quoted(text: str) -> str:
    return text if _BARE.fullmatch(text) else f'"{text}"'


def _label(name: str) -> str:
    """A Terraform label made from a resource name."""
    label = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_").lower() or "this"
    return label if label[0].isalpha() else f"r_{label}"


def _public_access(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)
    settings = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    before = finding.evidence.get("public_access_block")
    undo = (
        Call(
            "s3",
            "PutPublicAccessBlock",
            {
                "Bucket": bucket,
                "PublicAccessBlockConfiguration": {
                    name: bool(before.get(name)) for name in settings
                },
            },
            finding.region,
        )
        if isinstance(before, dict)
        else Call("s3", "DeletePublicAccessBlock", {"Bucket": bucket}, finding.region)
    )
    return Fix(
        careful="A website or download that is meant to be public stops working.",
        check=(
            Call("s3", "GetBucketPolicyStatus", {"Bucket": bucket}, finding.region),
            Call("s3", "GetBucketAcl", {"Bucket": bucket}, finding.region),
        ),
        change=(
            Call(
                "s3",
                "PutPublicAccessBlock",
                {
                    "Bucket": bucket,
                    "PublicAccessBlockConfiguration": dict.fromkeys(settings, True),
                },
                finding.region,
            ),
        ),
        undo=(undo,),
        terraform=f"""resource "aws_s3_bucket_public_access_block" "{_label(bucket)}" {{
  bucket                  = "{bucket}"
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}}""",
    )


def _bucket_encryption(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)
    rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    return Fix(
        careful="It applies to new objects only. Use SSE-KMS instead if you need your own key.",
        check=(Call("s3", "GetBucketEncryption", {"Bucket": bucket}, finding.region),),
        change=(
            Call(
                "s3",
                "PutBucketEncryption",
                {"Bucket": bucket, "ServerSideEncryptionConfiguration": {"Rules": [rule]}},
                finding.region,
            ),
        ),
        terraform=f"""resource "aws_s3_bucket_server_side_encryption_configuration" "{_label(bucket)}" {{
  bucket = "{bucket}"
  rule {{
    apply_server_side_encryption_by_default {{
      sse_algorithm = "AES256"
    }}
  }}
}}""",
    )


def _bucket_versioning(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)

    def put(status: str) -> Call:
        params = {"Bucket": bucket, "VersioningConfiguration": {"Status": status}}
        return Call("s3", "PutBucketVersioning", params, finding.region)

    return Fix(
        careful="Old versions stay until something removes them. Add a lifecycle rule for that.",
        check=(Call("s3", "GetBucketLifecycleConfiguration", {"Bucket": bucket}, finding.region),),
        change=(put("Enabled"),),
        undo=(put("Suspended"),),
        terraform=f"""resource "aws_s3_bucket_versioning" "{_label(bucket)}" {{
  bucket = "{bucket}"
  versioning_configuration {{
    status = "Enabled"
  }}
}}""",
    )


def _bucket_logging(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)
    target = {"TargetBucket": "YOUR-LOG-BUCKET", "TargetPrefix": f"{bucket}/"}
    return Fix(
        careful="The log bucket must be another bucket in the same region and account, and its policy "
        "must let logging.s3.amazonaws.com write to it.",
        check=(Call("s3", "GetBucketLogging", {"Bucket": bucket}, finding.region),),
        change=(
            Call(
                "s3",
                "PutBucketLogging",
                {"Bucket": bucket, "BucketLoggingStatus": {"LoggingEnabled": target}},
                finding.region,
            ),
        ),
        terraform=f"""resource "aws_s3_bucket_logging" "{_label(bucket)}" {{
  bucket        = "{bucket}"
  target_bucket = "YOUR-LOG-BUCKET"
  target_prefix = "{bucket}/"
}}""",
    )


def _bucket_policy(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)
    fix = _public_access(replace(finding, evidence={}))
    look = Call("s3", "GetBucketPolicy", {"Bucket": bucket}, finding.region)
    return replace(
        fix,
        check=(look, *fix.check[:1]),
        undo=(),
        steps=(
            "The command stops public access at once, but the policy still says public, so this "
            "finding stays until you name the principals in the policy.",
        ),
    )


def _bucket_acl(finding: Finding) -> Fix:
    """Block Public Access makes the ACL count for nothing, and can be taken back."""
    bucket = _plain(finding.resource_id)
    fix = _public_access(replace(finding, evidence={}))
    look = Call("s3", "GetBucketAcl", {"Bucket": bucket}, finding.region)
    before = Call("s3", "GetPublicAccessBlock", {"Bucket": bucket}, finding.region)
    return replace(fix, check=(look, before), undo=())


def _tls_only(finding: Finding) -> Fix:
    bucket = _plain(finding.resource_id)
    return Fix(
        careful="A new bucket policy replaces the old one, so keep the statements that are there. "
        "Clients that still use http:// stop working.",
        check=(Call("s3", "GetBucketPolicy", {"Bucket": bucket}, finding.region),),
        steps=(
            "Open the bucket policy: S3 console, Permissions, Bucket policy.",
            "Add the statement below to those that are there, or use it alone if there is none.",
        ),
        terraform=f"""# Add your other statements to this policy.
resource "aws_s3_bucket_policy" "{_label(bucket)}" {{
  bucket = "{bucket}"
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid       = "OnlyWithTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        "{_plain(finding.resource_arn or "")}",
        "{_plain(finding.resource_arn or "")}/*",
      ]
      Condition = {{ Bool = {{ "aws:SecureTransport" = "false" }} }}
    }}]
  }})
}}""",
    )


def _analyzer(finding: Finding) -> Fix:
    name = {"analyzerName": "external-access"}
    return Fix(
        careful="Only this type is free. Those for unused and internal access are not.",
        check=(Call("accessanalyzer", "ListAnalyzers", {}, finding.region),),
        change=(
            Call("accessanalyzer", "CreateAnalyzer", {**name, "type": "ACCOUNT"}, finding.region),
        ),
        undo=(Call("accessanalyzer", "DeleteAnalyzer", name, finding.region),),
        terraform="""resource "aws_accessanalyzer_analyzer" "external_access" {
  analyzer_name = "external-access"
  type          = "ACCOUNT"
}""",
    )


def _user_policies(finding: Finding) -> tuple[Call, ...]:
    user = {"UserName": _plain(finding.resource_id)}
    return (Call("iam", "ListAttachedUserPolicies", user), Call("iam", "ListUserPolicies", user))


def _role(finding: Finding) -> tuple[Call, ...]:
    return (Call("iam", "GetRole", {"RoleName": _plain(finding.resource_id)}),)


def _open_ports(finding: Finding) -> Fix:
    group = _plain(finding.resource_id)
    permissions, allowed = [], []
    for rule in finding.evidence["ingress"]:
        ports = {} if rule["protocol"] == "-1" else {"FromPort": rule["from"], "ToPort": rule["to"]}
        ranges = {}
        if "0.0.0.0/0" in rule["cidrs"]:
            ranges["IpRanges"] = [{"CidrIp": "0.0.0.0/0"}]
        if "::/0" in rule["cidrs"]:
            ranges["Ipv6Ranges"] = [{"CidrIpv6": "::/0"}]
        base = {"IpProtocol": rule["protocol"], **ports}
        permissions.append({**base, **ranges})
        allowed.append({**base, "IpRanges": [{"CidrIp": "YOUR-RANGE/32"}]})

    def call(operation: str, rules: list[dict]) -> Call:
        params = {"GroupId": group, "IpPermissions": rules}
        return Call("ec2", operation, params, finding.region)

    first = finding.evidence["ingress"][0]
    ports = (
        ""
        if first["protocol"] == "-1"
        else f"\n  from_port         = {first['from']}\n  to_port           = {first['to']}"
    )
    return Fix(
        careful="Add your own range first, or you may lock yourself out. Session Manager needs no "
        "open port at all.",
        check=(
            Call(
                "ec2",
                "DescribeNetworkInterfaces",
                {"Filters": [{"Name": "group-id", "Values": [group]}]},
                finding.region,
            ),
        ),
        change=(
            call("AuthorizeSecurityGroupIngress", allowed),
            call("RevokeSecurityGroupIngress", permissions),
        ),
        undo=(call("AuthorizeSecurityGroupIngress", permissions),),
        terraform=f"""resource "aws_vpc_security_group_ingress_rule" "{_label(group)}" {{
  security_group_id = "{group}"
  ip_protocol       = "{first["protocol"]}"{ports}
  cidr_ipv4         = "YOUR-RANGE/32"
}}""",
    )


def _imds(finding: Finding) -> Fix:
    instance = _plain(finding.resource_id)

    def call(tokens: str) -> Call:
        params = {"InstanceId": instance, "HttpTokens": tokens, "HttpEndpoint": "enabled"}
        return Call("ec2", "ModifyInstanceMetadataOptions", params, finding.region)

    return Fix(
        careful="Old SDKs and scripts that read metadata without a token stop working. In "
        "CloudWatch, the metric MetadataNoToken shows whether anything still does.",
        check=(Call("ec2", "DescribeInstances", {"InstanceIds": [instance]}, finding.region),),
        change=(call("required"),),
        undo=(call("optional"),),
        terraform="""# In the aws_instance resource:
metadata_options {
  http_endpoint = "enabled"
  http_tokens   = "required"
}""",
    )


def _public_address(finding: Finding) -> Fix:
    return Fix(
        check=(
            Call(
                "ec2",
                "DescribeInstances",
                {"InstanceIds": [_plain(finding.resource_id)]},
                finding.region,
            ),
        ),
        steps=(
            "Decide whether anything on the internet has to reach this instance directly.",
            "If not, put a load balancer in front, or use Session Manager to sign in.",
            "Then start a replacement in a private subnet. An automatic public address cannot be "
            "removed from a running instance in every case; an Elastic IP can be released.",
        ),
    )


def _encrypt_new_volumes(finding: Finding) -> Fix:
    def call(operation: str) -> Call:
        return Call("ec2", operation, {}, finding.region)

    return Fix(
        careful="Volumes that exist stay as they are. Sharing a snapshot with another account "
        "needs a customer managed key from then on.",
        check=(call("GetEbsEncryptionByDefault"),),
        change=(call("EnableEbsEncryptionByDefault"),),
        undo=(call("DisableEbsEncryptionByDefault"),),
        terraform='resource "aws_ebs_encryption_by_default" "this" {\n  enabled = true\n}',
    )


def _volume(finding: Finding) -> Fix:
    volume = {"VolumeIds": [_plain(finding.resource_id)]}
    return Fix(
        careful="An existing volume cannot be encrypted. It has to be replaced, and its instance "
        "stops for a while.",
        check=(Call("ec2", "DescribeVolumes", volume, finding.region),),
        steps=(
            "Make a snapshot of the volume, and copy the snapshot with encryption.",
            "Create a volume from the copy in the same Availability Zone.",
            "Stop the instance, swap the volumes under the same device name, and start it again.",
            "Delete the old volume and the snapshot that is not encrypted once everything works.",
        ),
    )


def _identity(finding: Finding) -> tuple[str, str, str]:
    """Kind, CLI parameter and name of an IAM user, role or group."""
    kind = (finding.resource_arn or "").split(":")[-1].split("/")[0]
    if kind not in ("user", "role", "group"):
        raise UnsafeName(finding.resource_id)
    return kind, f"{kind.title()}Name", _plain(finding.resource_id)


def _administrator(finding: Finding) -> Fix:
    kind, parameter, name = _identity(finding)
    policies = [_plain(arn) for arn in finding.evidence["attached"]]
    title = kind.title()

    def calls(verb: str) -> tuple[Call, ...]:
        return tuple(
            Call("iam", f"{verb}{title}Policy", {parameter: name, "PolicyArn": arn})
            for arn in policies
        )

    return Fix(
        careful="Attach a narrow policy first. Whatever uses this identity loses every permission "
        "that only this policy gave.",
        check=(
            Call(
                "iam", "GenerateServiceLastAccessedDetails", {"Arn": _plain(finding.resource_arn)}
            ),
            Call("iam", f"ListAttached{title}Policies", {parameter: name}),
        ),
        change=(
            Call("iam", f"Attach{title}Policy", {parameter: name, "PolicyArn": "YOUR-POLICY-ARN"}),
            *calls("Detach"),
        ),
        undo=calls("Attach"),
        terraform=f"""# Remove the attachment of {policies[0].split("/")[-1]} and add:
resource "aws_iam_{kind}_policy_attachment" "{_label(name)}" {{
  {kind.ljust(10)} = "{name}"
  policy_arn = "YOUR-POLICY-ARN"
}}""",
    )


def _access_key(finding: Finding) -> Fix:
    user = _plain(finding.resource_id.rpartition("/")[0])

    def call(status: str) -> Call:
        params = {"UserName": user, "AccessKeyId": "ACCESS-KEY-ID", "Status": status}
        return Call("iam", "UpdateAccessKey", params)

    return Fix(
        careful="Programs that still use this key stop working. Deactivate first and delete it a "
        "few weeks later. AWSherlock does not store key IDs, so take it from the first command.",
        check=(
            Call("iam", "ListAccessKeys", {"UserName": user}),
            Call("iam", "GetAccessKeyLastUsed", {"AccessKeyId": "ACCESS-KEY-ID"}),
        ),
        change=(call("Inactive"),),
        undo=(call("Active"),),
    )


def _tag(key: str, value: str) -> Callable[[Finding], Fix]:
    def write(finding: Finding) -> Fix:
        kind, parameter, name = _identity(finding)
        if kind == "group":
            return Fix(steps=("IAM groups cannot have tags. Use the identity inventory instead.",))
        params = {parameter: name, "Tags": [{"Key": key, "Value": value}]}
        return Fix(
            check=(Call("iam", f"List{kind.title()}Tags", {parameter: name}),),
            change=(Call("iam", f"Tag{kind.title()}", params),),
            undo=(Call("iam", f"Untag{kind.title()}", {parameter: name, "TagKeys": [key]}),),
            terraform=f'# In the aws_iam_{kind} resource:\ntags = {{\n  {key} = "{value}"\n}}',
        )

    return write


def _function_url(finding: Finding) -> Fix:
    functions = [_plain(url["arn"]) for url in finding.evidence["urls"]]

    def calls(auth: str) -> tuple[Call, ...]:
        return tuple(
            Call(
                "lambda",
                "UpdateFunctionUrlConfig",
                {"FunctionName": arn, "AuthType": auth},
                finding.region,
            )
            for arn in functions
        )

    return Fix(
        careful="Callers must sign their requests afterwards. A webhook from another company "
        "usually cannot; check its signature in the function instead and keep the role narrow.",
        check=tuple(
            Call("lambda", "GetFunctionUrlConfig", {"FunctionName": arn}, finding.region)
            for arn in functions
        ),
        change=calls("AWS_IAM"),
        undo=calls("NONE"),
        terraform=f"""resource "aws_lambda_function_url" "{_label(finding.resource_id)}" {{
  function_name      = "{_plain(finding.resource_id)}"
  authorization_type = "AWS_IAM"
}}""",
    )


def _trail(**settings: bool) -> Callable[[Finding], Fix]:
    options = {
        "EnableLogFileValidation": "enable_log_file_validation",
        "IsMultiRegionTrail": "is_multi_region_trail",
        "IncludeGlobalServiceEvents": "include_global_service_events",
    }

    def write(finding: Finding) -> Fix:
        name = _plain(finding.resource_arn or finding.resource_id)
        lines = "\n".join(f"{options[key].ljust(29)} = true" for key in settings)
        return Fix(
            careful=(
                "More regions mean more log data and storage."
                if "IsMultiRegionTrail" in settings
                else ""
            ),
            check=(Call("cloudtrail", "GetTrail", {"Name": name}, finding.region),),
            change=(Call("cloudtrail", "UpdateTrail", {"Name": name, **settings}, finding.region),),
            terraform=f"# In the aws_cloudtrail resource:\n{lines}",
        )

    return write


def _key_rotation(finding: Finding) -> Fix:
    params = {"KeyId": _plain(finding.resource_id)}
    return Fix(
        careful="Old data stays readable. Each rotation can add to the monthly price of the key.",
        check=(Call("kms", "GetKeyRotationStatus", params, finding.region),),
        change=(Call("kms", "EnableKeyRotation", params, finding.region),),
        undo=(Call("kms", "DisableKeyRotation", params, finding.region),),
        terraform="# In the aws_kms_key resource:\nenable_key_rotation = true",
    )


def _public_snapshot(finding: Finding) -> Fix:
    kind, _, name = finding.resource_id.partition(":")
    cluster = "Cluster" if "cluster" in kind else ""
    target = {f"DB{cluster}SnapshotIdentifier": _plain(name)}

    def call(change: str) -> Call:
        params = {**target, "AttributeName": "restore", change: ["all"]}
        return Call("rds", f"ModifyDB{cluster}SnapshotAttribute", params, finding.region)

    return Fix(
        careful="Anybody may already have copied it. Treat the data as seen and rotate what it "
        "contains.",
        check=(Call("rds", f"DescribeDB{cluster}SnapshotAttributes", target, finding.region),),
        change=(call("ValuesToRemove"),),
    )


def _database(finding: Finding) -> tuple[Call, ...]:
    kind, _, name = finding.resource_id.partition(":")
    prefix = "DBCluster" if kind == "db-cluster" else "DBInstance"
    return (
        Call("rds", f"Describe{prefix}s", {f"{prefix}Identifier": _plain(name)}, finding.region),
    )


def _minor_upgrades(finding: Finding) -> Fix:
    kind, _, name = finding.resource_id.partition(":")
    careful = (
        "If an upgrade is due, the next maintenance window installs it, and the database is away "
        "for some minutes."
    )
    if kind == "db-cluster-member":
        return Fix(
            careful=careful,
            check=_database(finding),
            steps=(
                "Aurora: turn it on for every instance of the cluster and for the cluster itself.",
                "Multi-AZ DB cluster: turn it on for the cluster. Its instances follow.",
            ),
            terraform="# In aws_rds_cluster_instance, or in aws_rds_cluster for a Multi-AZ DB "
            "cluster:\nauto_minor_version_upgrade = true",
        )

    def call(on: bool) -> Call:
        params = {"DBInstanceIdentifier": _plain(name), "AutoMinorVersionUpgrade": on}
        return Call("rds", "ModifyDBInstance", params, finding.region)

    return Fix(
        careful=careful,
        check=_database(finding),
        change=(call(True),),
        undo=(call(False),),
        terraform="# In the aws_db_instance resource:\nauto_minor_version_upgrade = true",
    )


def _second_zone(finding: Finding) -> Fix:
    kind, _, name = finding.resource_id.partition(":")
    if kind == "db-cluster":
        return Fix(
            check=_database(finding),
            steps=(
                "Add a reader to the cluster in another Availability Zone.",
                "Aurora makes it the writer if the first one fails.",
            ),
        )

    def call(several: bool) -> Call:
        params = {"DBInstanceIdentifier": _plain(name), "MultiAZ": several}
        return Call("rds", "ModifyDBInstance", params, finding.region)

    return Fix(
        careful="It happens in the next maintenance window. Afterwards every write also goes to "
        "the standby, which takes a little longer.",
        check=_database(finding),
        change=(call(True),),
        undo=(call(False),),
        terraform="# In the aws_db_instance resource:\nmulti_az = true",
    )


def _public_database(finding: Finding) -> Fix:
    target = {"DBInstanceIdentifier": _plain(finding.resource_id.partition(":")[2])}

    def call(public: bool) -> Call:
        params = {**target, "PubliclyAccessible": public, "ApplyImmediately": True}
        return Call("rds", "ModifyDBInstance", params, finding.region)

    return Fix(
        careful="Clients outside the VPC lose their connection.",
        check=_database(finding),
        change=(call(False),),
        undo=(call(True),),
        terraform="# In the aws_db_instance resource:\npublicly_accessible = false",
    )


def _guardduty(finding: Finding) -> Fix:
    return Fix(
        check=(Call("guardduty", "ListDetectors", {}, finding.region),),
        change=(Call("guardduty", "CreateDetector", {"Enable": True}, finding.region),),
        terraform='resource "aws_guardduty_detector" "this" {\n  enable = true\n}',
    )


def _table_recovery(finding: Finding) -> Fix:
    table = _plain(finding.resource_id.removeprefix("table:"))

    def call(enabled: bool) -> Call:
        setting = {"PointInTimeRecoveryEnabled": enabled}
        params = {"TableName": table, "PointInTimeRecoverySpecification": setting}
        return Call("dynamodb", "UpdateContinuousBackups", params, finding.region)

    return Fix(
        check=(
            Call("dynamodb", "DescribeContinuousBackups", {"TableName": table}, finding.region),
        ),
        change=(call(True),),
        undo=(call(False),),
        terraform="# In the aws_dynamodb_table resource:\npoint_in_time_recovery {\n  enabled = true\n}",
    )


def _private_builds(finding: Finding) -> Fix:
    arn = _plain(finding.resource_arn or "")

    def call(visibility: str) -> Call:
        params = {"projectArn": arn, "projectVisibility": visibility}
        return Call("codebuild", "UpdateProjectVisibility", params, finding.region)

    return Fix(
        careful="Links to public build results stop working.",
        check=(
            Call(
                "codebuild",
                "BatchGetProjects",
                {"names": [_plain(finding.resource_id)]},
                finding.region,
            ),
        ),
        change=(call("PRIVATE"),),
        undo=(call("PUBLIC_READ"),),
        terraform='# In the aws_codebuild_project resource:\nproject_visibility = "PRIVATE"',
    )


def _flow_log(finding: Finding) -> Fix:
    vpc = _plain(finding.resource_id)
    where = "arn:aws:s3:::YOUR-LOG-BUCKET"
    return Fix(
        careful="A default VPC that nobody " "uses is better deleted.",
        check=(
            Call(
                "ec2",
                "DescribeNetworkInterfaces",
                {"Filters": [{"Name": "vpc-id", "Values": [vpc]}]},
                finding.region,
            ),
        ),
        change=(
            Call(
                "ec2",
                "CreateFlowLogs",
                {
                    "ResourceIds": [vpc],
                    "ResourceType": "VPC",
                    "TrafficType": "ALL",
                    "LogDestinationType": "s3",
                    "LogDestination": where,
                },
                finding.region,
            ),
        ),
        undo=(Call("ec2", "DeleteFlowLogs", {"FlowLogIds": ["YOUR-FLOW-LOG-ID"]}, finding.region),),
        terraform=f"""resource "aws_flow_log" "{_label(vpc)}" {{
  vpc_id               = "{vpc}"
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "{where}"
}}""",
    )


def _default_group(finding: Finding) -> Fix:
    group, facts = _plain(finding.resource_id), finding.evidence["default_rules"]
    vpc = _plain(facts["vpc"])
    look = Call(
        "ec2",
        "DescribeNetworkInterfaces",
        {"Filters": [{"Name": "group-id", "Values": [group]}]},
        finding.region,
    )
    parts = {
        "careful": "Whatever still uses this group loses its connections. Move it to a group of "
        "its own first.",
        "terraform": f"""# Without rules in it, Terraform removes all that are there.
resource "aws_default_security_group" "{_label(vpc)}" {{
  vpc_id = "{vpc}"
}}""",
    }
    if not facts["untouched"]:
        rules = {"Filters": [{"Name": "group-id", "Values": [group]}]}
        return Fix(
            check=(look, Call("ec2", "DescribeSecurityGroupRules", rules, finding.region)),
            steps=(
                "Somebody changed the rules of this group, so find out first who relies on them.",
                "Move everything that uses it to a group of its own.",
                "Then remove every inbound and outbound rule.",
            ),
            **parts,
        )

    def call(operation: str, peer: dict) -> Call:
        params = {"GroupId": group, "IpPermissions": [{"IpProtocol": "-1", **peer}]}
        return Call("ec2", operation, params, finding.region)

    itself = {"UserIdGroupPairs": [{"GroupId": group}]}
    anywhere = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    return Fix(
        check=(look,),
        change=(
            call("RevokeSecurityGroupIngress", itself),
            call("RevokeSecurityGroupEgress", anywhere),
        ),
        undo=(
            call("AuthorizeSecurityGroupIngress", itself),
            call("AuthorizeSecurityGroupEgress", anywhere),
        ),
        **parts,
    )


def _fixed_tags(finding: Finding) -> Fix:
    name = _plain(finding.resource_id)

    def call(setting: str) -> Call:
        params = {"repositoryName": name, "imageTagMutability": setting}
        return Call("ecr", "PutImageTagMutability", params, finding.region)

    return Fix(
        careful="A push to a tag that exists fails from then on. Builds that move a tag such as "
        "latest have to use new tags first.",
        check=(Call("ecr", "DescribeImages", {"repositoryName": name}, finding.region),),
        change=(call("IMMUTABLE"),),
        undo=(call("MUTABLE"),),
        terraform='# In the aws_ecr_repository resource:\nimage_tag_mutability = "IMMUTABLE"',
    )


def _cluster(finding: Finding, params: dict) -> Call:
    name = _plain(finding.resource_id)
    return Call("eks", "UpdateClusterConfig", {"name": name, **params}, finding.region)


def _cluster_endpoint(finding: Finding) -> Fix:
    def call(ranges: list[str]) -> Call:
        return _cluster(finding, {"resourcesVpcConfig": {"publicAccessCidrs": ranges}})

    return Fix(
        careful="Everybody outside the ranges loses access to the Kubernetes API. If the private "
        "endpoint is off, the addresses of the nodes have to be in the ranges too.",
        check=_one("eks", "DescribeCluster", "name")(finding),
        change=(call(["YOUR-RANGE"]),),
        undo=(call(["0.0.0.0/0"]),),
        terraform='# In vpc_config of the aws_eks_cluster resource:\npublic_access_cidrs = ["YOUR-RANGE"]',
    )


def _cluster_audit(finding: Finding) -> Fix:
    def call(enabled: bool) -> Call:
        logs = [{"types": ["audit"], "enabled": enabled}]
        return _cluster(finding, {"logging": {"clusterLogging": logs}})

    return Fix(
        careful="A busy cluster writes a lot. Give " "the log group a retention time.",
        check=_one("eks", "DescribeCluster", "name")(finding),
        change=(call(True),),
        undo=(call(False),),
        terraform='# In the aws_eks_cluster resource:\nenabled_cluster_log_types = ["audit"]',
    )


def _queue_url(finding: Finding) -> str:
    end = "amazonaws.com.cn" if (finding.region or "").startswith("cn-") else "amazonaws.com"
    return f"https://sqs.{finding.region}.{end}/{finding.account_id}/{_plain(finding.resource_id)}"


def _queue_attributes(finding: Finding) -> tuple[Call, ...]:
    params = {"QueueUrl": _queue_url(finding), "AttributeNames": ["All"]}
    return (Call("sqs", "GetQueueAttributes", params, finding.region),)


def _topic_attributes(finding: Finding) -> tuple[Call, ...]:
    params = {"TopicArn": _plain(finding.resource_arn or "")}
    return (Call("sns", "GetTopicAttributes", params, finding.region),)


def _queue_encryption(finding: Finding) -> Fix:
    def call(value: str) -> Call:
        params = {"QueueUrl": _queue_url(finding), "Attributes": {"SqsManagedSseEnabled": value}}
        return Call("sqs", "SetQueueAttributes", params, finding.region)

    return Fix(
        careful="Messages that are in the queue already stay as they are.",
        check=_queue_attributes(finding),
        change=(call("true"),),
        undo=(call("false"),),
        terraform="# In the aws_sqs_queue resource:\nsqs_managed_sse_enabled = true",
    )


def _task_definition(finding: Finding) -> tuple[Call, ...]:
    params = {"taskDefinition": _plain(finding.resource_id)}
    return (Call("ecs", "DescribeTaskDefinition", params, finding.region),)


def _service(finding: Finding) -> tuple[Call, ...]:
    cluster, _, name = _plain(finding.resource_id).partition("/")
    params = {"cluster": cluster, "services": [name]}
    return (Call("ecs", "DescribeServices", params, finding.region),)


def _password_policy(finding: Finding) -> tuple[Call, ...]:
    return (Call("iam", "GetAccountPasswordPolicy"),)


def _decide(
    *steps: str, look: Callable[[Finding], tuple[Call, ...]] | None = None, careful: str = ""
):
    def write(finding: Finding) -> Fix:
        return Fix(careful=careful, check=look(finding) if look else (), steps=steps)

    return write


def _one(service: str, operation: str, parameter: str, *, many: bool = False):
    def look(finding: Finding) -> tuple[Call, ...]:
        value = _plain(finding.resource_id)
        return (Call(service, operation, {parameter: [value] if many else value}, finding.region),)

    return look


_NARROW = (
    "See which services the identity really used: IAM console, Last Accessed.",
    "Write a policy with only those actions and resources. IAM Access Analyzer can draft one "
    "from CloudTrail.",
    "Attach it, watch for denied calls, then remove the broad statement.",
)
_TRUST = (
    "List who is meant to assume this role.",
    "Name those principals in the trust policy instead of a wildcard or a whole account.",
    "For GitHub Actions, set both the aud and the sub condition to your repository and branch.",
)
_BROAD_PRINCIPAL = (
    "Find who needs access, for example with CloudTrail.",
    "Replace the wildcard principal, or add a condition such as aws:PrincipalOrgID.",
)

_NAME_THE_SOURCE = (
    "Find out what in your account uses it through this service, such as a bucket or a rule.",
    "Add a condition with aws:SourceArn and the ARN of that, or aws:SourceAccount with your "
    "account if there are many.",
    "Send a test event afterwards. A wrong ARN stops the messages without an error for you.",
)


def _public_copy(kind: str, attribute: str, permission: str) -> Callable[[Finding], Fix]:
    """A snapshot or an image that is shared with everybody."""

    def write(finding: Finding) -> Fix:
        name = {f"{kind}Id": _plain(finding.resource_id)}
        everybody = [{"Group": "all"}]

        def change(verb: str) -> Call:
            params = {**name, permission: {verb: everybody}}
            return Call("ec2", f"Modify{kind}Attribute", params, finding.region)

        look = {**name, "Attribute": attribute}
        return Fix(
            careful="Whoever copied it already keeps the copy. Replace every secret that was in it.",
            check=(Call("ec2", f"Describe{kind}Attribute", look, finding.region),),
            change=(change("Remove"),),
            undo=(change("Add"),),
            steps=("Then block public sharing for the region, so that it cannot happen again.",),
        )

    return write


_WRITERS: dict[str, Callable[[Finding], Fix]] = {
    "AWSH-IAM-001": _administrator,
    "AWSH-IAM-002": _decide(*_NARROW),
    "AWSH-IAM-003": _decide(*_NARROW),
    "AWSH-IAM-021": _decide(
        *_NARROW,
        careful="Whatever uses it loses every permission that only this policy gave.",
    ),
    "AWSH-IAM-004": _decide(
        "The person has to register a device: IAM console, Security credentials.",
        "Consider IAM Identity Center instead of IAM users for people.",
        look=_one("iam", "ListMFADevices", "UserName"),
    ),
    "AWSH-IAM-005": _access_key,
    "AWSH-IAM-006": _access_key,
    "AWSH-IAM-007": _tag("Owner", "YOUR-TEAM"),
    "AWSH-IAM-008": _tag("Purpose", "WHAT-IT-IS-FOR"),
    "AWSH-IAM-009": _decide(
        "Ask the owner. Some roles are used only once a year or in an emergency.",
        "Block it first with a deny-all policy, and delete it when nobody complains.",
    ),
    "AWSH-IAM-010": _decide(*_TRUST),
    "AWSH-IAM-011": _decide("Add the identity to your inventory, or retire it with its owner."),
    "AWSH-IAM-012": _decide(*_TRUST),
    "AWSH-IAM-013": _decide(
        "Find what uses the key: sign in as the root user and open Security credentials. "
        "Each key shows when and for which service it was last used.",
        "Give that program a role, or an IAM user with only the permissions it needs.",
        "Deactivate the key there and wait a few days. It can be activated again until you delete it.",
        "Delete the key. In an organization, centralized root access can remove it for a member account.",
        careful="Whatever uses the key stops working when it is deactivated.",
    ),
    "AWSH-IAM-014": _decide(
        "Sign in as the root user and open Security credentials.",
        "Under Multi-factor authentication, assign a device: a passkey or security key, or an "
        "authenticator app.",
        "Add a second device and keep it in another place. AWS allows up to eight.",
        careful="Without the device it takes time to get back into the root user.",
    ),
    "AWSH-S3-001": _public_access,
    "AWSH-S3-002": _bucket_encryption,
    "AWSH-S3-003": _bucket_versioning,
    "AWSH-S3-004": _bucket_logging,
    "AWSH-S3-005": _bucket_policy,
    "AWSH-S3-006": _tls_only,
    "AWSH-S3-007": _bucket_acl,
    "AWSH-AA-001": _analyzer,
    "AWSH-IAM-017": _decide(
        "Create a group for what this user does, or use one that exists.",
        "Attach the same policies to the group and add the user to it.",
        "Remove the policies from the user, and check that everything still works.",
        look=_user_policies,
        careful="Add the user to the group first. In between it would have no permissions.",
    ),
    "AWSH-IAM-018": _decide(
        "Find out who uses the role: CloudTrail shows each AssumeRole and AssumeRoleWithWebIdentity "
        "with its caller.",
        "Name exactly those in the trust policy. For GitHub, set the sub condition to "
        "repo:OWNER/REPOSITORY:ref:refs/heads/BRANCH or repo:OWNER/REPOSITORY:environment:NAME.",
        "If you do not know the callers, narrow what the role may do first.",
        look=_role,
        careful="Whoever is not named any more can no longer enter the role.",
    ),
    "AWSH-IAM-019": _decide(
        "List the repositories whose workflows use the role. Their files name its ARN.",
        "Name each of them in the sub condition, with its branch or environment.",
        "Give each repository a role of its own if they need different rights.",
        look=_role,
        careful="Workflows of repositories that are not named any more fail when they sign in.",
    ),
    "AWSH-IAM-020": _decide(
        "Find out whose account it is. If it is yours, /accept the finding, or require "
        "aws:PrincipalOrgID when both are in one organization.",
        "Ask the vendor for the external ID they made for you. Do not invent one yourself.",
        "Add the condition sts:ExternalId with that value to the trust policy.",
        look=_role,
        careful="The vendor has to send the external ID first, or their access stops.",
    ),
    "AWSH-LAMBDA-004": _decide(
        "Rotate the value now. Everybody who can read the function's configuration has seen it.",
        "Store the new one in Secrets Manager or Parameter Store, and let the function's role read "
        "only that one.",
        "Read it in the code, then remove the variable. Published versions keep the old one, so "
        "delete those too.",
        careful="Change the code first. Without the variable the old code cannot find the value.",
    ),
    "AWSH-LAMBDA-005": _decide(
        "Find out who really calls the function. CloudTrail data events show each Invoke.",
        "Add a permission for exactly those: an account, or a service with its source ARN.",
        "Then remove the statement whose principal is *, by its statement ID: "
        "aws lambda remove-permission --function-name NAME --statement-id ID.",
        look=_one("lambda", "GetPolicy", "FunctionName"),
        careful="Callers from other accounts that are not named any more are refused.",
    ),
    "AWSH-EC2-001": _open_ports,
    "AWSH-EC2-002": _open_ports,
    "AWSH-EC2-003": _open_ports,
    "AWSH-EC2-011": _open_ports,
    "AWSH-EC2-012": _public_copy("Snapshot", "createVolumePermission", "CreateVolumePermission"),
    "AWSH-EC2-013": _public_copy("Image", "launchPermission", "LaunchPermission"),
    "AWSH-EC2-004": _imds,
    "AWSH-EC2-005": _public_address,
    "AWSH-EC2-006": _volume,
    "AWSH-LAMBDA-001": _function_url,
    "AWSH-LAMBDA-002": _decide(
        *_NARROW, look=_one("lambda", "GetFunctionConfiguration", "FunctionName")
    ),
    "AWSH-LAMBDA-003": _decide(
        "Test the code with a supported runtime, then change the function's runtime.",
        "Publish a version first, so you can go back.",
        look=_one("lambda", "GetFunctionConfiguration", "FunctionName"),
    ),
    "AWSH-SECRET-001": _decide(
        "Rotation needs a function that can change the password in the system behind the secret.",
        "For RDS, let Secrets Manager manage the master password; it needs no function.",
        look=_one("secretsmanager", "DescribeSecret", "SecretId"),
    ),
    "AWSH-SECRET-002": _decide(
        *_BROAD_PRINCIPAL, look=_one("secretsmanager", "GetResourcePolicy", "SecretId")
    ),
    "AWSH-SECRET-003": _decide(
        "Without its key the secret cannot be read. Enable the key, or cancel its deletion.",
        look=_one("secretsmanager", "DescribeSecret", "SecretId"),
    ),
    "AWSH-IAM-015": _decide(
        "Set the minimum length to 14 or more in the account's password policy.",
        "Users who sign in through IAM Identity Center are not affected by this policy.",
        look=_password_policy,
        careful="An update replaces the whole policy, so repeat the settings you want to keep. "
        "People choose a longer password at their next change, not before.",
    ),
    "AWSH-IAM-016": _decide(
        "Let the account's password policy remember 24 passwords.",
        look=_password_policy,
        careful="An update replaces the whole policy, so repeat the settings you want to keep.",
    ),
    "AWSH-EC2-007": _encrypt_new_volumes,
    "AWSH-EC2-008": _flow_log,
    "AWSH-EC2-009": _default_group,
    "AWSH-EC2-010": _decide(
        "Find out who connects to the ports named in the finding, and from where.",
        "Allow the port from those networks, then refuse it from everywhere in a rule whose number "
        "is lower than the one in the finding.",
        "Session Manager needs no open port at all.",
        look=_one("ec2", "DescribeNetworkAcls", "NetworkAclIds", many=True),
        careful="Rules of a network ACL count for the whole subnet, and the lowest number wins.",
    ),
    "AWSH-EFS-001": _decide(
        "Encryption cannot be turned on for a file system that exists.",
        "Create an encrypted one, copy the files with AWS DataSync or restore a backup into it.",
        "Mount the new file system, and delete the old one when nothing uses it any more.",
        look=_one("efs", "DescribeFileSystems", "FileSystemId"),
    ),
    "AWSH-CT-001": _decide(
        "Create one multi-region trail with log file validation and its own bucket.",
        look=lambda finding: (Call("cloudtrail", "DescribeTrails", {}, finding.region),),
    ),
    "AWSH-CT-002": _trail(IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True),
    "AWSH-CT-003": _trail(EnableLogFileValidation=True),
    "AWSH-CT-004": _decide(
        "Include read and write management events. Keep your data event selectors: the call "
        "replaces all of them.",
        look=_one("cloudtrail", "GetEventSelectors", "TrailName"),
    ),
    "AWSH-CT-005": _decide(
        "Choose or create a KMS key in the region of the bucket, and let "
        "cloudtrail.amazonaws.com use it in the key policy.",
        "Allow kms:Decrypt on this key to everybody who reads the logs.",
        "Then choose the key in the settings of the trail. Older files stay as they are.",
        look=_one("cloudtrail", "GetTrail", "Name"),
    ),
    "AWSH-KMS-001": _key_rotation,
    "AWSH-KMS-002": _decide(
        *_BROAD_PRINCIPAL,
        "Keep at least one administrator in the policy, or the key cannot be managed any more.",
    ),
    "AWSH-RDS-001": _public_snapshot,
    "AWSH-RDS-002": _decide(
        "Encryption cannot be turned on for a database that exists.",
        "Copy a snapshot with encryption, restore it, and point the application to the new one.",
        look=_database,
    ),
    "AWSH-RDS-003": _public_database,
    "AWSH-RDS-004": _minor_upgrades,
    "AWSH-RDS-005": _second_zone,
    "AWSH-GD-001": _guardduty,
    "AWSH-DDB-001": _table_recovery,
    "AWSH-BEDROCK-001": _decide(
        "Create a guardrail for what this agent may talk about, and test it.",
        "Attach it to the draft, prepare the agent and move the alias.",
    ),
    "AWSH-BEDROCK-002": _decide(
        "Prompts and answers are written to the log. Decide who may read them, and for how long.",
        "Then turn on model invocation logging to a private bucket or log group.",
        look=lambda finding: (
            Call("bedrock", "GetModelInvocationLoggingConfiguration", {}, finding.region),
        ),
    ),
    "AWSH-CB-001": _decide(
        "Require a comment from a maintainer before a pull request is built, or list the allowed "
        "GitHub account IDs with ^ and $ around each.",
        look=_one("codebuild", "BatchGetProjects", "names", many=True),
    ),
    "AWSH-CB-002": _decide(
        "Rotate the value now. Everybody who can read the project has seen it.",
        "Store the new one in Secrets Manager and set the variable's type to SECRETS_MANAGER.",
    ),
    "AWSH-CB-003": _private_builds,
    "AWSH-CB-004": _decide(*_NARROW),
    "AWSH-CP-001": _decide(
        "Create a connection to the GitHub App and use it in the source action.",
        "Then revoke the old OAuth access in GitHub.",
        look=_one("codepipeline", "GetPipeline", "name"),
    ),
    "AWSH-CP-002": _decide(*_NARROW),
    "AWSH-CONFIG-001": _decide(
        "Decide which regions you need it in.",
        "In the console, open AWS Config in this region and record all resource types with the "
        "service-linked role. Record global types, such as IAM, in one region only.",
        look=lambda finding: (
            Call("config", "DescribeConfigurationRecorderStatus", {}, finding.region),
        ),
    ),
    "AWSH-ECR-001": _decide(
        *_BROAD_PRINCIPAL, look=_one("ecr", "GetRepositoryPolicy", "repositoryName")
    ),
    "AWSH-ECR-002": _decide(
        "Add a scan on push rule to the registry. The filter * covers every repository.",
        "Enhanced scanning with Amazon Inspector also looks at programming language packages.",
        look=lambda finding: (Call("ecr", "GetRegistryScanningConfiguration", {}, finding.region),),
        careful="The setting of the registry is replaced as a whole, so keep its other rules.",
    ),
    "AWSH-ECR-003": _fixed_tags,
    "AWSH-ECS-001": _decide(
        "Find out what the container needs the privileges for. Often one Linux capability is enough.",
        "Register a new revision without privileged and update the service.",
        look=_task_definition,
    ),
    "AWSH-ECS-002": _decide(
        "Rotate the value now. Everybody who can read the task definition has seen it.",
        "Store the new one in Secrets Manager and name it under secrets instead of environment.",
        "Register a new revision, update the service and deregister the old revisions.",
    ),
    "AWSH-ECS-003": _decide(
        "Put a load balancer in front if the service is meant for the internet.",
        "Move the tasks to private subnets with a way out through NAT or VPC endpoints.",
        "Then turn off the public address in the service's network configuration.",
        look=_service,
        careful="Without a way out, tasks cannot pull their image and do not start.",
    ),
    "AWSH-ECS-004": _decide(*_NARROW, look=_task_definition),
    "AWSH-EKS-001": _cluster_endpoint,
    "AWSH-EKS-002": _cluster_audit,
    "AWSH-SQS-001": _decide(*_BROAD_PRINCIPAL, look=_queue_attributes),
    "AWSH-SQS-002": _queue_encryption,
    "AWSH-SQS-003": _decide(*_NAME_THE_SOURCE, look=_queue_attributes),
    "AWSH-SNS-002": _decide(*_NAME_THE_SOURCE, look=_topic_attributes),
    "AWSH-LAMBDA-006": _decide(*_NAME_THE_SOURCE, look=_one("lambda", "GetPolicy", "FunctionName")),
    "AWSH-SNS-001": _decide(*_BROAD_PRINCIPAL, look=_topic_attributes),
    "AWSH-APIGW-001": _decide(
        "Go through the routes. Some are meant for everybody, such as a sign-in or a webhook that "
        "checks a signature itself.",
        "Give the others an authorizer: IAM, JWT or Cognito, or a Lambda function.",
        "Deploy the API again. A REST API keeps its old settings until then.",
    ),
    "AWSH-APIGW-002": _decide(
        "Create a log group with a retention time and name it in the settings of the stage.",
        "Log who called what and the result, and leave out tokens and bodies.",
    ),
}


_WRITERS |= {
    check.identifier: _decide(
        *check.steps, look=_one(*check.look) if check.look else None, careful=check.careful
    )
    for service in SERVICES
    for check in service.checks
}


def fix_for(finding: Finding) -> Fix:
    """How to correct this finding, with the names of this account."""
    writer = _WRITERS.get(finding.id)
    if writer is None:
        return Fix(steps=(finding.remediation,))
    try:
        fix = writer(finding)
        for call in (*fix.check, *fix.change, *fix.undo):
            call.command()  # Every value is checked before anything is shown.
        cost = COSTS.get(finding.id)
        return replace(fix, cost=str(cost)) if cost else fix
    except UnsafeName:
        return Fix(
            steps=(
                "A name in this finding contains characters that a shell could act on, so there is "
                "no ready command.",
                finding.remediation,
            )
        )


def to_markdown(finding: Finding, fix: Fix, *, level: int = 2) -> str:
    """The same content as on the screen, to keep or to hand to a colleague."""
    parts = [
        f"{'#' * level} {finding.title}",
        f"`{finding.id}` {finding.severity.value}, `{_inline(finding.resource_id)}`, "
        f"{finding.region or 'global'}",
    ]
    if fix.careful:
        parts.append(f"**Careful:** {fix.careful}")
    if fix.cost:
        parts.append(f"**Cost:** {fix.cost}")
    for title, calls in (("Check first", fix.check), ("Change", fix.change), ("Undo", fix.undo)):
        if calls:
            commands = "\n".join(call.command() for call in calls)
            parts.append(f"**{title}**\n\n```bash\n{commands}\n```")
    if fix.terraform:
        parts.append(f"**Terraform**\n\n```hcl\n{fix.terraform}\n```")
    if fix.steps:
        title = "Also" if fix.change else "What to do"
        parts.append(f"**{title}**\n\n" + "\n".join(f"- {step}" for step in fix.steps))
    return "\n\n".join(parts)


def document(findings: list[Finding]) -> str:
    parts = [
        "# Fixes",
        "AWSherlock wrote these from the scan and ran none of them. Read each one, fill in the words "
        "in capitals, and try it outside production first.",
    ]
    parts += [to_markdown(finding, fix_for(finding)) for finding in findings]
    return "\n\n".join(parts) + "\n"


def _inline(text: str) -> str:
    return re.sub(r"[`\r\n]", "", text)
