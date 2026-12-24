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

from awsherlock.models import Finding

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
        careful="Old versions cost storage. Add a lifecycle rule that removes them after a while.",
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


def _volume(finding: Finding) -> Fix:
    return Fix(
        careful="This protects new volumes only. The volume in this finding has to be replaced.",
        check=(Call("ec2", "GetEbsEncryptionByDefault", {}, finding.region),),
        change=(Call("ec2", "EnableEbsEncryptionByDefault", {}, finding.region),),
        undo=(Call("ec2", "DisableEbsEncryptionByDefault", {}, finding.region),),
        terraform="""resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}""",
        steps=(
            "Make a snapshot of the volume and copy it with encryption.",
            "Create a volume from the copy, stop the instance and swap the volumes.",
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


def _public_database(finding: Finding) -> Fix:
    target = {"DBInstanceIdentifier": _plain(finding.resource_id.removeprefix("db-instance:"))}

    def call(public: bool) -> Call:
        params = {**target, "PubliclyAccessible": public, "ApplyImmediately": True}
        return Call("rds", "ModifyDBInstance", params, finding.region)

    return Fix(
        careful="Clients outside the VPC lose their connection.",
        check=(Call("rds", "DescribeDBInstances", target, finding.region),),
        change=(call(False),),
        undo=(call(True),),
        terraform="# In the aws_db_instance resource:\npublicly_accessible = false",
    )


def _guardduty(finding: Finding) -> Fix:
    return Fix(
        careful="GuardDuty is billed by the amount of events it reads. New accounts get a free trial.",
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
        careful="It is billed by the size of the table.",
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

_WRITERS: dict[str, Callable[[Finding], Fix]] = {
    "AWSH-IAM-001": _administrator,
    "AWSH-IAM-002": _decide(*_NARROW),
    "AWSH-IAM-003": _decide(*_NARROW),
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
    "AWSH-EC2-001": _open_ports,
    "AWSH-EC2-002": _open_ports,
    "AWSH-EC2-003": _open_ports,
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
    "AWSH-CT-001": _decide(
        "Create one multi-region trail with log file validation and its own bucket.",
        "The first copy of management events is free; the storage is not.",
        look=lambda finding: (Call("cloudtrail", "DescribeTrails", {}, finding.region),),
    ),
    "AWSH-CT-002": _trail(IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True),
    "AWSH-CT-003": _trail(EnableLogFileValidation=True),
    "AWSH-CT-004": _decide(
        "Include read and write management events. Keep your data event selectors: the call "
        "replaces all of them.",
        look=_one("cloudtrail", "GetEventSelectors", "TrailName"),
    ),
    "AWSH-KMS-001": _key_rotation,
    "AWSH-KMS-002": _decide(
        *_BROAD_PRINCIPAL,
        "Keep at least one administrator in the policy, or the key cannot be managed any more.",
    ),
    "AWSH-RDS-001": _public_snapshot,
    "AWSH-RDS-002": _decide(
        "Encryption cannot be turned on for a running instance.",
        "Copy a snapshot with encryption, restore it, and point the application to the new one.",
        look=lambda finding: _public_database(finding).check,
    ),
    "AWSH-RDS-003": _public_database,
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
        return fix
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
