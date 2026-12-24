"""Settings of a whole account or its networks and disks: passwords, encryption, AWS Config."""

from awsherlock.models import Severity
from awsherlock.rules.fact_rule import FactRule

_IAM = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html"
)
_EBS = "https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html"
_FLOW = "https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html"
_GROUP = "https://docs.aws.amazon.com/vpc/latest/userguide/default-security-group.html"
_ACL = "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html"
_EFS = "https://docs.aws.amazon.com/efs/latest/ug/encryption-at-rest.html"
_CONFIG = "https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html"
_LENGTH, _REMEMBERED = 14, 24  # What the CIS benchmark asks for.
_RECORDER = {
    "none": "There is no configuration recorder.",
    "stopped": "The recorder is stopped.",
    "failing": "The last recording failed.",
    "partial": "The recorder leaves out resource types.",
}

_TLS = (
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html"
    "#example-bucket-policies-HTTP-HTTPS"
)
_ANALYZER = "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-create-external.html"

TLS_RULES = (
    FactRule(
        "s3",
        "bucket",
        "S3",
        6,
        Severity.LOW,
        "tls_only",
        "S3 bucket accepts requests without TLS",
        "No statement of the bucket policy refuses every request that is not encrypted on its "
        "way. The AWS SDKs and the AWS CLI use TLS on their own.",
        "Somebody on the network could read or change what a client sends without TLS.",
        "Refuse requests without TLS in the bucket policy, with the condition "
        "aws:SecureTransport.",
        _TLS,
        lambda value: None if value["enforced"] else value,
    ),
)

ANALYZER_RULES = (
    FactRule(
        "accessanalyzer",
        "regional-summary",
        "AA",
        1,
        Severity.MEDIUM,
        "external_analyzer",
        "No analyzer looks for access from outside",
        "IAM Access Analyzer has no active analyzer for external access in this region. One that "
        "belongs to another account of the organization cannot be seen from here.",
        "Nobody is told when a bucket, role, key or queue is opened to another account.",
        "Create an analyzer for external access in every region you use. This type is free.",
        _ANALYZER,
        lambda value: {"present": False} if value is False else None,
    ),
)

PASSWORD_RULES = (
    FactRule(
        "iam",
        "password_policy",
        "IAM",
        15,
        Severity.MEDIUM,
        "password_policy",
        "Passwords of IAM users may be shorter than 14 characters",
        "The account's password policy, or the AWS default without one, allows short passwords.",
        "Short passwords are easier to guess. This matters only for IAM users who sign in to the "
        "console.",
        "Require at least 14 characters in the account's password policy.",
        _IAM,
        lambda value: value if value["length"] < _LENGTH else None,
    ),
    FactRule(
        "iam",
        "password_policy",
        "IAM",
        16,
        Severity.LOW,
        "password_policy",
        "IAM users may use an old password again",
        "The account's password policy does not remember the last 24 passwords.",
        "A password that leaked earlier can come back. This matters only for IAM users who sign "
        "in to the console.",
        "Let the account's password policy remember 24 passwords.",
        _IAM,
        lambda value: value if value["remembered"] < _REMEMBERED else None,
    ),
)

EC2_SETTING_RULES = (
    FactRule(
        "ec2",
        "regional-settings",
        "EC2",
        7,
        Severity.MEDIUM,
        "ebs_default_encryption",
        "New EBS volumes are not encrypted by default",
        "Encryption by default is off for EBS in this region.",
        "A new volume is encrypted only if whoever creates it thinks of it.",
        "Turn on EBS encryption by default in every region you use.",
        _EBS,
        lambda value: {"enabled": False} if value is False else None,
    ),
    FactRule(
        "ec2",
        "vpc",
        "EC2",
        8,
        Severity.MEDIUM,
        "flow_logs",
        "VPC has no active flow log",
        "No active flow log covers this whole VPC. Logs of single subnets or network interfaces "
        "are not counted.",
        "After an incident nobody can see which connections were made.",
        "Create a flow log for the VPC, or delete a default VPC that nobody uses.",
        _FLOW,
        lambda value: {"active": False} if value is False else None,
    ),
    FactRule(
        "ec2",
        "default-security-group",
        "EC2",
        9,
        Severity.LOW,
        "default_rules",
        "Default security group of a VPC has rules",
        "AWS creates it so that its members reach each other on every port and may connect to "
        "everything.",
        "Whatever is started without naming a security group lands in this one.",
        "Give everything a group of its own, then remove every rule from the default group.",
        _GROUP,
        lambda value: value if value["inbound"] or value["outbound"] else None,
    ),
    FactRule(
        "ec2",
        "network-acl",
        "EC2",
        10,
        Severity.LOW,
        "remote_admin",
        "Network ACL lets everybody reach SSH or RDP",
        "The first rule about TCP port 22 or 3389 and any address allows it. Default network "
        "ACLs are left out, because AWS creates them open.",
        "Only the security groups then keep remote administration closed.",
        "Allow these ports from your networks only, or refuse them in a rule with a lower number.",
        _ACL,
        lambda value: {"open": value["open"]} if value["open"] and not value["default"] else None,
    ),
)

EFS_RULES = (
    FactRule(
        "efs",
        "file-system",
        "EFS",
        1,
        Severity.MEDIUM,
        "encrypted",
        "EFS file system is not encrypted",
        "Encryption at rest is off. It can only be chosen when a file system is created.",
        "The files are stored without the protection of a key that you can revoke.",
        "Create an encrypted file system, copy the files and mount the new one.",
        _EFS,
        lambda value: {"encrypted": False} if value is False else None,
    ),
)

CONFIG_RULES = (
    FactRule(
        "config",
        "regional-summary",
        "CONFIG",
        1,
        Severity.MEDIUM,
        "recorder",
        "AWS Config does not record every resource in this region",
        "AWS Config has no recorder here, or it is stopped, failing or limited to some resource "
        "types.",
        "Nobody can look up later who changed a setting and when, and rules of AWS Config see "
        "only part of the account.",
        "Record all supported resource types. AWS Config is billed by recorded changes.",
        _CONFIG,
        lambda value: {"state": value, "meaning": _RECORDER[value]} if value != "all" else None,
    ),
)
