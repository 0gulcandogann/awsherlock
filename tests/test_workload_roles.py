"""An ordinary scan connects functions and instances to their roles, without extra options."""

from types import SimpleNamespace

from botocore.exceptions import ClientError

from iam_answers import ACCOUNT_SUMMARY, NO_POLICY, PASSWORD_POLICY, TRUST
from awsherlock.aws.context import ScanContext
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.leads import investigation_leads
from awsherlock.snapshot import capture_snapshot, read_snapshot, write_snapshot

ACCOUNT, REGION = "123456789012", "eu-west-1"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def role_arn(name, account=ACCOUNT):
    return f"arn:aws:iam::{account}:role/{name}"


class Fake:
    """One public instance and one function, both with the same administrator role."""

    def __init__(self, role=role_arn("web"), denied=False):
        self.role, self.denied, self.profile_reads = role, denied, 0
        self.profile = f"arn:aws:iam::{ACCOUNT}:instance-profile/team/web"

    def client(self, service, **options):
        return self

    def get_account_summary(self):
        return ACCOUNT_SUMMARY

    def get_policy(self, **arguments):
        raise NO_POLICY

    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": True}

    def get_account_password_policy(self):
        return PASSWORD_POLICY

    def get_paginator(self, operation):
        instance = {
            "State": {"Name": "running"},
            "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled"},
            "PublicIpAddress": "203.0.113.10",
            "IamInstanceProfile": {"Arn": self.profile},
            "NetworkInterfaces": [],
        }
        pages = {
            "describe_security_groups": {"SecurityGroups": []},
            "describe_volumes": {"Volumes": []},
            "describe_vpcs": {"Vpcs": []},
            "describe_network_acls": {"NetworkAcls": []},
            "describe_snapshots": {"Snapshots": []},
            "describe_images": {"Images": []},
            "describe_instances": {
                "Reservations": [
                    {"Instances": [{**instance, "InstanceId": f"i-{n}"} for n in (1, 2)]}
                ]
            },
            "list_functions": {
                "Functions": [
                    {
                        "FunctionName": "job",
                        "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:job",
                        "Runtime": "python3.13",
                        "Role": self.role,
                    }
                ]
            },
            "list_function_url_configs": {"FunctionUrlConfigs": []},
            "list_attached_role_policies": {"AttachedPolicies": [{"PolicyArn": ADMIN}]},
            "list_policies": {"Policies": []},
            "get_account_authorization_details": {
                "UserDetailList": [],
                "GroupDetailList": [],
                "Policies": [],
                "RoleDetailList": [
                    {
                        "RoleName": "web",
                        "Arn": role_arn("web"),
                        "AssumeRolePolicyDocument": TRUST,
                        "AttachedManagedPolicies": [
                            {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN}
                        ],
                        "RolePolicyList": [],
                    }
                ],
            },
        }
        return SimpleNamespace(paginate=lambda **arguments: [pages[operation]])

    def get_instance_profile(self, InstanceProfileName):
        self.profile_reads += 1
        assert InstanceProfileName == "web"
        if self.denied:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetInstanceProfile")
        return {"InstanceProfile": {"Arn": self.profile, "Roles": [{"Arn": self.role}]}}


def scan(fake, services=("iam", "ec2", "lambda")):
    context = ScanContext(ACCOUNT, "arn", "aws", None, REGION, fake)
    return capture_snapshot(context, list(services))


def edges(snapshot):
    return {(edge.source.resource_id, edge.target.resource_id) for edge in snapshot.relationships}


def test_public_instance_with_a_broad_role_becomes_a_lead(tmp_path):
    fake = Fake()
    snapshot = scan(fake)
    assert edges(snapshot) == {("i-1", "web"), ("i-2", "web"), ("job", "web")}
    assert fake.profile_reads == 1
    report = evaluate_snapshot(snapshot)
    leads = investigation_leads(snapshot, report=report)["leads"]
    assert [lead["pattern_id"] for lead in leads] == ["PUBLIC-EC2-IMDSV1-BROAD-ROLE"] * 2
    path = tmp_path / "facts.json"
    write_snapshot(snapshot, path)
    assert edges(read_snapshot(path)) == edges(snapshot)


def test_unreadable_instance_profile_is_a_visible_gap():
    snapshot = scan(Fake(denied=True))
    assert edges(snapshot) == {("job", "web")}
    issues = [
        (issue.resource_id, issue.operation, issue.message)
        for issue in snapshot.services["ec2"].issues
    ]
    assert issues == [
        ("i-1", "GetInstanceProfile", "AccessDenied"),
        ("i-2", "GetInstanceProfile", "AccessDenied"),
    ]


def test_a_role_in_another_account_is_never_linked():
    assert edges(scan(Fake(role=role_arn("web", "999999999999")), ["ec2", "lambda"])) == set()
