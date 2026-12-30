"""Account settings, containers, queues, topics and APIs: read the way AWS really answers."""

import json

from botocore.exceptions import ClientError
import pytest

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.containers import filter_matches
from awsherlock.compliance import Status, benchmark
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.gaps import explain_gaps
from awsherlock.snapshot import capture_snapshot, snapshot_from_dict

ACCOUNT, REGION = "123456789012", "eu-west-1"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
DENIED = ClientError({"Error": {"Code": "AccessDeniedException"}}, "Any")


def code(name):
    return ClientError({"Error": {"Code": name}}, "Any")


class Service:
    """Answers by operation. A list is pages, a function gets the arguments, an error is raised."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def answer(self, operation, arguments):
        self.asked.append((operation, arguments))
        value = self.answers[operation]
        value = value(**arguments) if callable(value) else value
        if isinstance(value, Exception):
            raise value
        return value

    def __getattr__(self, operation):
        return lambda **arguments: self.answer(operation, arguments)

    def get_paginator(self, operation):
        service = self

        class Pages:
            def paginate(self, **arguments):
                value = service.answer(operation, arguments)
                yield from value if isinstance(value, list) else [value]

        return Pages()


class Session:
    def __init__(self, **services):
        self.services = {name: Service(answers) for name, answers in services.items()}

    def client(self, name, **options):
        return self.services[name]


def scan(session, *services):
    context = ScanContext(ACCOUNT, f"arn:aws:iam::{ACCOUNT}:user/me", "aws", None, REGION, session)
    snapshot = capture_snapshot(context, list(services))
    saved = snapshot_from_dict(json.loads(json.dumps(snapshot.to_dict())))
    report = evaluate_snapshot(snapshot)
    assert evaluate_snapshot(saved).to_dict()["findings"] == report.to_dict()["findings"]
    return snapshot, report


def gaps(report):
    return explain_gaps((REGION, entry) for entry in report.coverage)


def found(report):
    return sorted((finding.id, finding.resource_id) for finding in report.findings)


def facts(snapshot, service):
    return {item.resource_id: item.data for item in snapshot.services[service].resources}


def allow(principal="*", **more):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "*", "Resource": "*"}
    return json.dumps({"Version": "2012-10-17", "Statement": [{**statement, **more}]})


# Settings of the account


def account(passwords):
    return Session(
        iam={
            "get_account_authorization_details": {"UserDetailList": []},
            "list_policies": {"Policies": []},
            "get_account_summary": {
                "SummaryMap": {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}
            },
            "get_account_password_policy": passwords,
        }
    )


@pytest.mark.parametrize(
    "answer,expected",
    [
        (code("NoSuchEntity"), ["AWSH-IAM-015", "AWSH-IAM-016"]),
        ({"PasswordPolicy": {"MinimumPasswordLength": 13}}, ["AWSH-IAM-015", "AWSH-IAM-016"]),
        ({"PasswordPolicy": {"MinimumPasswordLength": 14}}, ["AWSH-IAM-016"]),
        ({"PasswordPolicy": {"MinimumPasswordLength": 20, "PasswordReusePrevention": 24}}, []),
    ],
)
def test_password_policy(answer, expected):
    _, report = scan(account(answer), "iam")
    assert [name for name, _ in found(report)] == expected and not report.incomplete
    states = {row.requirement.number: row.status for row in benchmark([report])}
    assert (states["1.7"] is Status.FAIL) == ("AWSH-IAM-015" in expected)
    assert (states["1.8"] is Status.PASS) == ("AWSH-IAM-016" not in expected)


def test_an_unreadable_password_policy_is_a_gap_with_its_permission():
    _, report = scan(account(DENIED), "iam")
    assert found(report) == [] and report.incomplete
    text = " ".join(str(gap) for gap in gaps(report))
    assert "Password policy of the account" in text and "iam:GetAccountPasswordPolicy" in text


def network(default=True, logs=(), **changes):
    return Session(
        ec2={
            "describe_security_groups": {"SecurityGroups": []},
            "describe_instances": {"Reservations": []},
            "describe_volumes": {"Volumes": []},
            "get_ebs_encryption_by_default": {"EbsEncryptionByDefault": default},
            "describe_vpcs": [{"Vpcs": [{"VpcId": "vpc-1"}]}, {"Vpcs": [{"VpcId": "vpc-2"}]}],
            "describe_flow_logs": [{"FlowLogs": list(logs)}],
            "describe_network_acls": {"NetworkAcls": []},
            "describe_snapshots": {"Snapshots": []},
            "describe_images": {"Images": []},
            **changes,
        }
    )


def test_encryption_of_new_volumes_and_flow_logs():
    log = {"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE"}
    session = network(True, [log, {"ResourceId": "subnet-9", "FlowLogStatus": "ACTIVE"}])
    _, report = scan(session, "ec2")
    assert found(report) == [("AWSH-EC2-008", "vpc-2")]
    asked = [name for name, _ in session.services["ec2"].asked]
    assert asked.count("describe_flow_logs") == 1  # Once for all VPCs.
    _, report = scan(network(False, []), "ec2")
    assert [name for name, _ in found(report)] == ["AWSH-EC2-007", "AWSH-EC2-008", "AWSH-EC2-008"]


def test_every_region_has_to_answer_before_a_requirement_passes():
    logs = [{"ResourceId": name, "FlowLogStatus": "ACTIVE"} for name in ("vpc-1", "vpc-2")]
    _, good = scan(network(True, logs), "ec2")
    _, empty = scan(network(True, [], describe_vpcs={"Vpcs": []}), "ec2")
    states = {row.requirement.number: row.status for row in benchmark([good, empty])}
    assert states["5.1.1"] is states["3.7"] is Status.PASS
    old = evaluate_snapshot(
        snapshot_from_dict(without_settings(scan(network(True, logs), "ec2")[0].to_dict()))
    )
    assert not old.incomplete  # A scan from before these checks stays complete.
    states = {row.requirement.number: row.status for row in benchmark([good, old])}
    assert states["5.1.1"] is states["3.7"] is Status.UNKNOWN


def without_settings(data):
    text = json.loads(json.dumps(data))
    resources = text["services"]["ec2"]["resources"]
    text["services"]["ec2"]["resources"] = [
        item for item in resources if item["resource_type"] not in {"vpc", "regional-settings"}
    ]
    return text


@pytest.mark.parametrize(
    "recorder,status,state",
    [
        (None, None, "none"),
        ({"allSupported": True}, {"recording": True, "lastStatus": "Success"}, "all"),
        ({"allSupported": True}, {"recording": True, "lastStatus": "Pending"}, "all"),
        ({"allSupported": True}, {"recording": True, "lastStatus": "Failure"}, "failing"),
        ({"allSupported": True}, {"recording": False}, "stopped"),
        ({"allSupported": False}, {"recording": True, "lastStatus": "Success"}, "partial"),
    ],
)
def test_config_recorder(recorder, status, state):
    recorders = [{"name": "default", "recordingGroup": recorder}] if recorder else []
    session = Session(
        config={
            "describe_configuration_recorders": {"ConfigurationRecorders": recorders},
            "describe_configuration_recorder_status": {
                "ConfigurationRecordersStatus": [status] if status else []
            },
        }
    )
    snapshot, report = scan(session, "config")
    assert facts(snapshot, "config") == {f"config:{REGION}": {"recorder": state}}
    assert bool(report.findings) == (state != "all") and not report.incomplete


# Containers


@pytest.mark.parametrize(
    "pattern,matching",  # The table in the documentation of ECR.
    [
        ("prod", {"prod", "repo-prod", "prod-repo", "repo-prod-repo", "prodrepo"}),
        ("*prod", {"prod", "repo-prod"}),
        ("prod*", {"prod", "prod-repo", "prodrepo"}),
        ("*prod*", {"prod", "repo-prod", "prod-repo", "repo-prod-repo", "prodrepo"}),
        ("prod*repo", {"prod-repo", "prodrepo"}),
    ],
)
def test_registry_filters_match_as_documented(pattern, matching):
    names = {"prod", "repo-prod", "prod-repo", "repo-prod-repo", "prodrepo"}
    assert {name for name in names if filter_matches(pattern, name)} == matching


def repository(name, on_push=False, tags="IMMUTABLE"):
    return {
        "repositoryName": name,
        "repositoryArn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}",
        "imageScanningConfiguration": {"scanOnPush": on_push},
        "imageTagMutability": tags,
    }


def test_repositories():
    policies = {
        "open": allow(),
        "partner": allow({"AWS": "arn:aws:iam::111122223333:root"}),
        "org": allow(Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}),
    }

    def policy(repositoryName):
        text = policies.get(repositoryName)
        return {"policyText": text} if text else code("RepositoryPolicyNotFoundException")

    rule = {"filter": "team/*", "filterType": "WILDCARD"}
    session = Session(
        ecr={
            "describe_repositories": [
                {"repositories": [repository("open", True), repository("partner", True)]},
                {"repositories": [repository("org", True), repository("team/app")]},
                {"repositories": [repository("old", tags="MUTABLE")]},
            ],
            "get_repository_policy": policy,
            "get_registry_scanning_configuration": {
                "scanningConfiguration": {
                    "scanType": "BASIC",
                    "rules": [
                        {"scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [rule]},
                        {
                            "scanFrequency": "MANUAL",
                            "repositoryFilters": [{**rule, "filter": "*"}],
                        },
                    ],
                }
            },
        }
    )
    _, report = scan(session, "ecr")
    assert found(report) == [
        ("AWSH-ECR-001", "open"),
        ("AWSH-ECR-002", "old"),
        ("AWSH-ECR-003", "old"),
    ]


def test_services_and_their_task_definitions():
    base = f"arn:aws:ecs:{REGION}:{ACCOUNT}"
    names = [f"web-{number}" for number in range(12)]
    asked = []

    def describe(cluster, services):
        asked.append(len(services))
        return {
            "services": [
                {
                    "serviceName": arn.rsplit("/", 1)[-1],
                    "serviceArn": arn,
                    "taskDefinition": f"{base}:task-definition/web:7",
                    "networkConfiguration": {
                        "awsvpcConfiguration": {
                            "assignPublicIp": "ENABLED" if arn.endswith("web-3") else "DISABLED"
                        }
                    },
                }
                for arn in services
            ]
        }

    definition = {
        "taskRoleArn": f"arn:aws:iam::{ACCOUNT}:role/web",
        "containerDefinitions": [
            {
                "name": "app",
                "privileged": True,
                "environment": [
                    {"name": "DB_PASSWORD", "value": "hunter2-never-kept"},
                    {"name": "TOKEN_URL", "value": "https://example.com"},
                    {"name": "EMPTY_SECRET", "value": ""},
                ],
                "secrets": [{"name": "API_KEY", "valueFrom": "arn:secret"}],
            },
            {"name": "logs"},
        ],
    }
    session = Session(
        ecs={
            "list_clusters": {"clusterArns": [f"{base}:cluster/main"]},
            "list_services": [
                {"serviceArns": [f"{base}:service/main/{name}" for name in names[:7]]},
                {"serviceArns": [f"{base}:service/main/{name}" for name in names[7:]]},
            ],
            "describe_services": describe,
            "describe_task_definition": {"taskDefinition": definition},
        },
        iam={"list_attached_role_policies": {"AttachedPolicies": [{"PolicyArn": ADMIN}]}},
    )
    snapshot, report = scan(session, "ecs")
    assert asked == [10, 2]
    assert facts(snapshot, "ecs")["web:7"] == {
        "privileged": ["app"],
        "secret_like_names": ["DB_PASSWORD"],
        "role_policies": [ADMIN],
    }
    assert found(report) == [
        ("AWSH-ECS-001", "web:7"),
        ("AWSH-ECS-002", "web:7"),
        ("AWSH-ECS-003", "main/web-3"),
        ("AWSH-ECS-004", "web:7"),
    ]
    assert "hunter2" not in json.dumps(snapshot.to_dict())
    asked_for = [name for name, _ in session.services["ecs"].asked]
    assert asked_for.count("describe_task_definition") == 1


@pytest.mark.parametrize(
    "public,cidrs,logs,expected",
    [
        (True, ["0.0.0.0/0"], ["api"], ["AWSH-EKS-001", "AWSH-EKS-002"]),
        (True, ["203.0.113.0/24"], ["api", "audit"], []),
        (False, ["0.0.0.0/0"], ["audit"], []),
    ],
)
def test_clusters(public, cidrs, logs, expected):
    cluster = {
        "name": "main",
        "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/main",
        "resourcesVpcConfig": {"endpointPublicAccess": public, "publicAccessCidrs": cidrs},
        "logging": {
            "clusterLogging": [
                {"types": logs, "enabled": True},
                {"types": ["scheduler"], "enabled": False},
            ]
        },
    }
    session = Session(
        eks={"list_clusters": {"clusters": ["main"]}, "describe_cluster": {"cluster": cluster}}
    )
    _, report = scan(session, "eks")
    assert [name for name, _ in found(report)] == expected and not report.incomplete


# Queues, topics and APIs


def test_queues():
    settings = {
        "open": {"Policy": allow(), "SqsManagedSseEnabled": "true"},
        "bucket-events": {
            "Policy": allow(Condition={"ArnLike": {"aws:SourceArn": "arn:aws:s3:::b"}}),
            "KmsMasterKeyId": "alias/aws/sqs",
            "SqsManagedSseEnabled": "false",
        },
        "plain": {"SqsManagedSseEnabled": "false"},
    }

    def attributes(QueueUrl, AttributeNames):
        name = QueueUrl.rsplit("/", 1)[-1]
        return {
            "Attributes": {"QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:{name}", **settings[name]}
        }

    urls = [f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{name}" for name in settings]
    session = Session(
        sqs={
            # AWS leaves the list out of a page without queues.
            "list_queues": [{"QueueUrls": urls}, {}],
            "get_queue_attributes": attributes,
        }
    )
    _, report = scan(session, "sqs")
    assert found(report) == [("AWSH-SQS-001", "open"), ("AWSH-SQS-002", "plain")]
    listing = next(arguments for name, arguments in session.services["sqs"].asked)
    assert listing == {"PaginationConfig": {"PageSize": 1000}}  # Otherwise SQS stops there.


def test_the_policy_every_topic_starts_with_is_no_finding():
    start = {"StringEquals": {"AWS:SourceOwner": ACCOUNT}}
    policies = {
        "new": allow({"AWS": "*"}, Condition=start),
        "open": allow({"AWS": "*"}),
    }

    def attributes(TopicArn):
        name = TopicArn.rsplit(":", 1)[-1]
        return {"Attributes": {"TopicArn": TopicArn, "Policy": policies[name]}}

    arns = [{"TopicArn": f"arn:aws:sns:{REGION}:{ACCOUNT}:{name}"} for name in policies]
    session = Session(sns={"list_topics": {"Topics": arns}, "get_topic_attributes": attributes})
    _, report = scan(session, "sns")
    assert found(report) == [("AWSH-SNS-001", "open")]


def rest(name, types=("REGIONAL",), policy=None):
    api = {"id": f"id-{name}", "name": name, "endpointConfiguration": {"types": list(types)}}
    return {**api, "policy": policy} if policy else api


def gateway(**changes):
    methods = {
        "GET": {"authorizationType": "NONE", "apiKeyRequired": False},
        "POST": {"authorizationType": "AWS_IAM", "apiKeyRequired": False},
        "PUT": {"authorizationType": "NONE", "apiKeyRequired": True},
        "OPTIONS": {"authorizationType": "NONE", "apiKeyRequired": False},
    }

    def stages(restApiId):
        if restApiId == "id-draft":
            return {"item": []}
        logged = {"accessLogSettings": {"destinationArn": "arn:log"}}
        return {"item": [{"stageName": "prod", **logged}, {"stageName": "test"}]}

    old = {
        "get_rest_apis": {
            "items": [
                rest("shop"),
                rest("inside", ("PRIVATE",)),
                rest("guarded", policy="{}"),
                rest("draft"),
            ]
        },
        "get_resources": {
            "items": [{"path": "/"}, {"path": "/orders", "resourceMethods": methods}]
        },
        "get_stages": stages,
    }
    routes = {
        "h1": [
            {"RouteKey": "GET /open", "AuthorizationType": "NONE"},
            {"RouteKey": "GET /mine", "AuthorizationType": "JWT"},
        ],
        "w1": [
            {"RouteKey": "$connect", "AuthorizationType": "AWS_IAM"},
            {"RouteKey": "$default", "AuthorizationType": "NONE"},
        ],
    }
    new = {
        "get_apis": {
            "Items": [
                {"ApiId": "h1", "Name": "web", "ProtocolType": "HTTP"},
                {"ApiId": "w1", "Name": "chat", "ProtocolType": "WEBSOCKET"},
            ]
        },
        "get_routes": lambda ApiId: {"Items": routes[ApiId]},
        "get_stages": lambda ApiId: {
            "Items": [{"StageName": "$default", "AccessLogSettings": {"DestinationArn": "arn:log"}}]
        },
    }
    return Session(apigateway={**old, **changes}, apigatewayv2=new)


def test_apis_of_both_kinds():
    snapshot, report = scan(gateway(), "apigateway")
    data = facts(snapshot, "apigateway")
    assert data["shop/id-shop"] == {"unlogged_stages": ["test"], "open_routes": ["GET /orders"]}
    assert data["web/h1"]["open_routes"] == ["GET /open"] and data["chat/w1"]["open_routes"] == []
    assert [name for name in data if name.startswith("draft") and data[name]["open_routes"]] == []
    assert found(report) == [
        ("AWSH-APIGW-001", "shop/id-shop"),
        ("AWSH-APIGW-001", "web/h1"),
        ("AWSH-APIGW-002", "guarded/id-guarded"),
        ("AWSH-APIGW-002", "inside/id-inside"),
        ("AWSH-APIGW-002", "shop/id-shop"),
    ]


def test_routes_that_cannot_be_read_never_look_safe():
    _, report = scan(gateway(get_resources=DENIED), "apigateway")
    assert ("AWSH-APIGW-001", "web/h1") in found(report) and report.incomplete
    text = " ".join(str(gap) for gap in gaps(report))
    assert "Authorization of routes" in text and "apigateway:GET" in text


# What all of them have in common

EMPTY = {
    "ecr": {"describe_repositories": {"repositories": []}},
    "ecs": {"list_clusters": {"clusterArns": []}},
    "eks": {"list_clusters": {"clusters": []}},
    "sqs": {"list_queues": {}},
    "sns": {"list_topics": {"Topics": []}},
}


@pytest.mark.parametrize("service", EMPTY)
def test_nothing_there_is_complete_and_denied_is_not(service):
    _, report = scan(Session(**{service: EMPTY[service]}), service)
    assert not report.findings and not report.incomplete
    denied = {operation: DENIED for operation in EMPTY[service]}
    _, report = scan(Session(**{service: denied}), service)
    assert not report.findings and report.incomplete
    gap = str(gaps(report)[0])
    assert "Some or all" in gap and f"{service}:" in gap


@pytest.mark.parametrize("service", [*EMPTY, "config", "apigateway"])
def test_without_a_region_nothing_is_asked(service):
    context = ScanContext(ACCOUNT, "arn:me", "aws", None, None, Session())
    snapshot = capture_snapshot(context, [service])
    assert [issue.operation for issue in snapshot.services[service].issues] == ["Region"]
