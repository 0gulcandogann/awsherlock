"""Third wave: agents, the tools they call, and whose rights those have."""

from dataclasses import replace
import json

import pytest

from awsherlock.agent.session import Scan
from awsherlock.collectors.common import CollectionResult
from awsherlock.roles import role_stories
from awsherlock.screen import views
from aws_answers import ACCOUNT, REGION, ids, refused, scan
from test_escalation import ADMIN, identity

WHEN = "2026-01-01T00:00:00Z"
CORE = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}"
AGENT, GATE, CODE = "shop_agent-abcdefghij", "tools-abcdefghij", "code_run-abcdefghij"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:refund"
EVERYBODY = json.dumps(
    {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}
)


def role_arn(name):
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def runtime(**settings):
    return {
        "agentRuntimeArn": f"{CORE}:runtime/{AGENT}",
        "agentRuntimeName": "shop_agent",
        "agentRuntimeId": AGENT,
        "agentRuntimeVersion": "1",
        "createdAt": WHEN,
        "lastUpdatedAt": WHEN,
        "roleArn": role_arn("agent"),
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "status": "READY",
        "lifecycleConfiguration": {},
        "metadataConfiguration": {"requireMMDSV2": True},
        **settings,
    }


def gateway(authorizer="AWS_IAM", **settings):
    return {
        "gatewayArn": f"{CORE}:gateway/{GATE}",
        "gatewayId": GATE,
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "status": "READY",
        "name": "tools",
        "protocolType": "MCP",
        "roleArn": role_arn("gateway"),
        "authorizerType": authorizer,
        **settings,
    }


def interpreter(mode="VPC", role=True):
    return {
        "codeInterpreterId": CODE,
        "codeInterpreterArn": f"{CORE}:code-interpreter-custom/{CODE}",
        "name": "code_run",
        "networkConfiguration": {"networkMode": mode},
        "status": "READY",
        "createdAt": WHEN,
        "lastUpdatedAt": WHEN,
        **({"executionRoleArn": role_arn("code")} if role else {}),
    }


def answers(agent=None, gate=None, code=None, policy=None, target=None):
    """Nothing but what is named here."""
    summary = {"status": "READY", "createdAt": WHEN, "lastUpdatedAt": WHEN}
    listed = {
        "agentRuntimeArn": f"{CORE}:runtime/{AGENT}",
        "agentRuntimeId": AGENT,
        "agentRuntimeVersion": "1",
        "agentRuntimeName": "shop_agent",
        "description": "Sells",
        "lastUpdatedAt": WHEN,
        "status": "READY",
    }
    front = {
        "gatewayId": GATE,
        "name": "tools",
        "status": "READY",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "authorizerType": "AWS_IAM",
        "protocolType": "MCP",
    }
    code_item = {
        "codeInterpreterId": CODE,
        "codeInterpreterArn": f"{CORE}:code-interpreter-custom/{CODE}",
        **summary,
    }
    item = {
        "targetId": "ABCDEFGHIJ",
        "name": "refund",
        "status": "READY",
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "targetType": "LAMBDA",
    }
    return {
        "ListAgentRuntimes": {"agentRuntimes": [listed] if agent else []},
        "GetAgentRuntime": agent,
        "ListGateways": {"items": [front] if gate else []},
        "GetGateway": gate,
        "ListCodeInterpreters": {"codeInterpreterSummaries": [code_item] if code else []},
        "GetCodeInterpreter": code,
        "ListBrowsers": {"browserSummaries": []},
        "GetResourcePolicy": (
            {"policy": policy} if policy else refused("ResourceNotFoundException", 404)
        ),
        "ListGatewayTargets": {"items": [item] if target else []},
        "GetGatewayTarget": {
            "gatewayArn": f"{CORE}:gateway/{GATE}",
            "targetId": "ABCDEFGHIJ",
            "createdAt": WHEN,
            "updatedAt": WHEN,
            "status": "READY",
            "name": "refund",
            "targetConfiguration": {
                "mcp": {"lambda": {"lambdaArn": target, "toolSchema": {"inlinePayload": []}}}
            },
            "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        },
    }


TOKEN = {"customJWTAuthorizer": {"discoveryUrl": "https://id.example.com/.well-known/openid"}}


@pytest.mark.parametrize(
    "settings, policy, found",
    [
        ({}, None, []),
        ({"environmentVariables": {"API_KEY": "private-marker", "STAGE": "x"}}, None, [2]),
        ({"metadataConfiguration": {"requireMMDSV2": False}}, None, [4]),
        ({"metadataConfiguration": None}, None, [4]),
        ({}, EVERYBODY, [5]),
        # With tokens AWS wants this very policy, and refuses strangers before it.
        ({"authorizerConfiguration": TOKEN}, EVERYBODY, []),
    ],
)
def test_an_agent(tmp_path, settings, policy, found):
    agent = {key: value for key, value in runtime(**settings).items() if value is not None}
    snapshot, report, _ = scan("agentcore", answers(agent=agent, policy=policy), tmp_path)
    assert ids(report) == [f"AWSH-AGENTCORE-{number:03}" for number in found]
    assert not report.incomplete and "private-marker" not in json.dumps(snapshot.to_dict())
    (edge,) = snapshot.relationships
    assert edge.target.resource_id == "agent"


def interceptor(point):
    return {
        "interceptorConfigurations": [
            {"interceptor": {"lambda": {"arn": FUNCTION}}, "interceptionPoints": [point]}
        ]
    }


@pytest.mark.parametrize(
    "authorizer, settings, policy, found",
    [
        ("NONE", {}, None, [1]),
        ("NONE", interceptor("REQUEST"), None, []),
        ("NONE", interceptor("RESPONSE"), None, [1]),
        ("AWS_IAM", {}, None, []),
        ("AWS_IAM", {}, EVERYBODY, [5]),
        ("CUSTOM_JWT", {}, EVERYBODY, []),
    ],
)
def test_a_gateway(tmp_path, authorizer, settings, policy, found):
    made = gateway(authorizer, **settings)
    _, report, _ = scan("agentcore", answers(gate=made, policy=policy), tmp_path)
    assert ids(report) == [f"AWSH-AGENTCORE-{number:03}" for number in found]
    assert not report.incomplete


@pytest.mark.parametrize(
    "mode, role, found",
    [
        ("PUBLIC", True, True),
        ("PUBLIC", False, False),
        ("VPC", True, False),
        ("SANDBOX", True, False),
    ],
)
def test_a_code_interpreter(tmp_path, mode, role, found):
    _, report, calls = scan("agentcore", answers(code=interpreter(mode, role)), tmp_path)
    assert ids(report) == (["AWSH-AGENTCORE-003"] if found else [])
    assert ("ListCodeInterpreters", {"type": "CUSTOM"}) in calls  # Not the one of AWS.


def test_one_list_that_is_refused_keeps_the_others(tmp_path):
    given = answers(code=interpreter("PUBLIC")) | {"ListGateways": refused()}
    _, report, _ = scan("agentcore", given, tmp_path)
    assert ids(report) == ["AWSH-AGENTCORE-003"] and report.incomplete
    assert [issue["operation"] for issue in report.coverage[0]["issues"]] == ["ListGateways"]


def function():
    return {
        "ListFunctions": {
            "Functions": [
                {
                    "FunctionName": "refund",
                    "FunctionArn": FUNCTION,
                    "Runtime": "python3.13",
                    "Role": role_arn("refund"),
                    "PackageType": "Zip",
                }
            ]
        },
        "ListFunctionUrlConfigs": {"FunctionUrlConfigs": []},
        "GetPolicy": refused("ResourceNotFoundException", 404),
        "ListAttachedRolePolicies": {"AttachedPolicies": []},
    }


def story(snapshot, report):
    powerful = identity("role", "refund", attached=[ADMIN])
    powerful = replace(powerful, account_id=ACCOUNT, resource_arn=role_arn("refund"))
    powerful.data["trust"] = []
    snapshot.services["iam"] = CollectionResult([powerful])
    return role_stories([Scan("scan-1", snapshot, report)])[0]


@pytest.mark.parametrize("authorizer, open_ways", [("NONE", 1), ("AWS_IAM", 0)])
def test_a_function_behind_a_gateway(tmp_path, authorizer, open_ways):
    given = answers(gate=gateway(authorizer), target=f"{FUNCTION}:live") | function()
    snapshot, report, _ = scan("agentcore,lambda", given, tmp_path)
    found = story(snapshot, report)
    assert found.open_ways == open_ways
    assert "is a tool of the gateway tools" in found.workloads[0].text
    assert ("which strangers can call" in found.workloads[0].text) is bool(open_ways)
    # What is wrong with the gateway belongs to the role behind it.
    assert ("AWSH-AGENTCORE-001" in {f.id for _, f in found.findings}) is bool(open_ways)


def classic(state="ENABLED", executor=None, refuse=False):
    agent = {
        "agentId": "ABCDEFGHIJ",
        "agentName": "support",
        "agentArn": f"arn:aws:bedrock:{REGION}:{ACCOUNT}:agent/ABCDEFGHIJ",
        "agentVersion": "DRAFT",
        "agentStatus": "PREPARED",
        "idleSessionTTLInSeconds": 600,
        "agentResourceRoleArn": role_arn("support"),
        "createdAt": WHEN,
        "updatedAt": WHEN,
        "guardrailConfiguration": {"guardrailIdentifier": "abc123", "guardrailVersion": "1"},
    }
    group = {"actionGroupId": "ABCDEFGHIJ", "actionGroupName": "money", "updatedAt": WHEN}
    return {
        "GetModelInvocationLoggingConfiguration": {
            "loggingConfig": {
                "s3Config": {"bucketName": "logs"},
                "textDataDeliveryEnabled": True,
            }
        },
        "ListAgents": {
            "agentSummaries": [
                {
                    "agentId": "ABCDEFGHIJ",
                    "agentName": "support",
                    "agentStatus": "PREPARED",
                    "updatedAt": WHEN,
                }
            ]
        },
        "GetAgent": {"agent": agent},
        "ListAgentActionGroups": {"actionGroupSummaries": [{**group, "actionGroupState": state}]},
        "GetAgentActionGroup": (
            refused()
            if refuse
            else {
                "agentActionGroup": {
                    **group,
                    "agentId": "ABCDEFGHIJ",
                    "agentVersion": "DRAFT",
                    "createdAt": WHEN,
                    "actionGroupState": state,
                    "actionGroupExecutor": executor or {"lambda": FUNCTION},
                }
            }
        ),
    }


def test_a_tool_of_a_bedrock_agent(tmp_path):
    snapshot, report, _ = scan("bedrock,lambda", classic() | function(), tmp_path)
    assert ids(report) == [] and not report.incomplete
    found = story(snapshot, report)
    assert "is a tool of the agent support" in found.workloads[0].text and found.open_ways == 0
    assert views.resource_names(Scan("x", snapshot, report))[("bedrock", "ABCDEFGHIJ")] == "support"


@pytest.mark.parametrize(
    "settings", [{"state": "DISABLED"}, {"executor": {"customControl": "RETURN_CONTROL"}}]
)
def test_tools_that_call_no_function(tmp_path, settings):
    snapshot, report, _ = scan("bedrock", classic(**settings), tmp_path)
    assert not report.incomplete
    assert [edge.relationship_type.value for edge in snapshot.relationships] == ["RUNS_AS"]


def test_tools_that_cannot_be_read_are_named(tmp_path):
    _, report, _ = scan("bedrock", classic(refuse=True), tmp_path)
    assert report.incomplete
    assert {issue["operation"] for issue in report.coverage[0]["issues"]} == {"GetAgentActionGroup"}
