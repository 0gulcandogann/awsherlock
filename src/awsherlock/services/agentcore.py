"""Bedrock AgentCore: who may call agents and gateways, and with which role code of a model runs."""

from collections.abc import Callable, Iterator
from typing import Any

from botocore.exceptions import ClientError

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.codebuild import is_secret_name
from awsherlock.collectors.common import (
    AWS_ERRORS,
    CollectionIssue,
    CollectionResult,
    InvalidResponse,
    collect_fact,
    error_message,
    items,
    read_region,
    text_field,
)
from awsherlock.collectors.pipeline_roles import invokes, runs_as
from awsherlock.models import Resource, Severity
from awsherlock.resource_policy import statements
from awsherlock.rules.fact_rule import broad_statements
from awsherlock.services.spec import Check, Fact, Read, Service

_GUIDE = "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/"
# Kind, how to list it, the key of the list and of the ID in it.
_KINDS = (
    ("runtime", "list_agent_runtimes", "agentRuntimes", "agentRuntimeId"),
    ("gateway", "list_gateways", "items", "gatewayId"),
    ("code-interpreter", "list_code_interpreters", "codeInterpreterSummaries", "codeInterpreterId"),
    ("browser", "list_browsers", "browserSummaries", "browserId"),
)
# How to read one, its parameter, and the keys of the ARN and the role in the answer.
_DETAILS = {
    "runtime": ("get_agent_runtime", "agentRuntimeId", "agentRuntimeArn", "roleArn"),
    "gateway": ("get_gateway", "gatewayIdentifier", "gatewayArn", "roleArn"),
    "code-interpreter": (
        "get_code_interpreter",
        "codeInterpreterId",
        "codeInterpreterArn",
        "executionRoleArn",
    ),
    "browser": ("get_browser", "browserId", "browserArn", "executionRoleArn"),
}
_OPERATIONS = {
    "runtime": "GetAgentRuntime",
    "gateway": "GetGateway",
    "code-interpreter": "GetCodeInterpreter",
    "browser": "GetBrowser",
}


def _policy(client: Any, arn: str) -> list[dict]:
    try:
        response = client.get_resource_policy(resourceArn=arn)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise
        return []
    if not isinstance(response, dict):
        raise InvalidResponse()
    return statements(response.get("policy") or None)


def _open_policy(client: Any, arn: str, by_token: bool) -> bool:
    """With tokens every policy has to name everybody, and a stranger is refused before it."""
    return not by_token and bool(broad_statements(_policy(client, arn)))


def _inbound(answer: dict) -> dict[str, Any]:
    kind = answer.get("authorizerType")
    if kind not in {"CUSTOM_JWT", "AWS_IAM", "NONE", "AUTHENTICATE_ONLY"}:
        raise InvalidResponse()
    own = any(
        "REQUEST" in entry.get("interceptionPoints", [])
        for entry in answer.get("interceptorConfigurations", [])
        if isinstance(entry, dict)
    )
    return {"authorizer": kind, "own_check": own}


def _tools(client: Any, gateway: Resource, result: CollectionResult) -> None:
    """Functions behind a gateway. What else it reaches has no role in this account."""
    try:
        for page in client.get_paginator("list_gateway_targets").paginate(
            gatewayIdentifier=gateway.resource_id
        ):
            for entry in items(page, "items"):
                if not isinstance(entry, dict) or entry.get("targetType", "LAMBDA") != "LAMBDA":
                    continue
                target = client.get_gateway_target(
                    gatewayIdentifier=gateway.resource_id, targetId=text_field(entry["targetId"])
                )
                function = target["targetConfiguration"].get("mcp", {}).get("lambda", {})
                edge = invokes(gateway, function.get("lambdaArn"), "GetGatewayTarget")
                if edge is not None:
                    result.relationship_observations.append(edge)
    except (KeyError, TypeError, AttributeError):
        issue = CollectionIssue(gateway.resource_id, "GetGatewayTarget", "Invalid AWS response")
        result.issues.append(issue)
    except AWS_ERRORS as error:
        issue = CollectionIssue(gateway.resource_id, "GetGatewayTarget", error_message(error))
        result.issues.append(issue)


def collect(context: ScanContext) -> CollectionResult:
    failed: list[CollectionIssue] = []

    def listed(client: Any) -> Iterator[tuple[str, str]]:
        for kind, method, key, identifier in _KINDS:
            # AWS has an interpreter and a browser of its own. Those have no role.
            own = {"type": "CUSTOM"} if kind in {"code-interpreter", "browser"} else {}
            try:
                for page in client.get_paginator(method).paginate(**own):
                    for entry in items(page, key):
                        if not isinstance(entry, dict):
                            raise InvalidResponse()
                        yield kind, text_field(entry.get(identifier))
            except AWS_ERRORS as error:
                operation = "".join(word.title() for word in method.split("_"))
                failed.append(CollectionIssue(None, operation, error_message(error)))

    def read(client: Any, thing: tuple[str, str]) -> CollectionResult:
        kind, name = thing
        method, parameter, arn_key, role_key = _DETAILS[kind]
        operation, result = _OPERATIONS[kind], CollectionResult()
        try:
            answer = getattr(client, method)(**{parameter: name})
            if not isinstance(answer, dict):
                raise InvalidResponse()
            title = answer.get("agentRuntimeName") if kind == "runtime" else answer.get("name")
            resource = Resource(
                service="agentcore",
                resource_type=kind,
                account_id=context.account_id,
                region=context.region,
                resource_id=name,
                resource_arn=text_field(answer.get(arn_key)),
                data={"name": text_field(title)},
            )
        except AWS_ERRORS as error:
            result.issues.append(CollectionIssue(name, operation, error_message(error)))
            return result
        result.resources.append(resource)
        role = answer.get(role_key)
        if role is not None and (edge := runs_as(resource, role, operation)):
            result.relationship_observations.append(edge)

        def fact(label: str, find: Callable[[], Any], where: str = operation) -> None:
            collect_fact(result, resource, label, where, find)

        def network() -> dict[str, Any]:
            mode = answer.get("networkConfiguration", {}).get("networkMode")
            return {"mode": text_field(mode), "role": role is not None}

        if kind == "code-interpreter":
            fact("network", network)
        if kind == "runtime":
            settings = answer.get("metadataConfiguration") or {}
            fact("session_token_required", lambda: settings.get("requireMMDSV2") is True)
            variables = answer.get("environmentVariables") or {}
            fact(
                "secret_like_names",
                lambda: sorted(key for key in variables if is_secret_name(text_field(key))),
            )
            by_token = bool(
                (answer.get("authorizerConfiguration") or {}).get("customJWTAuthorizer")
            )
            arn = resource.resource_arn or ""
            fact("open_policy", lambda: _open_policy(client, arn, by_token), "GetResourcePolicy")
        if kind == "gateway":
            fact("inbound", lambda: _inbound(answer))
            by_token = answer.get("authorizerType") != "AWS_IAM"
            arn = resource.resource_arn or ""
            fact("open_policy", lambda: _open_policy(client, arn, by_token), "GetResourcePolicy")
            _tools(client, resource, result)
        return result

    result = read_region(
        context, "bedrock-agentcore-control", "Bedrock AgentCore", "ListAgentRuntimes", listed, read
    )
    result.issues += failed
    return result


_NAME = {"name": Fact(str)}
_OPEN = Fact(bool, "GetResourcePolicy", "Who the policy of an agent or gateway lets in")

AGENTCORE = Service(
    identifier="agentcore",
    scope="Opt-in regional agents, gateways, own code interpreters and own browsers of Bedrock "
    "AgentCore: who may call them, names of plaintext variables, and the roles they use. What an "
    "agent does, its prompts, memories and the policies of a policy engine are not read.",
    collector=collect,
    facts={
        "runtime": {
            "session_token_required": Fact(
                bool, "GetAgentRuntime", "How an agent gets its credentials"
            ),
            "secret_like_names": Fact([str], "GetAgentRuntime", "Secrets in variables of agents"),
            "open_policy": _OPEN,
            **_NAME,
        },
        "gateway": {
            "inbound": Fact(
                {"authorizer": str, "own_check": bool}, "GetGateway", "Who may call a gateway"
            ),
            "open_policy": _OPEN,
            **_NAME,
        },
        "code-interpreter": {
            "network": Fact(
                {"mode": str, "role": bool}, "GetCodeInterpreter", "What a code interpreter reaches"
            ),
            **_NAME,
        },
        "browser": _NAME,
    },
    reads={
        "ListAgentRuntimes": Read(("bedrock-agentcore:ListAgentRuntimes",), "Some or all agents"),
        "ListGateways": Read(("bedrock-agentcore:ListGateways",), "Some or all gateways"),
        "ListCodeInterpreters": Read(
            ("bedrock-agentcore:ListCodeInterpreters",), "Some or all code interpreters"
        ),
        "ListBrowsers": Read(("bedrock-agentcore:ListBrowsers",), "Some or all browsers"),
        "GetAgentRuntime": Read(
            ("bedrock-agentcore:GetAgentRuntime",), "Every setting of an agent"
        ),
        "GetGateway": Read(("bedrock-agentcore:GetGateway",), "Every setting of a gateway"),
        "GetCodeInterpreter": Read(
            ("bedrock-agentcore:GetCodeInterpreter",), "Every setting of a code interpreter"
        ),
        "GetBrowser": Read(("bedrock-agentcore:GetBrowser",), "The role of a browser"),
        "GetGatewayTarget": Read(
            ("bedrock-agentcore:ListGatewayTargets", "bedrock-agentcore:GetGatewayTarget"),
            "Which functions a gateway calls",
        ),
        "GetResourcePolicy": Read(("bedrock-agentcore:GetResourcePolicy",)),
    },
    checks=(
        Check(
            "agentcore",
            "gateway",
            "AGENTCORE",
            1,
            Severity.HIGH,
            "inbound",
            "Gateway answers everybody without a sign-in",
            "The gateway has no authorizer, and no interceptor of your own looks at requests.",
            "Whoever knows the address can use every tool behind it, with the rights of its role.",
            "Ask for a token or an IAM sign-in.",
            _GUIDE + "gateway-inbound-auth.html",
            lambda value: (
                value if value["authorizer"] == "NONE" and not value["own_check"] else None
            ),
            steps=(
                "Find out who calls the gateway. Its log group names the requests.",
                "Give the callers a token of your identity provider, or rights to sign in with IAM.",
                "Update the gateway with CUSTOM_JWT or AWS_IAM as authorizer. The update needs all "
                "other settings of the gateway again.",
            ),
            careful="Callers without a token are refused from then on.",
            look=("bedrock-agentcore-control", "GetGateway", "gatewayIdentifier"),
            from_outside=True,
            entrance="answers everybody, without a sign-in",
        ),
        Check(
            "agentcore",
            "runtime",
            "AGENTCORE",
            2,
            Severity.HIGH,
            "secret_like_names",
            "Variable of an agent looks like a secret",
            "Variables of the agent have names that suggest a secret. Values are not kept.",
            "Everybody who may read the agent's settings can read them, and so can the agent. "
            "A prompt can make it tell them.",
            "Keep keys in AgentCore Identity or Secrets Manager, and rotate this one.",
            _GUIDE + "identity.html",
            lambda value: value,
            steps=(
                "Rotate the value now. It was readable, and may be in answers and traces.",
                "Store the new one as a credential provider of AgentCore Identity, or in Secrets "
                "Manager for the agent's role only.",
                "Update the agent without the variable. Older versions keep it, so delete those.",
            ),
            careful="Change the code first. Without the variable the old code finds no value.",
            look=("bedrock-agentcore-control", "GetAgentRuntime", "agentRuntimeId"),
        ),
        Check(
            "agentcore",
            "code-interpreter",
            "AGENTCORE",
            3,
            Severity.MEDIUM,
            "network",
            "Code of a model runs with a role and open network",
            "The code interpreter has an execution role and reaches the internet. The code in it "
            "is written by a model.",
            "A prompt from outside can make the code send the credentials of the role away.",
            "Use a network of your own without a way out, or take the role away.",
            "https://docs.aws.amazon.com/securityhub/latest/userguide/bedrockagentcore-controls.html",
            lambda value: value if value["mode"] == "PUBLIC" and value["role"] else None,
            steps=(
                "Look at what the role may do with /role. The code can do all of it.",
                "Create an interpreter with network mode VPC, or SANDBOX without a role, and let "
                "the agent use that. The network of an existing one cannot be changed.",
                "Delete the old one.",
            ),
            careful="Code that downloads packages needs another way to get them.",
            look=("bedrock-agentcore-control", "GetCodeInterpreter", "codeInterpreterId"),
        ),
        Check(
            "agentcore",
            "runtime",
            "AGENTCORE",
            4,
            Severity.MEDIUM,
            "session_token_required",
            "Agent gives out its credentials without a session token",
            "The metadata service of the agent also answers requests of the first version, as "
            "IMDSv1 does on an instance.",
            "A tool that can be made to fetch an address can fetch the credentials of the role.",
            "Require version 2 of the metadata service.",
            "https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/"
            "API_RuntimeMetadataConfiguration.html",
            lambda value: None if value else {"required": False},
            steps=(
                "Use a current AWS SDK in the agent. It asks for a session token by itself.",
                "Update the agent with metadataConfiguration requireMMDSV2=true. The update needs "
                "all other settings of the agent again.",
                "Call the agent once and look at its logs.",
            ),
            careful="Code with an old SDK gets no credentials any more.",
            look=("bedrock-agentcore-control", "GetAgentRuntime", "agentRuntimeId"),
        ),
        Check(
            "agentcore",
            "runtime",
            "AGENTCORE",
            5,
            Severity.HIGH,
            "open_policy",
            "Policy of an agent or gateway lets in every AWS account",
            "Its own policy names everybody without a condition, and callers sign in with IAM. "
            "With tokens such a policy is needed and is no finding.",
            "Anybody with an AWS account can use the agent and its tools, and you pay for it.",
            "Name the accounts or roles that may call it.",
            _GUIDE + "resource-based-policies.html",
            lambda value: {"everybody": True} if value else None,
            also=("gateway",),
            steps=(
                "See who calls it, for example with CloudTrail.",
                "Name exactly those accounts or roles as principal, or add aws:PrincipalOrgID.",
            ),
            careful="Callers from other accounts that are not named any more are refused.",
            from_outside=True,
            entrance="can be called by every AWS account",
        ),
    ),
    kinds={
        "runtime": "agent",
        "gateway": "gateway",
        "code-interpreter": "code interpreter",
        "browser": "browser",
    },
)
