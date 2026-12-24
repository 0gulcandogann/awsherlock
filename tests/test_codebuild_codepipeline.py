"""CodeBuild and CodePipeline scanning with synthetic read-only responses."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from awsherlock.agent.session import AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.aws.context import ScanContext
from awsherlock.collectors.codebuild import collect_codebuild, pull_request_access
from awsherlock.collectors.common import InvalidResponse
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.html_report import HtmlScope
from awsherlock.investigation_engine import build_investigations
from awsherlock.leads import investigation_leads
from awsherlock.reporting import render_html, render_json
from awsherlock.sarif import render_sarif
from awsherlock.scanner import DEFAULT_SERVICES
from awsherlock.snapshot import capture_snapshot, snapshot_from_dict

ACCOUNT, REGION = "123456789012", "eu-west-1"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
PLANTED = "PLANTED-SECRET-VALUE"
PULL = {"type": "EVENT", "pattern": "PULL_REQUEST_CREATED, PULL_REQUEST_UPDATED"}


def denied(operation):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": PLANTED}}, operation)


def project(name="deploy", **changes):
    return {
        "name": name,
        "arn": f"arn:aws:codebuild:{REGION}:{ACCOUNT}:project/{name}",
        "serviceRole": f"arn:aws:iam::{ACCOUNT}:role/service-role/build",
        "projectVisibility": "PRIVATE",
        "description": PLANTED,
        "source": {"type": "GITHUB", "location": PLANTED, "buildspec": PLANTED},
        "environment": {
            "environmentVariables": [
                {"name": "STAGE", "value": PLANTED},
                {"name": "DB_PASSWORD", "value": PLANTED, "type": "PLAINTEXT"},
                {"name": "GITHUB_TOKEN", "value": PLANTED},
                {"name": "SECRET_ARN", "value": PLANTED},
                {"name": "EMPTY_TOKEN", "value": ""},
                {"name": "API_KEY", "value": PLANTED, "type": "SECRETS_MANAGER"},
            ],
            "registryCredential": {"credential": PLANTED},
        },
        "webhook": {"secret": PLANTED, "payloadUrl": PLANTED, "filterGroups": [[PULL]]},
        **changes,
    }


def pipeline(name="release", provider="GitHub", owner="ThirdParty", **changes):
    return {
        "pipeline": {
            "name": name,
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/pipeline",
            "stages": [
                {
                    "name": "Source",
                    "actions": [
                        {
                            "name": "Source",
                            "actionTypeId": {
                                "category": "Source",
                                "owner": owner,
                                "provider": provider,
                                "version": "1",
                            },
                            "configuration": {"OAuthToken": PLANTED, "Repo": PLANTED},
                        }
                    ],
                },
                {
                    "name": "Build",
                    "actions": [
                        {
                            "name": "Build",
                            "actionTypeId": {
                                "category": "Build",
                                "owner": "AWS",
                                "provider": "CodeBuild",
                                "version": "1",
                            },
                            "configuration": {
                                "ProjectName": "deploy",
                                "EnvironmentVariables": PLANTED,
                            },
                        }
                    ],
                },
            ],
            **changes,
        },
        "metadata": {"pipelineArn": f"arn:aws:codepipeline:{REGION}:{ACCOUNT}:{name}"},
    }


class Client:
    """One fake for codebuild, codepipeline and iam; values may be errors."""

    def __init__(self, projects=(), pipelines=(), policies=None, pages=1):
        self.projects = {item["name"]: item for item in projects}
        self.pipelines = {item["pipeline"]["name"]: item for item in pipelines}
        self.policies = policies if policies is not None else [ADMIN]
        self.pages = pages
        self.batches = []
        self.role_reads = []

    def get_paginator(self, operation):
        client = self

        class Pages:
            def paginate(self, **arguments):
                if operation == "list_projects":
                    names = list(client.projects)
                    for index in range(client.pages):
                        yield {"projects": names[index :: client.pages]}
                elif operation == "list_pipelines":
                    yield {"pipelines": [{"name": name} for name in client.pipelines]}
                else:
                    assert operation == "list_attached_role_policies"
                    client.role_reads.append(arguments["RoleName"])
                    if isinstance(client.policies, Exception):
                        raise client.policies
                    yield {"AttachedPolicies": [{"PolicyArn": arn} for arn in client.policies]}

        return Pages()

    def batch_get_projects(self, *, names):
        self.batches.append(len(names))
        return {"projects": [self.projects[name] for name in names if self.projects[name]]}

    def get_pipeline(self, *, name):
        item = self.pipelines[name]
        if isinstance(item.get("error"), Exception):
            raise item["error"]
        return item


def context(client):
    session = SimpleNamespace(client=lambda service, **options: client, events=Mock())
    return ScanContext(ACCOUNT, "arn", "aws", None, REGION, session=session)


def scan(client, services=("codebuild", "codepipeline")):
    snapshot = capture_snapshot(context(client), list(services))
    return snapshot, evaluate_snapshot(snapshot)


def test_insecure_project_and_pipeline_report_every_check():
    client = Client([project(projectVisibility="PUBLIC_READ")], [pipeline()])
    snapshot, report = scan(client)
    assert [finding.id for finding in report.findings] == [
        "AWSH-CB-001",
        "AWSH-CB-002",
        "AWSH-CB-003",
        "AWSH-CB-004",
        "AWSH-CP-001",
        "AWSH-CP-002",
    ]
    assert not report.incomplete
    names = next(finding for finding in report.findings if finding.id == "AWSH-CB-002")
    assert names.evidence == {"secret_like_names": ["DB_PASSWORD", "GITHUB_TOKEN"]}
    replayed = evaluate_snapshot(snapshot_from_dict(snapshot.to_dict()))
    assert replayed.to_dict() == report.to_dict()


def test_secure_configuration_has_no_findings():
    safe = project(
        environment={"environmentVariables": []},
        webhook={
            "filterGroups": [[PULL]],
            "pullRequestBuildPolicy": {"requiresCommentApproval": "ALL_PULL_REQUESTS"},
        },
    )
    source = pipeline(provider="CodeStarSourceConnection", owner="AWS")
    client = Client([safe], [source], policies=["arn:aws:iam::123456789012:policy/Deploy"])
    _, report = scan(client)
    assert report.findings == [] and not report.incomplete


def test_no_secret_value_leaves_the_collector(caplog):
    caplog.set_level(logging.DEBUG)
    client = Client([project()], [pipeline()])
    snapshot, report = scan(client)
    session = AgentSession(snapshot=snapshot)
    tools = {tool.__name__: tool for tool in build_tools(session)}
    outputs = [
        json.dumps(snapshot.to_dict()),
        render_json(report),
        str(render_sarif(report)),
        render_html(report, scopes=[HtmlScope(snapshot, report)]),
        *(
            tools["get_finding"](scan_id="scan-1", index=index)
            for index in range(len(report.findings))
        ),
        tools["get_coverage"](scan_id="scan-1"),
        repr(snapshot),
        caplog.text,
    ]
    assert all(PLANTED not in output for output in outputs)
    failing = Client([project()], [pipeline()], policies=denied("ListAttachedRolePolicies"))
    snapshot, report = scan(failing)
    assert PLANTED not in json.dumps(snapshot.to_dict()) + render_json(report)


def actor(pattern, **extra):
    return {"type": "ACTOR_ACCOUNT_ID", "pattern": pattern, **extra}


PUSH = {"type": "EVENT", "pattern": "PUSH"}


@pytest.mark.parametrize(
    ("webhook", "expected"),
    [
        (None, "none"),
        ({"filterGroups": [[PUSH]]}, "none"),
        ({"filterGroups": [[{"type": "EVENT", "pattern": "PULL_REQUEST_MERGED"}]]}, "none"),
        ({"filterGroups": []}, "unfiltered"),
        ({"filterGroups": [[PULL]]}, "open"),
        ({"filterGroups": [[PULL, {"type": "BASE_REF", "pattern": "^refs/heads/main$"}]]}, "open"),
        ({"filterGroups": [[PULL, actor("^(1|2)$")]]}, "filtered"),
        ({"filterGroups": [[PULL, actor("^1$|^2$")]]}, "filtered"),
        ({"filterGroups": [[PULL, actor("123")]]}, "open"),
        ({"filterGroups": [[PULL, actor("^1$|2")]]}, "open"),
        ({"filterGroups": [[PULL, actor("^1|2$")]]}, "open"),
        ({"filterGroups": [[PULL, actor("^1$", excludeMatchedPattern=True)]]}, "open"),
        ({"filterGroups": [[PULL, actor("^1$")], [PULL]]}, "open"),
        (
            {
                "filterGroups": [[PULL]],
                "pullRequestBuildPolicy": {"requiresCommentApproval": "FORK_PULL_REQUESTS"},
            },
            "approval",
        ),
        (
            {
                "filterGroups": [[PULL]],
                "pullRequestBuildPolicy": {"requiresCommentApproval": "DISABLED"},
            },
            "open",
        ),
    ],
)
def test_pull_request_access(webhook, expected):
    assert pull_request_access({"webhook": webhook} if webhook is not None else {}) == expected


@pytest.mark.parametrize("webhook", ["text", {"filterGroups": "x"}, {"filterGroups": [["x"]]}])
def test_malformed_webhook_is_not_a_pass(webhook):
    with pytest.raises(InvalidResponse):
        pull_request_access({"webhook": webhook})
    _, report = scan(Client([project(webhook=webhook)]), ["codebuild"])
    assert report.incomplete and "AWSH-CB-001" not in {item.id for item in report.findings}


def test_pages_batches_and_missing_projects():
    client = Client([project(f"p{index}") for index in range(230)], pages=3)
    result = collect_codebuild(context(client))
    assert client.batches == [100, 100, 30] and len(result.resources) == 230
    assert client.role_reads == ["build"]  # The shared role is read once.
    client.projects["p7"] = None
    result = collect_codebuild(context(client))
    assert [issue.resource_id for issue in result.issues] == ["p7"]


def test_denied_reads_stay_incomplete_and_keep_other_facts():
    broken = {"pipeline": {"name": "broken"}, "error": denied("GetPipeline")}
    client = Client([project()], [pipeline(), broken], policies=denied("X"))
    _, report = scan(client)
    ids = {finding.id for finding in report.findings}
    assert {"AWSH-CB-001", "AWSH-CP-001"} <= ids
    assert not {"AWSH-CB-004", "AWSH-CP-002"} & ids and report.incomplete


def test_role_in_another_account_is_unknown():
    foreign = project(serviceRole="arn:aws:iam::999999999999:role/build")
    snapshot, report = scan(Client([foreign]), ["codebuild"])
    assert report.incomplete and snapshot.relationships == ()


def test_pipeline_links_to_its_role_and_build():
    snapshot, _ = scan(Client([project()], [pipeline()]))
    edges = {
        (edge.source.resource_id, edge.relationship_type.value, edge.target.resource_id)
        for edge in snapshot.relationships
    }
    assert edges == {
        ("deploy", "RUNS_AS", "build"),
        ("release", "RUNS_AS", "pipeline"),
        ("release", "USES", "deploy"),
    }


def test_open_build_with_a_broad_role_is_a_lead_and_investigation():
    snapshot, report = scan(Client([project()], [pipeline()]))
    leads = investigation_leads(snapshot, report=report)["leads"]
    assert [lead["pattern_id"] for lead in leads] == ["PIPELINE-ENTRY-BROAD-ROLE"]
    result = build_investigations(snapshot, report=report)
    investigation = result.investigations[0].to_dict()
    assert investigation["priority"] == "HIGH" and investigation["priority_status"] == "PROVISIONAL"
    unknown = {item["code"] for item in investigation["unknown"]}
    assert "REPOSITORY_VISIBILITY_NOT_EVALUATED" in unknown
    closed = project(webhook={"filterGroups": [[PUSH]]})
    snapshot, report = scan(Client([closed]))
    assert investigation_leads(snapshot, report=report)["leads"] == []


def test_services_are_opt_in_and_need_a_region():
    assert not {"codebuild", "codepipeline"} & set(DEFAULT_SERVICES)
    result = collect_codebuild(ScanContext(ACCOUNT, "arn", "aws", None, None, session=None))
    assert result.issues[0].operation == "Region"
