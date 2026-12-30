"""`awsherlock cicd` and the agent's workflow tool, without AWS, GitHub or a model."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from awsherlock.agent.citations import check_citations
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.aws.context import ScanContext
from awsherlock.cli import app
from awsherlock.collectors.common import CollectionResult
from awsherlock.snapshot import Snapshot, read_snapshot
from test_codebuild_codepipeline import Client, context, project
from test_workflows import ENTRY, ROLE, steps, write

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"


@pytest.fixture
def repository(tmp_path):
    write(tmp_path, ENTRY.replace("ROLE", ROLE), "deploy.yml")
    return tmp_path


@pytest.fixture
def aws(monkeypatch):
    """AWS answers with the demo snapshot's IAM roles and nothing else."""
    source = read_snapshot(DEMO)
    asked = []

    def capture(scan_context, services, progress=None, *, max_workers=1):
        asked.append((scan_context.region, services))
        return Snapshot(
            source.metadata,
            {name: source.services.get(name, CollectionResult()) for name in services},
            (),
            2,
        )

    monkeypatch.setattr("awsherlock.agent.session.capture_snapshot", capture)
    monkeypatch.setattr(
        "awsherlock.agent.command.create_scan_context",
        lambda profile, **options: ScanContext("0" * 12, "a", "aws", None, "x", session=None),
    )
    return asked


def run(*arguments):
    return CliRunner().invoke(app, ["cicd", *map(str, arguments)])


def test_files_alone_need_no_aws(repository, monkeypatch):
    monkeypatch.setattr(
        "awsherlock.agent.command.create_scan_context",
        lambda *args, **options: pytest.fail("Workflow files must not open AWS"),
    )
    result = run(repository)
    assert result.exit_code == 0
    text = result.stdout
    assert "AWSH-GHA-002" in text and "deploy.yml" in text and "not scanned" in text


def test_region_adds_the_role_behind_the_workflow(repository, aws):
    result = run(repository, "--regions", "eu-west-1")
    assert aws == [("eu-west-1", ["iam", "codebuild", "codepipeline"])]
    assert "example-webhook-role, which has AdministratorAccess" in " ".join(result.stdout.split())
    document = json.loads(run(repository, "--regions", "eu-west-1", "--output", "json").stdout)
    assert document["findings"][0]["lead"] == "PIPELINE-ENTRY-BROAD-ROLE"
    assert document["aws"][0]["region"] == "eu-central-1"


def test_exit_codes(repository, tmp_path):
    assert run(repository, "--fail-on", "high").exit_code == 3
    write(repository, "on: [", "broken.yml")
    result = run(repository)
    assert result.exit_code == 1 and "broken.yml" in result.stdout
    assert run(repository, "--fail-on", "medium").exit_code == 3
    empty = tmp_path / "empty"
    empty.mkdir()
    result = run(empty)
    assert result.exit_code == 1 and "No .github/workflows" in result.stderr
    for bad in (["--output", "html"], ["--fail-on", "low"], ["--regions", "x y"]):
        assert run(repository, *bad).exit_code == 2


def test_sarif_names_the_file_and_the_line(repository, aws):
    result = run(repository, "--output", "sarif", "--fail-on", "high")
    assert result.exit_code == 3
    (part,) = json.loads(result.stdout)["runs"]
    rules = {rule["id"] for rule in part["tool"]["driver"]["rules"]}
    assert all(entry["ruleId"] in rules for entry in part["results"])
    place = part["results"][0]["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == ".github/workflows/deploy.yml"
    assert place["region"]["startLine"] > 1 and part["properties"]["incomplete"] is False
    write(repository, "on: [", "broken.yml")
    result = run(repository, "--output", "sarif", "--regions", "eu-west-1")
    (part,) = json.loads(result.stdout)["runs"]
    assert part["properties"]["incomplete"] and "broken.yml" in str(part["properties"]["notRead"])
    assert "AWSH-CB-001" in {rule["id"] for rule in part["tool"]["driver"]["rules"]}


def test_file_names_cannot_control_the_terminal(tmp_path):
    text = steps("push", "- uses: some/thing@v1").replace("build:", '"b\\e[2Jx":')
    write(tmp_path, text)
    result = run(tmp_path)
    assert result.exit_code == 0 and "\x1b[2J" not in result.output


def test_agent_reads_only_the_given_folder(repository):
    snapshot = read_snapshot(DEMO)
    without = AgentSession(snapshot=snapshot)
    assert "scan_workflows" not in [tool.__name__ for tool in build_tools(without)]
    with pytest.raises(AgentError):
        without.workflows()
    session = AgentSession(snapshot=snapshot, workflow_root=repository)
    tool = {tool.__name__: tool for tool in build_tools(session)}["scan_workflows"]
    assert set(tool.__annotations__) == {"offset", "return"}  # The model cannot name a folder.
    assert check_citations("[AWSH-GHA-002]", session).unbacked == ("AWSH-GHA-002",)
    document = json.loads(tool())
    assert document["total"] == 1 and document["findings"][0]["lead"]
    assert str(repository) not in json.dumps(document)
    assert check_citations("[AWSH-GHA-002]", session).unbacked == ()
    write(repository, "on: [", "broken.yml")
    tool()
    assert any("broken.yml" in gap for gap in session.gaps())


def test_agent_scans_codebuild_without_leaking_values():
    session = AgentSession(connect=lambda: context(Client([project()])), regions=["eu-west-1"])
    tools = {tool.__name__: tool for tool in build_tools(session)}
    summary = json.loads(tools["run_scan"](services=["codebuild"]))["scans"][0]
    assert summary["findings"]["HIGH"] == 3
    leads = json.loads(tools["list_leads"](scan_id=summary["scan_id"]))["leads"]
    assert leads[0]["pattern_id"] == "PIPELINE-ENTRY-BROAD-ROLE"
