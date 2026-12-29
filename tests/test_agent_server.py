"""A real MCP client talks to the installed `awsherlock mcp` command over stdio.

The client runs in a child process because the test suite blocks sockets, which Windows
event loops need internally.
"""

import json
from pathlib import Path
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from awsherlock.cli import app

DEMO = str(Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json")

CLIENT = r"""
import json, sys
import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    arguments, calls = json.loads(sys.argv[1]), json.loads(sys.argv[2])
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "awsherlock", "mcp", *arguments],
        env={"AWS_EC2_METADATA_DISABLED": "true", "AWS_CONFIG_FILE": "none",
             "AWS_SHARED_CREDENTIALS_FILE": "none"},
    )
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        start = await session.initialize()
        tools = (await session.list_tools()).tools
        results = {}

        async def call(index, name, values):
            result = await session.call_tool(name, values)
            results[index] = [bool(result.is_error), result.content[0].text]

        async with anyio.create_task_group() as group:
            for index, (name, values) in enumerate(calls):
                group.start_soon(call, index, name, values)
        print(json.dumps({
            "instructions": start.instructions,
            "tools": {tool.name: tool.annotations.read_only_hint for tool in tools},
            "results": [results[index] for index in range(len(calls))],
        }))

anyio.run(main)
"""


def talk(arguments, calls=()):
    pytest.importorskip("mcp")
    result = subprocess.run(
        [sys.executable, "-c", CLIENT, json.dumps(arguments), json.dumps(list(calls))],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_client_reads_a_snapshot_with_parallel_calls():
    answer = talk(
        ["--snapshot", DEMO],
        [
            ("list_leads", {"scan_id": "scan-1"}),
            ("list_findings", {"scan_id": "scan-1", "severity": "HIGH"}),
            ("get_coverage", {"scan_id": "scan-1"}),
            ("list_findings", {"scan_id": "scan-9"}),
            ("get_finding", {"scan_id": "scan-1", "index": "many"}),
        ],
    )
    assert "run_scan" not in answer["tools"] and all(answer["tools"].values())
    assert "scan-1" in answer["instructions"] and "list_leads" in answer["instructions"]
    leads, findings, coverage, unknown, invalid = answer["results"]
    assert not leads[0] and len(json.loads(leads[1])["leads"]) == 2
    assert not findings[0] and json.loads(findings[1])["total"] == 4
    assert not coverage[0]
    assert unknown[0] and "Unknown scan ID" in unknown[1]
    assert invalid[0] and "Traceback" not in invalid[1]


def test_server_starts_signed_out_and_explains_it_at_the_first_scan():
    answer = talk(
        ["--regions", "eu-west-1"],
        [
            ("run_scan", {"services": ["iam"]}),
            ("run_scan", {"services": ["iam"], "regions": ["us-east-1"]}),
            ("describe_check", {"check_id": "AWSH-S3-001"}),
        ],
    )
    assert list(answer["tools"])[0] == "run_scan" and "eu-west-1" in answer["instructions"]
    signed_out, outside, check = answer["results"]
    assert signed_out[0] and "no aws sign-in" in signed_out[1].lower()
    assert outside[0] and "us-east-1" in outside[1]
    assert not check[0] and "AWSH-S3-001" in check[1]


def test_setup_errors_never_use_standard_output(monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    result = CliRunner().invoke(app, ["mcp", "--snapshot", DEMO])
    assert result.exit_code == 1 and result.stdout == ""
    assert "pipx install --force awsherlock" in result.stderr


@pytest.mark.parametrize(
    "arguments",
    [
        ["mcp", "--snapshot", DEMO, "--regions", "eu-west-1"],
        ["mcp", "--regions", "not a region"],
        ["mcp", "--expect-account", "12"],
    ],
)
def test_invalid_options_are_rejected(arguments):
    assert CliRunner().invoke(app, arguments).exit_code == 2


def test_missing_snapshot_is_reported_on_standard_error():
    pytest.importorskip("mcp")
    result = CliRunner().invoke(app, ["mcp", "--snapshot", "missing.json"])
    assert result.exit_code == 1 and result.stdout == "" and "Could not read" in result.stderr


def test_shared_folder_carries_scans_and_used_ids(tmp_path):
    from awsherlock.agent import exchange
    from awsherlock.agent.session import AgentSession
    from awsherlock.snapshot import read_snapshot

    session = AgentSession(snapshot=read_snapshot(Path(DEMO)))
    exchange.save(session, tmp_path)
    reply = talk(["--session-dir", str(tmp_path)], [("list_findings", {"scan_id": "scan-1"})])
    assert reply["results"][0][0] is False
    assert session.used_scans() == []
    exchange.load(session, tmp_path)
    assert session.used_scans() == ["scan-1"] and list(session.scans) == ["scan-1"]
