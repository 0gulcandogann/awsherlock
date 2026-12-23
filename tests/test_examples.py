import json
from pathlib import Path
from unittest.mock import Mock

from typer.testing import CliRunner
from awsherlock.cli import app
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.reporting import render_html
from awsherlock.snapshot import read_snapshot

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_demo_reports_match_snapshot(monkeypatch, tmp_path):
    source = EXAMPLES / "demo-snapshot.json"
    report = evaluate_snapshot(read_snapshot(source))
    assert (
        json.loads((EXAMPLES / "demo-report.json").read_text(encoding="utf-8")) == report.to_dict()
    )
    assert (EXAMPLES / "demo-report.html").read_text(encoding="utf-8") == render_html(report)
    assert report.metadata["account_id"] == "000000000000"
    assert len(report.findings) == 4
    monkeypatch.setattr(
        "awsherlock.cli.create_scan_context", Mock(side_effect=AssertionError("Demo is offline"))
    )
    for options in (
        [],
        ["--output", "json"],
        ["--output", "html", "--report-file", str(tmp_path / "demo.html")],
    ):
        result = CliRunner().invoke(app, ["scan", str(source), *options])
        assert result.exit_code == 1
        assert "Invalid" not in result.output
    assert (tmp_path / "demo.html").is_file()


def test_investigation_demo_report_matches_snapshot(tmp_path):
    source = EXAMPLES / "demo-investigation-snapshot.json"
    output = tmp_path / "investigation.html"
    result = CliRunner().invoke(
        app, ["scan", str(source), "--output", "html", "--report-file", str(output)]
    )
    assert result.exit_code == 1  # The synthetic snapshot has incomplete coverage.
    assert (EXAMPLES / "demo-investigation-report.html").read_text(
        encoding="utf-8"
    ) == output.read_text(encoding="utf-8")


def test_pipeline_demo_joins_the_demo_role():
    from awsherlock.agent.session import AgentSession
    from awsherlock.workflows.links import report_to_dict
    from awsherlock.workflows.rules import scan_repository

    session = AgentSession(snapshot=read_snapshot(EXAMPLES / "demo-investigation-snapshot.json"))
    document = report_to_dict(
        scan_repository(EXAMPLES / "insecure-pipeline"), session.scans.values()
    )
    checks = [finding["check_id"] for finding in document["findings"]]
    assert checks == ["AWSH-GHA-002", "AWSH-GHA-003", "AWSH-GHA-004"]
    assert document["findings"][0]["lead"] == "PIPELINE-ENTRY-BROAD-ROLE"
