from awsherlock.html_report import HtmlScope
import json
from pathlib import Path
from unittest.mock import Mock

from typer.testing import CliRunner
from awsherlock.cli import app
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.reporting import render_html
from awsherlock.snapshot import read_snapshot

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_demo_reports_match_snapshot(monkeypatch):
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
    result = CliRunner().invoke(app, ["scan", str(source)])
    assert result.exit_code == 1 and json.loads(result.stdout) == report.to_dict()


def test_investigation_demo_report_matches_snapshot():
    snapshot = read_snapshot(EXAMPLES / "demo-investigation-snapshot.json")
    report = evaluate_snapshot(snapshot)
    assert report.incomplete
    saved = (EXAMPLES / "demo-investigation-report.html").read_text(encoding="utf-8")
    assert saved == render_html(report, scopes=[HtmlScope(snapshot, report)])
    parts = ("leads-title", "findings-title", "relationships-title", "coverage-title")
    places = [saved.index(f'id="{part}"') for part in parts]
    assert places == sorted(places)  # The long tables do not stand before the findings.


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
