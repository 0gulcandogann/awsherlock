"""Automation exits distinguish risk from incomplete evidence."""

import json
from unittest.mock import Mock

from typer.testing import CliRunner

from awsherlock.cli import app
from awsherlock.snapshot import write_snapshot
from test_diff import sample


def paths(tmp_path, before, after):
    earlier, later = tmp_path / "before.json", tmp_path / "after.json"
    write_snapshot(before, earlier)
    write_snapshot(after, later)
    return str(earlier), str(later)


def test_scan_high_critical_incomplete_and_default(monkeypatch, tmp_path):
    blocked = Mock(side_effect=AssertionError("No AWS"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", blocked)
    unsafe, safe = paths(tmp_path, sample(False), sample(True))
    runner = CliRunner()
    assert runner.invoke(app, ["scan", unsafe, "--output", "json"]).exit_code == 0
    high = runner.invoke(app, ["scan", unsafe, "--output", "json", "--fail-on", "high"])
    assert high.exit_code == 3 and json.loads(high.stdout)["summary"]["findings"] == 1
    assert runner.invoke(app, ["scan", unsafe, "--fail-on", "critical"]).exit_code == 0
    assert runner.invoke(app, ["scan", safe, "--fail-on", "high"]).exit_code == 0
    assert runner.invoke(app, ["scan", unsafe, "--fail-on", "new"]).exit_code == 2
    blocked.assert_not_called()
