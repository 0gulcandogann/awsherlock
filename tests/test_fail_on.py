"""Automation exits distinguish risk from incomplete evidence."""

from dataclasses import replace
import json
from unittest.mock import Mock

from typer.testing import CliRunner

from awsherlock.cli import app
from awsherlock.snapshot import write_snapshot
from test_diff import sample


def ssh(cidr):
    """A security group that opens port 22, which is HIGH when it is for everybody."""
    snapshot = sample(True)
    rule = {"protocol": "tcp", "from": 22, "to": 22, "cidrs": [cidr]}
    volume = snapshot.services["ec2"].resources[0]
    group = replace(volume, resource_type="security-group", data={"ingress": [rule]})
    snapshot.services["ec2"].resources[0] = group
    return snapshot


def paths(tmp_path, before, after):
    earlier, later = tmp_path / "before.json", tmp_path / "after.json"
    write_snapshot(before, earlier)
    write_snapshot(after, later)
    return str(earlier), str(later)


def test_scan_high_critical_incomplete_and_default(monkeypatch, tmp_path):
    blocked = Mock(side_effect=AssertionError("No AWS"))
    monkeypatch.setattr("awsherlock.cli.create_scan_context", blocked)
    unsafe, safe = paths(tmp_path, ssh("0.0.0.0/0"), ssh("10.0.0.0/8"))
    runner = CliRunner()
    assert runner.invoke(app, ["scan", unsafe, "--output", "json"]).exit_code == 0
    high = runner.invoke(app, ["scan", unsafe, "--output", "json", "--fail-on", "high"])
    assert high.exit_code == 3 and json.loads(high.stdout)["summary"]["findings"] == 1
    assert runner.invoke(app, ["scan", unsafe, "--fail-on", "critical"]).exit_code == 0
    assert runner.invoke(app, ["scan", safe, "--fail-on", "high"]).exit_code == 0
    assert runner.invoke(app, ["scan", unsafe, "--fail-on", "new"]).exit_code == 2
    blocked.assert_not_called()
