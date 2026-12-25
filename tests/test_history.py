"""Observed timestamps require explicit, ordered snapshot inputs."""

from dataclasses import replace
from datetime import timedelta

import pytest

from awsherlock.history import HistoryError, finding_history, render_history_json
from test_diff import sample


def later(snapshot, *, scan_id="second"):
    return replace(
        snapshot,
        metadata=replace(
            snapshot.metadata,
            scan_id=scan_id,
            started_at=snapshot.metadata.started_at + timedelta(days=1),
        ),
    )


def test_first_last_observed_and_coverage_without_resolution_claim():
    first = sample(False)
    second = later(sample(None, issue=True))
    result = finding_history([first, second])
    assert result["schema_version"] == 1 and result["kind"] == "finding-history"
    assert result["incomplete"] is True
    assert result["scans"][1]["coverage"]["ec2"] != "COMPLETE"
    finding = result["findings"][0]
    assert finding["first_scan_id"] == finding["last_scan_id"] == "sample"
    assert finding["observed_scan_count"] == 1
    assert "resolved" not in render_history_json(result).lower()
    assert "evidence" not in render_history_json(result).lower()


def test_multiple_observations_and_zero_findings():
    first = sample(False)
    second = later(sample(False))
    result = finding_history([first, second])
    assert result["findings"][0]["last_scan_id"] == "second"
    assert result["findings"][0]["observed_scan_count"] == 2
    assert finding_history([sample(True), later(sample(True))])["findings"] == []


@pytest.mark.parametrize(
    "snapshots",
    [
        [sample(False)],
        [sample(False), sample(False)],
        [sample(False), later(sample(False, region="us-east-1"))],
        [sample(False), later(sample(False, account="999999999999"))],
    ],
)
def test_invalid_history_scope_or_order(snapshots):
    with pytest.raises(HistoryError):
        finding_history(snapshots)
