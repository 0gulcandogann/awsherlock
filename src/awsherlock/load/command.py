"""Terminal and JSON output of `awsherlock load`."""

from collections.abc import Sequence
import json
from pathlib import Path

from botocore.exceptions import BotoCoreError
import typer

from awsherlock.agent.command import open_session
from awsherlock.agent.session import AgentError, Scan
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.load.models import LoadError, Measurement, measurements_to_json, read_measurements
from awsherlock.load.rules import (
    NOT_EVALUATED,
    evaluate,
    report_to_dict,
    security_links,
    shown_trend,
    sparkline,
)
from awsherlock.models import Severity
from awsherlock.snapshot import SnapshotError
from awsherlock.terminal import CYAN, GREEN, ORANGE, RED, YELLOW, message

_COLORS = {
    Severity.CRITICAL: RED,
    Severity.HIGH: RED,
    Severity.MEDIUM: YELLOW,
    Severity.LOW: CYAN,
    Severity.INFO: CYAN,
}


def _chart(days: Sequence[float | None]) -> str:
    """Plain digits where the terminal cannot show bars."""
    line = sparkline(days)
    try:
        line.encode(typer.get_text_stream("stdout").encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        top = max((value for value in days if value is not None), default=0) or 1
        return "".join("." if value is None else str(round(value / top * 9)) for value in days)
    return line


def _show(measurements: Sequence[Measurement], scans: Sequence[Scan]) -> None:
    found = False
    for entry in measurements:
        message(
            f"{len(entry.subjects)} resources measured in {terminal_text(entry.region)}, "
            f"last 14 days, {entry.requests} CloudWatch requests",
            style=GREEN,
        )
        for finding in evaluate(entry):
            found = True
            subject = finding.subject
            message(
                f"\n{finding.severity.value:<8} {finding.check.title}",
                style=_COLORS[finding.severity],
            )
            message(
                f"         {subject.service} {terminal_text(subject.name)}   "
                f"{finding.check.identifier}"
            )
            message(f"         {finding.detail}")
            trend = shown_trend(finding)
            if trend is not None:
                message(f"         {_chart(trend.days)}  {trend.label}", style=ORANGE)
            for check, severity, title in security_links(finding, scans)[:2]:
                message(f"         Also {severity}: {title} [{check}]", style=RED)
    if not found:
        message("No findings. This does not mean there is room for more load.")
    gaps = [gap for entry in measurements for gap in entry.gaps()]
    if gaps:
        message("\nNot fully measured:", style=YELLOW)
        for gap in gaps:
            message(f"  {terminal_text(gap)}", style=YELLOW)
    message(f"\nNot evaluated: {'; '.join(NOT_EVALUATED)}.", style=CYAN)


def run_load(
    *,
    profile: str | None = None,
    regions: Sequence[str] | None = None,
    expect_account: str | None = None,
    limit: int,
    source: Path | None = None,
    save: Path | None = None,
    snapshot_path: Path | None = None,
    output: str = "console",
    fail_on: str | None = None,
) -> int:
    """Measure load, or evaluate a saved measurement."""
    try:
        scans: list[Scan] = []
        if snapshot_path is not None:
            saved = open_session(
                profile=None, regions=None, snapshot_path=snapshot_path, expect_account=None
            )
            scans = list(saved.scans.values())
        if source is not None:
            measurements = read_measurements(source)
        else:
            session = open_session(
                profile=profile,
                regions=regions,
                snapshot_path=None,
                expect_account=expect_account,
                max_scans=None,
            )
            session.progress = lambda stage, done, total: message(
                f"{stage} ...", style=CYAN, err=True
            )
            measurements = session.measure_load(limit=limit)
        if save is not None:
            with save.open("x", encoding="utf-8", newline="\n") as file:
                file.write(measurements_to_json(measurements))
            message(f"Saved: {terminal_text(str(save))}", style=GREEN, err=True)
    except (LoadError, AgentError, SessionError, SnapshotError) as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        return 1
    except BotoCoreError:
        message("Error: Could not read the AWS profile configuration.", style=RED, err=True)
        return 1
    except FileExistsError:
        message("Error: That file already exists. Choose another name.", style=RED, err=True)
        return 1
    except OSError:
        message("Error: Could not write that file.", style=RED, err=True)
        return 1
    if output == "json":
        typer.echo(json.dumps(report_to_dict(measurements, scans), indent=2, sort_keys=True))
    else:
        _show(measurements, scans)
    order = list(Severity)
    if fail_on is not None and any(
        order.index(finding.severity) <= order.index(Severity(fail_on.upper()))
        for entry in measurements
        for finding in evaluate(entry)
    ):
        return 3
    return 1 if any(entry.incomplete for entry in measurements) else 0
