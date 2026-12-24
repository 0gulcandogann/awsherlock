"""Command-line entry point for AWSherlock."""

from typing import Annotated
from pathlib import Path
from contextlib import nullcontext
import json
import os
import sys
import math
import shlex
from dataclasses import replace
from time import perf_counter

import typer

from awsherlock import __version__, updates
from awsherlock.activity import scan_activity
from awsherlock.help import RootHelpGroup
from awsherlock.aws.sdk import botocore_config
from awsherlock.aws.session import (
    SessionError,
    create_scan_context,
    validate_region,
    validate_account_id,
    verify_account_id,
)
from awsherlock.snapshot import (
    SERVICES_AT_ONCE,
    SnapshotError,
    capture_snapshot,
    read_snapshot,
    write_snapshot,
    snapshot_saver,
)
from awsherlock.scanner import SERVICES, parse_services
from awsherlock.registry import SERVICE_SPECS
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.organization import scan_organization
from awsherlock.reporting import (
    render_console,
    render_json,
    render_html,
    write_report,
    render_check_description,
)
from awsherlock.html_report import HtmlScope
from awsherlock.sarif import render_sarif
from awsherlock.diff import compare_snapshots, render_diff_json
from awsherlock.history import HistoryError, finding_history, render_history_json
from awsherlock.correlation import CorrelationError
from awsherlock.leads import investigation_leads, render_leads_json
from awsherlock.investigation import (
    InvestigationError,
    build_evidence_pack,
    render_evidence_json,
    render_evidence_html,
)
from awsherlock.coverage_intelligence import (
    build_coverage_diagnostics,
    render_coverage_console,
    render_coverage_json,
)
from awsherlock.suppressions import SuppressionError, read_suppressions, apply_suppressions
from awsherlock.branding import terminal_banner, terminal_text
from awsherlock.catalog import check_catalog, describe_check
from awsherlock.diagnostics import runtime_diagnostics
from awsherlock.terminal import (
    GREEN,
    ORANGE,
    RED,
    YELLOW,
    configure_typer_styles,
    color_option,
    field,
    message,
)
from awsherlock.regional import collection_scopes, parse_regions, scan_regions
from awsherlock.selection import (
    parse_check_selection,
    parse_account_selection,
    parse_ou_selection,
    parse_resource_selection,
)
from awsherlock.identity_config import IdentityOptions, read_inventory
from awsherlock.identity_display import show_identity, show_offline_identity, show_profiles
from awsherlock.identity_reporting import select_identity_summaries
from awsherlock.aws.profiles import list_profiles
from awsherlock.aws.context import ScanContext
from awsherlock.measurement import ScanMeasurements

configure_typer_styles()

app = typer.Typer(
    name="awsherlock",
    help="AWSherlock: an open-source AWS security scanner.",
    cls=RootHelpGroup,
    add_completion=False,
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)

_OPT_IN_SERVICES = tuple(spec.identifier for spec in SERVICE_SPECS if not spec.default_enabled)
_SERVICE_SELECTION_HELP = (
    f"Comma-separated services: {','.join(spec.identifier for spec in SERVICE_SPECS)}. "
    f"Opt-in: {', '.join(_OPT_IN_SERVICES)}."
)


@app.command("diff")
def diff_command(
    before: Annotated[Path, typer.Argument(help="Earlier normalized snapshot JSON.")],
    after: Annotated[Path, typer.Argument(help="Later normalized snapshot JSON.")],
    output: Annotated[
        str, typer.Option("--output", help="Comparison format: console or json.")
    ] = "console",
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on", help="Exit 3 for confidently NEW findings; UNKNOWN coverage exits 1."
        ),
    ] = None,
    include_leads: Annotated[
        bool,
        typer.Option(
            "--include-leads",
            help="Include evidence-aware Lead Delta (opt-in diff document v2); no Lead exit thresholds.",
        ),
    ] = False,
) -> None:
    """Compare two saved snapshots without AWS calls."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    if fail_on not in {None, "new"}:
        raise typer.BadParameter("Use new.", param_hint="--fail-on")
    try:
        comparison = compare_snapshots(
            read_snapshot(before), read_snapshot(after), include_leads=include_leads
        )
    except (SnapshotError, CorrelationError) as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read a snapshot file. Check both paths.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    if output == "json":
        typer.echo(render_diff_json(comparison), nl=False)
    else:
        summary = comparison["summary"]
        message(
            "Snapshot comparison: "
            + ", ".join(f"{status} {count}" for status, count in summary.items())
        )
        if not comparison["same_scope"]:
            message(
                "Account or region scope differs; unmatched findings are UNKNOWN.", style=YELLOW
            )
        for service in sorted(
            set(comparison["coverage"]["before"]) | set(comparison["coverage"]["after"])
        ):
            message(
                f"Coverage {service}: before {comparison['coverage']['before'].get(service, 'NOT_SCANNED')}, "
                f"after {comparison['coverage']['after'].get(service, 'NOT_SCANNED')}"
            )
        for change in comparison["changes"]:
            message(
                f"{change['status']} {change['check_id']} {terminal_text(change['account_id'])} "
                f"{terminal_text(change['resource_id'])}"
            )
        message("UNKNOWN means coverage or scope cannot establish a change.")
        if include_leads:
            delta = comparison["lead_delta"]
            message(
                "Lead Delta: "
                + ", ".join(f"{state} {count}" for state, count in delta["summary"].items())
            )
            for lead in delta["changes"]:
                subject = lead["subjects"][0]
                message(
                    f"{lead['state']} {lead['pattern_id']} / priority {lead['priority']} / "
                    f"{terminal_text(subject['account_id'])} / {terminal_text(subject['resource_id'])} / "
                    f"support {lead['support_comparison']}"
                )
            message(
                "NO_LONGER_OBSERVED is a disproved observed predicate, not proof of remediation. "
                "Lead states do not affect --fail-on new."
            )
    if fail_on == "new":
        uncertain = (
            not comparison["same_scope"]
            or comparison["summary"]["UNKNOWN"] > 0
            or any(
                status != "COMPLETE"
                for side in comparison["coverage"].values()
                for status in side.values()
            )
            or set(comparison["coverage"]["before"]) != set(comparison["coverage"]["after"])
        )
        if uncertain:
            raise typer.Exit(code=1)
        if comparison["summary"]["NEW"]:
            raise typer.Exit(code=3)


@app.command("paths")
def paths_command(
    snapshot: Annotated[Path, typer.Argument(help="Saved snapshot JSON with iam.")],
    output: Annotated[str, typer.Option("--output", help="Format: console or json.")] = "console",
) -> None:
    """Show how an IAM identity could make itself an administrator, without AWS calls."""
    from awsherlock.escalation import LIMITS, escalation_paths, sentence, to_dict

    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    try:
        paths = escalation_paths(read_snapshot(snapshot))
    except SnapshotError as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read the snapshot file. Check the path.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    if output == "json":
        typer.echo(json.dumps(to_dict(paths), indent=2, sort_keys=True))
        return
    for path in paths.found:
        message(terminal_text(sentence(path)), style=RED)
        message(f"  Allowed: {', '.join(path.method.actions)}")
        message(f"  {path.method.how}")
        message(f"  Correct: {path.method.instead}")
    message(f"{len(paths.found)} paths. {len(paths.administrators)} identities are administrators.")
    if paths.unread:
        message(f"{len(paths.unread)} attached policies are not in this scan.", style=YELLOW)
    if paths.unread_identities:
        message(f"{len(paths.unread_identities)} identities could not be read.", style=YELLOW)
    message(LIMITS, style=YELLOW)


@app.command("cis")
def cis_command(
    snapshots: Annotated[
        list[Path], typer.Argument(help="Saved snapshots of one account, one per region.")
    ],
    output: Annotated[str, typer.Option("--output", help="Format: console or json.")] = "console",
) -> None:
    """Arrange findings by the CIS AWS Foundations Benchmark 5.0.0, without AWS calls."""
    from awsherlock.compliance import BENCHMARK, LIMITS, Status, benchmark, to_dict

    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    try:
        saved = [read_snapshot(path) for path in snapshots]
    except SnapshotError as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read a snapshot file. Check the paths.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    if len({snapshot.metadata.account_id for snapshot in saved}) != 1:
        raise typer.BadParameter("The snapshots are from different accounts.")
    results = benchmark([evaluate_snapshot(snapshot) for snapshot in saved])
    if output == "json":
        typer.echo(json.dumps(to_dict(results), indent=2, sort_keys=True))
        return
    styles = {Status.FAIL: RED, Status.PASS: GREEN, Status.UNKNOWN: YELLOW}
    message(BENCHMARK)
    for result in results:
        item = result.requirement
        message(
            f"{result.status.value:<8}{item.number:<7}{item.title}", style=styles[result.status]
        )
        if result.findings:
            message(f"        {len(result.findings)} findings from {', '.join(item.checks)}")
        if result.why:
            message(f"        {result.why}")
    message(LIMITS, style=YELLOW)


@app.command("fix")
def fix_command(
    snapshot: Annotated[Path, typer.Argument(help="Saved snapshot JSON.")],
    check: Annotated[
        str | None, typer.Option("--check", help="Only this check, for example AWSH-S3-001.")
    ] = None,
    resource: Annotated[
        str | None, typer.Option("--resource", help="Only this resource name or ID.")
    ] = None,
) -> None:
    """Write commands and Terraform that correct findings, as Markdown. Runs none of them."""
    from awsherlock.fixes import document

    try:
        findings = evaluate_snapshot(read_snapshot(snapshot)).findings
    except SnapshotError as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read the snapshot file. Check the path.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    chosen = [
        finding
        for finding in findings
        if check in (None, finding.id) and resource in (None, finding.resource_id)
    ]
    if not chosen:
        message("No finding matches.", style=YELLOW, err=True)
        raise typer.Exit(code=1)
    typer.echo(document(chosen))


@app.command("history")
def history_command(
    snapshots: Annotated[
        list[Path], typer.Argument(help="Two or more ordered normalized snapshot JSON files.")
    ],
    output: Annotated[
        str, typer.Option("--output", help="History format: console or json.")
    ] = "console",
) -> None:
    """Show when findings were observed in supplied snapshots; no AWS calls."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    if len(snapshots) < 2:
        raise typer.BadParameter("Provide at least two snapshot paths.")
    try:
        history = finding_history([read_snapshot(path) for path in snapshots])
    except (SnapshotError, HistoryError) as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read a snapshot file. Check the paths.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    if output == "json":
        typer.echo(render_history_json(history), nl=False)
        return
    message(
        f"Observed finding history: {len(history['findings'])} finding identities across {len(history['scans'])} snapshots"
    )
    for scan in history["scans"]:
        statuses = ", ".join(
            f"{service} {status}" for service, status in sorted(scan["coverage"].items())
        )
        message(
            f"{terminal_text(scan['scan_id'])} / {terminal_text(scan['started_at'])}: {statuses}"
        )
    for finding in history["findings"]:
        message(
            f"{finding['check_id']} / {terminal_text(finding['resource_id'])}: first observed "
            f"{terminal_text(finding['first_observed_at'])}, last observed "
            f"{terminal_text(finding['last_observed_at'])} ({finding['observed_scan_count']} scan(s))"
        )
    message("Timestamps describe supplied observations only; absence does not prove remediation.")


@app.command("leads")
def leads_command(
    snapshot_path: Annotated[
        Path, typer.Argument(help="Normalized snapshot JSON to review offline.")
    ],
    output: Annotated[
        str, typer.Option("--output", help="Investigation view: console or json.")
    ] = "console",
) -> None:
    """Correlate observed security signals as review hints, without AWS calls."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    try:
        document = investigation_leads(read_snapshot(snapshot_path))
    except (SnapshotError, CorrelationError) as error:
        message(f"Error: {error}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read the snapshot file. Check the path.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    if output == "json":
        typer.echo(render_leads_json(document), nl=False)
    else:
        message(f"Investigation leads: {document['summary']['leads']}")
        for entry in document["coverage"]:
            message(f"Coverage {terminal_text(entry['service'])}: {terminal_text(entry['status'])}")
        for lead in document["leads"]:
            subject = lead["subjects"][0]
            message(
                f"{lead['pattern_id']} / {lead['priority']} / "
                f"{terminal_text(subject['account_id'])} / {terminal_text(subject['resource_id'])}"
            )
            message(lead["why_it_matters"])
            message(lead["next_step"])
        message("These are review hints, not verified attack paths or effective access.")
    if document["incomplete"]:
        raise typer.Exit(code=1)


@app.command("coverage")
def coverage_command(
    snapshot_path: Annotated[
        Path, typer.Argument(help="Normalized snapshot JSON to diagnose offline.")
    ],
    output: Annotated[
        str, typer.Option("--output", help="Coverage diagnostic format: console or json.")
    ] = "console",
    report_file: Annotated[
        Path | None,
        typer.Option("--report-file", help="Exclusive-create destination. Never overwrites."),
    ] = None,
) -> None:
    """Explain recorded coverage and uncertainty offline; never contacts AWS."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    try:
        if report_file is not None:
            if report_file.resolve() == snapshot_path.resolve():
                raise ValueError("Output destination resolves to the input snapshot")
            if report_file.exists():
                raise ValueError("Output destination already exists; refusing overwrite")
        snapshot = read_snapshot(snapshot_path)
        report = evaluate_snapshot(snapshot)
        document = build_coverage_diagnostics(snapshot, report)
        content = (
            render_coverage_json(document)
            if output == "json"
            else render_coverage_console(document)
        )
        if report_file is None:
            typer.echo(content, nl=False)
        else:
            write_report(content, report_file)
            message(f"Coverage diagnostics saved: {terminal_text(str(report_file))}", style=GREEN)
    except (SnapshotError, ValueError) as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message(
            "Error: Could not read the snapshot or exclusively create the output file.",
            style=RED,
            err=True,
        )
        raise typer.Exit(code=1) from None
    if document["summary"]["incomplete_services"]:
        raise typer.Exit(code=1)


@app.command("investigate")
def investigate_command(
    snapshot_path: Annotated[
        Path, typer.Argument(help="Saved snapshot to investigate entirely offline.")
    ],
    lead_id: Annotated[
        str | None,
        typer.Option(
            "--lead-id",
            help="Full, exact Lead ID; required for Evidence Packs, optional selection with --contextual.",
        ),
    ] = None,
    contextual: Annotated[
        bool,
        typer.Option(
            "--contextual",
            help="Export contextual investigations with explained priority and observed/inferred/unknown conditions; HTML includes an offline graph.",
        ),
    ] = False,
    output: Annotated[
        str, typer.Option("--output", help="Investigation format: json or html.")
    ] = "json",
    report_file: Annotated[
        Path | None,
        typer.Option(
            "--report-file",
            help="Exclusive-create destination; required for HTML. Never overwrites.",
        ),
    ] = None,
) -> None:
    """Export offline Evidence Packs or contextual investigations; incomplete evidence exits 1."""
    if not contextual and lead_id is None:
        raise typer.BadParameter(
            "Evidence Packs require --lead-id; use --contextual for all investigations.",
            param_hint="--lead-id",
        )
    if output not in {"json", "html"}:
        raise typer.BadParameter("Use json or html.", param_hint="--output")
    if output == "html" and report_file is None:
        raise typer.BadParameter("HTML requires --report-file.", param_hint="--report-file")
    try:
        if report_file is not None:
            if report_file.resolve() == snapshot_path.resolve():
                raise InvestigationError("Output destination resolves to the input snapshot")
            if report_file.exists():
                raise InvestigationError("Output destination already exists; refusing overwrite")
        if contextual:
            from dataclasses import replace
            from awsherlock.investigation_engine import (
                build_investigations,
                render_investigations_json,
            )
            from awsherlock.reporting import render_contextual_html

            result = build_investigations(read_snapshot(snapshot_path))
            if lead_id is not None:
                matches = tuple(item for item in result.investigations if item.lead_id == lead_id)
                if len(matches) != 1:
                    raise InvestigationError("LEAD_NOT_FOUND")
                result = replace(result, investigations=matches)
            content = (
                render_investigations_json(result)
                if output == "json"
                else render_contextual_html(result)
            )
            partial = result.incomplete
        else:
            pack = build_evidence_pack(read_snapshot(snapshot_path), lead_id)
            content = render_evidence_json(pack) if output == "json" else render_evidence_html(pack)
            partial = pack["status"] == "PARTIAL"
        if report_file is not None:
            write_report(content, report_file)
        else:
            typer.echo(content, nl=False)
    except (SnapshotError, CorrelationError, InvestigationError) as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except (OSError, RuntimeError):
        message(
            "Error: Could not read the snapshot or exclusively create the output file.",
            style=RED,
            err=True,
        )
        raise typer.Exit(code=1) from None
    if report_file is not None:
        artifact = "Contextual investigations" if contextual else "Evidence Pack"
        message(
            f"{output.upper()} {artifact} saved: {terminal_text(str(report_file))}", style=GREEN
        )
    if partial:
        message(
            "Partial evidence exported; review the artifact's coverage and limitations.",
            style=YELLOW,
            err=True,
        )
        raise typer.Exit(code=1)


def show_session_error(error: SessionError, profile: str | None) -> None:
    message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
    command = None
    if error.recovery == "profiles":
        command = "awsherlock profiles list"
    elif error.recovery in {"sso", "configuration"}:
        command = "aws sso login" if error.recovery == "sso" else "aws configure list"
        if profile is not None:
            if terminal_text(profile) != profile:
                command += " --help"
            else:
                quoted = (
                    "'" + profile.replace("'", "''") + "'"
                    if sys.platform == "win32"
                    else shlex.quote(profile)
                )
                command += f" --profile {quoted}"
    if command is not None:
        message(f"Next: {command}", err=True)


@app.command()
def whoami(
    profile: Annotated[
        str | None, typer.Option("--profile", help="Use a named AWS SDK profile.")
    ] = None,
    role: Annotated[
        str | None,
        typer.Option("--role", help="Assume this IAM role before identity verification."),
    ] = None,
    role_session_name: Annotated[
        str | None,
        typer.Option(
            "--role-session-name", help="Assumed-role session name (default: AWSherlock)."
        ),
    ] = None,
    external_id: Annotated[
        str | None,
        typer.Option("--external-id", help="External ID required by the role trust policy."),
    ] = None,
    region: Annotated[str | None, typer.Option("--region", help="Override the SDK region.")] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop if the verified account differs from this ID."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option(
            "--timeout", help="Set socket connect/read timeouts; not an overall deadline."
        ),
    ] = None,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Verify the effective AWS account/principal live, without collecting resources."""
    options = request_options(None, None, timeout, expect_account)
    try:
        context = create_scan_context(
            profile=profile,
            role=role,
            role_session_name=role_session_name,
            external_id=external_id,
            **({"region": region} if region is not None else {}),
            **options,
        )
    except SessionError as error:
        show_session_error(error, profile)
        raise typer.Exit(code=1) from None
    show_identity(context)
    message("Identity verification does not prove scanner permission coverage.")


profiles_app = typer.Typer(
    help="Inspect local AWS profile metadata; no AWS calls.", add_completion=False
)
app.add_typer(profiles_app, name="profiles")


@profiles_app.command("list")
def profiles_list(
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """List configured profile names and regions without resolving credentials."""
    try:
        profiles = list_profiles()
    except SessionError as error:
        show_session_error(error, None)
        raise typer.Exit(code=1) from None
    show_profiles(profiles)


def request_options(
    connect_timeout: float | None,
    read_timeout: float | None,
    timeout: float | None,
    expect_account: str | None,
) -> dict:
    """Validate local input before touching credentials or AWS."""
    if timeout is not None and (connect_timeout is not None or read_timeout is not None):
        raise typer.BadParameter(
            "--timeout cannot be combined with --connect-timeout or --read-timeout."
        )
    values = {
        "connect_timeout": timeout if timeout is not None else connect_timeout,
        "read_timeout": timeout if timeout is not None else read_timeout,
    }
    configured = {name: value for name, value in values.items() if value is not None}
    if any(not math.isfinite(value) or not 0 < value <= 3600 for value in configured.values()):
        raise typer.BadParameter(
            "Request timeouts must be finite seconds greater than 0 and at most 3600."
        )
    try:
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error), param_hint="--expect-account") from None
    options = {"client_config": botocore_config.Config(**configured)} if configured else {}
    if expect_account is not None:
        options["expect_account"] = expect_account
    return options


def opens_screen() -> bool:
    """Open the harness only for a person at a terminal, never inside a script or pipe."""
    return (
        sys.stdin is not None
        and sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.environ.get("TERM") != "dumb"
    )


def show_version(value: bool) -> None:
    """Print the version before processing commands."""
    if value:
        message(f"AWSherlock {__version__}", style=f"bold {ORANGE}")
        raise typer.Exit()


def update_installation(*, main: bool = False) -> None:
    """Install the newest release, or GitHub main for people who try unreleased changes."""
    message("Updating AWSherlock from GitHub main..." if main else "Updating AWSherlock...")
    try:
        message(updates.update(main=main), style=GREEN)
    except KeyboardInterrupt:
        message("Update cancelled.", style=YELLOW, err=True)
        raise typer.Exit(code=130) from None
    except updates.NotThereYet as error:
        message(terminal_text(str(error)), style=YELLOW, err=True)
        raise typer.Exit(code=1) from None
    except updates.UpdateError as error:
        message(f"Update failed: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None


@app.callback()
def main(
    ctx: typer.Context,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never. NO_COLOR is respected.",
        ),
    ] = None,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=show_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
    update: Annotated[
        bool,
        typer.Option(
            "--update",
            help="Install the newest release. The screen tells you when there is one.",
        ),
    ] = False,
    update_main: Annotated[
        bool,
        typer.Option("--update-main", help="Install unreleased changes from GitHub main."),
    ] = False,
    resume: Annotated[
        bool,
        typer.Option(
            "--resume", "-r", help="Choose an earlier session of the screen to go on with."
        ),
    ] = False,
    go_on: Annotated[
        bool, typer.Option("--continue", "-c", help="Go on with the last session of the screen.")
    ] = False,
    doctor: Annotated[
        bool,
        typer.Option(
            "--doctor", help="Show local installation and terminal diagnostics; no AWS calls."
        ),
    ] = False,
    list_checks: Annotated[
        bool, typer.Option("--list-checks", help="List supported checks without contacting AWS.")
    ] = False,
    list_services: Annotated[
        bool,
        typer.Option(
            "--list-services", help="List supported services and check counts; no AWS calls."
        ),
    ] = False,
    describe_check_id: Annotated[
        str | None,
        typer.Option(
            "--describe-check", help="Explain one supported check ID without contacting AWS."
        ),
    ] = None,
) -> None:
    """Provide top-level CLI options."""
    actions = sum(
        (
            update,
            update_main,
            resume,
            go_on,
            doctor,
            list_checks,
            list_services,
            describe_check_id is not None,
        )
    )
    if actions > 1:
        raise typer.BadParameter(
            "Choose only one of --update, --update-main, --resume, --continue, --doctor, "
            "--list-checks, --list-services or --describe-check."
        )
    if actions and ctx.invoked_subcommand is not None:
        raise typer.BadParameter("Top-level actions cannot be combined with a command.")
    if describe_check_id is not None:
        details = describe_check(describe_check_id)
        if details is None:
            raise typer.BadParameter(
                "Unknown check ID. Use --list-checks to see supported IDs.",
                param_hint="--describe-check",
            )
        render_check_description(details)
        raise typer.Exit()
    if doctor:
        for label, value in runtime_diagnostics().items():
            field(label, value)
        raise typer.Exit()
    if list_checks:
        checks = check_catalog()
        for check_id, service, title in checks:
            message(f"{check_id}  {service:<14}  {title}")
        message(
            f"\n{len(checks)} supported checks. Configuration indicators; effective access is not determined.",
            style=YELLOW,
        )
        raise typer.Exit()
    if list_services:
        checks = check_catalog()
        for spec in SERVICE_SPECS:
            count = sum(entry[1] == spec.identifier for entry in checks)
            availability = "Default" if spec.default_enabled else "Opt-in"
            message(f"{spec.identifier:<14} {count} checks  {availability}", style=GREEN)
        raise typer.Exit()
    if update or update_main:
        update_installation(main=update_main)
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        if opens_screen():
            from awsherlock.screen.app import UPDATE, run_screen

            start = "resume" if resume else "continue" if go_on else None
            if run_screen(start=start) == UPDATE:
                update_installation()
            raise typer.Exit()
        if resume or go_on:
            raise typer.BadParameter("Sessions open on the screen, which needs a terminal.")
        message(terminal_banner(), style=ORANGE)
        typer.echo(ctx.get_help())


@app.command(
    epilog=(
        "[bold #ff7e55]Examples[/]\n\n"
        "[#5bfcfc]awsherlock scan --services iam,s3 --summary-only[/]\n\n"
        "[#5bfcfc]awsherlock scan --preview --profile production[/]\n\n"
        "[#5bfcfc]awsherlock scan --preview --preview-format json[/]\n\n"
        "[#5bfcfc]awsherlock scan --regions eu-central-1,eu-west-1[/]\n\n"
        "[#5bfcfc]awsherlock scan --save-snapshot facts.json --stats[/]\n\n"
        "[#5bfcfc]awsherlock scan organization --role-name audit/Reader[/]\n\n"
        "[#5bfcfc]awsherlock scan facts.json --output json[/]\n\n"
        "[#5bfcfc]awsherlock scan facts.json --checks AWSH-S3-001[/]\n\n"
        "[#5bfcfc]awsherlock scan --services iam --region eu-central-1 --identity-governance[/]\n\n"
        "[#5bfcfc]awsherlock scan --services iam --identity-governance --identity-inventory identities.json --identity-events[/]\n\n"
        "[#ffd369]Default: all seven services, console output, SDK-configured region. "
        "Use --region OR --regions. --summary-only requires console output. "
        "--report-file requires JSON/HTML/SARIF. --timeout sets both request limits; "
        "do not combine with separate timeout flags. Offline scans reject AWS "
        "authentication, regions, request timeouts, --max-workers, --save-snapshot and --measurements-file. "
        "--accounts and --ous are organization-only. --ous includes descendants and intersects --accounts. --checks and --resources select evaluation, not collection. "
        "--preview validates a local plan without AWS calls or output files; --preview-format json prints a version-1 plan separate from --output. Identity and organization membership remain unverified. "
        "Excluded scope stays NOT_SCANNED/PARTIAL and exits 1. "
        "Identity evidence is opt-in; live governance requires IAM and regions for workload/audit reads. "
        "Saved identity facts replay offline. Missing approvals or evidence remain incomplete. "
        "Incomplete coverage exits 1; --fail-on exits 3 for selected unsuppressed findings when coverage is complete.[/]"
    )
)
def scan(
    snapshot_path: Annotated[
        Path | None,
        typer.Argument(help="Offline snapshot JSON, or 'organization' for multi-account scanning."),
    ] = None,
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            help="Use a named AWS SDK profile.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    role: Annotated[
        str | None,
        typer.Option(
            "--role",
            help="Assume this IAM role before resolving identity.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    role_session_name: Annotated[
        str | None,
        typer.Option(
            "--role-session-name",
            help="Role session name (default: AWSherlock).",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    external_id: Annotated[
        str | None,
        typer.Option(
            "--external-id",
            help="External ID required by the role trust policy.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    services: Annotated[
        str | None,
        typer.Option(
            "--services", help=_SERVICE_SELECTION_HELP, rich_help_panel="Scope and selection"
        ),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            help="Report format: console, json, sarif, or standalone investigation-oriented html. With snapshot context, HTML includes Leads, Relationships, Resources, Findings, and Coverage.",
            rich_help_panel="Reports and measurements",
        ),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit 3 for unsuppressed high/critical findings; incomplete coverage still exits 1.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    report_file: Annotated[
        Path | None,
        typer.Option(
            "--report-file",
            help="Write a report to a new file; HTML defaults to awsherlock-report.html. Existing files are not overwritten.",
            rich_help_panel="Reports and measurements",
        ),
    ] = None,
    suppressions_file: Annotated[
        Path | None,
        typer.Option(
            "--suppressions-file",
            help="Apply exact, expiring local finding annotations; findings remain visible.",
            rich_help_panel="Reports and measurements",
        ),
    ] = None,
    role_name: Annotated[
        str | None,
        typer.Option(
            "--role-name",
            help="Organization target role name/path (default: AWSherlockAuditRole).",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    no_progress: Annotated[
        bool,
        typer.Option(
            "--no-progress",
            help="Hide the startup banner and progress bar.",
            rich_help_panel="Execution and display",
        ),
    ] = False,
    no_banner: Annotated[
        bool,
        typer.Option(
            "--no-banner",
            help="Hide the startup banner while keeping the progress bar.",
            rich_help_panel="Execution and display",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            help="Show sanitized scan stages on stderr; no SDK payloads.",
            rich_help_panel="Execution and display",
        ),
    ] = False,
    summary_only: Annotated[
        bool,
        typer.Option(
            "--summary-only",
            help="Console counts and coverage without finding cards.",
            rich_help_panel="Execution and display",
        ),
    ] = False,
    region: Annotated[
        str | None,
        typer.Option(
            "--region",
            help="Override the SDK region for live regional services.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions",
            help="Comma-separated live regions; IAM/S3 run once.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option(
            "--expect-account",
            help="Stop if resolved account differs from this 12-digit ID.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    save_snapshot: Annotated[
        Path | None,
        typer.Option(
            "--save-snapshot",
            help="Save a new normalized file, or a new directory for organization/multi-region scans.",
            rich_help_panel="Reports and measurements",
        ),
    ] = None,
    connect_timeout: Annotated[
        float | None,
        typer.Option(
            "--connect-timeout",
            help="Socket connection timeout in seconds, greater than 0 and at most 3600.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    read_timeout: Annotated[
        float | None,
        typer.Option(
            "--read-timeout",
            help="Socket read timeout in seconds, greater than 0 and at most 3600.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option(
            "--timeout",
            help="Set both request timeouts; not an overall scan deadline.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    max_workers: Annotated[
        int | None,
        typer.Option(
            "--max-workers",
            min=1,
            max=len(SERVICES),
            help="Maximum concurrent service collectors per live scope (default: 4). Bounds collector tasks, not AWS API request rate.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
            rich_help_panel="Execution and display",
        ),
    ] = None,
    stats: Annotated[
        bool,
        typer.Option(
            "--stats",
            help="Print measured scan duration and result counts on stderr.",
            rich_help_panel="Execution and display",
        ),
    ] = False,
    measurements_file: Annotated[
        Path | None,
        typer.Option(
            "--measurements-file",
            help="Write opt-in SDK invocation and collection timing JSON to a new file; live scans only.",
            rich_help_panel="Reports and measurements",
        ),
    ] = None,
    checks: Annotated[
        str | None,
        typer.Option(
            "--checks",
            help="Evaluate comma-separated check IDs; collection is unchanged and exclusions remain visible.",
            rich_help_panel="Scope and selection",
        ),
    ] = None,
    accounts: Annotated[
        str | None,
        typer.Option(
            "--accounts",
            help="Scan only these comma-separated 12-digit organization account IDs; discovery still lists all accounts.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    ous: Annotated[
        str | None,
        typer.Option(
            "--ous",
            help="Organization-only OU IDs including descendants; intersects --accounts. Exclusions remain visible.",
            rich_help_panel="Targets and credentials",
        ),
    ] = None,
    resources: Annotated[
        str | None,
        typer.Option(
            "--resources",
            help="Evaluate exact comma-separated resource IDs/ARNs; collection is unchanged. Exclusions and unmatched IDs remain visible.",
            rich_help_panel="Scope and selection",
        ),
    ] = None,
    preview: Annotated[
        bool,
        typer.Option(
            "--preview",
            help="Show the locally validated scan plan without contacting AWS or creating reports.",
            rich_help_panel="Scope and selection",
        ),
    ] = False,
    preview_format: Annotated[
        str | None,
        typer.Option(
            "--preview-format",
            help="Preview text (default) or version-1 JSON; requires --preview and is separate from --output.",
            rich_help_panel="Scope and selection",
        ),
    ] = None,
    identity_governance: Annotated[
        bool,
        typer.Option(
            "--identity-governance",
            help="Collect/evaluate IAM role and user governance evidence, including workload role bindings.",
            rich_help_panel="Identity evidence",
        ),
    ] = False,
    identity_inventory: Annotated[
        Path | None,
        typer.Option(
            "--identity-inventory",
            help="Version-1 identity approval/declaration JSON; also works offline. Requires --identity-governance.",
            rich_help_panel="Identity evidence",
        ),
    ] = None,
    identity_events: Annotated[
        bool,
        typer.Option(
            "--identity-events",
            help="Read bounded regional CloudTrail identity history; requires --identity-governance and a live scan.",
            rich_help_panel="Identity evidence",
        ),
    ] = False,
    identity_ai_services: Annotated[
        bool,
        typer.Option(
            "--identity-ai-services",
            help="Read Bedrock/AgentCore execution-role metadata; requires live --identity-governance.",
            rich_help_panel="Identity evidence",
        ),
    ] = False,
    identity_ai_production: Annotated[
        bool,
        typer.Option(
            "--identity-ai-production",
            help="Read AgentCore endpoint live/target routes and exact version roles; requires live --identity-governance and --identity-ai-services.",
            rich_help_panel="Identity evidence",
        ),
    ] = False,
    identity_analyzers: Annotated[
        bool,
        typer.Option(
            "--identity-analyzers",
            help="Read existing Access Analyzer findings; never creates analyzers. Requires live --identity-governance.",
            rich_help_panel="Identity evidence",
        ),
    ] = False,
    identity_days: Annotated[
        int,
        typer.Option(
            "--identity-days",
            min=1,
            max=90,
            help="CloudTrail lookback days (1–90); requires --identity-events.",
            rich_help_panel="Identity evidence",
        ),
    ] = 30,
    identity_max_pages: Annotated[
        int,
        typer.Option(
            "--identity-max-pages",
            min=1,
            max=1000,
            help="Page/read budget per optional evidence collector, across requested regions.",
            rich_help_panel="Identity evidence",
        ),
    ] = 20,
    identity_max_seconds: Annotated[
        int,
        typer.Option(
            "--identity-max-seconds",
            min=1,
            max=3600,
            help="Time budget between evidence requests; in-flight SDK retries/timeouts may exceed it.",
            rich_help_panel="Identity evidence",
        ),
    ] = 60,
) -> None:
    """Identify the AWS account, scan selected services, or evaluate an offline snapshot."""
    if preview_format not in {None, "text", "json"}:
        raise typer.BadParameter("Use text or json.", param_hint="--preview-format")
    if preview_format is not None and not preview:
        raise typer.BadParameter("--preview-format requires --preview.")
    if output not in {None, "console", "json", "html", "sarif"}:
        raise typer.BadParameter("Use console, json, html or sarif.", param_hint="--output")
    if fail_on not in {None, "high", "critical"}:
        raise typer.BadParameter("Use high or critical.", param_hint="--fail-on")
    if report_file is not None and output not in {"json", "html", "sarif"}:
        raise typer.BadParameter("--report-file requires --output json, html or sarif.")
    if summary_only and output in {"json", "html", "sarif"}:
        raise typer.BadParameter("--summary-only requires console output.")
    try:
        suppression_entries = (
            read_suppressions(suppressions_file) if suppressions_file is not None else None
        )
    except SuppressionError as error:
        raise typer.BadParameter(str(error), param_hint="--suppressions-file") from None
    if suppression_entries is not None and output == "sarif":
        raise typer.BadParameter(
            "--suppressions-file supports console, json or html reports; SARIF has no suppression audit."
        )
    organization = snapshot_path == Path("organization")
    offline = snapshot_path is not None and not organization
    if offline and max_workers is not None:
        raise typer.BadParameter("--max-workers requires a live scan.", param_hint="--max-workers")
    worker_count = max_workers if max_workers is not None else SERVICES_AT_ONCE
    if measurements_file is not None and (offline or preview):
        raise typer.BadParameter("--measurements-file requires a live scan without --preview.")
    identity_extra = (
        identity_inventory is not None
        or identity_events
        or identity_ai_services
        or identity_ai_production
        or identity_analyzers
        or identity_max_pages != 20
        or identity_max_seconds != 60
    )
    if identity_extra and not identity_governance:
        raise typer.BadParameter("Identity evidence options require --identity-governance.")
    if identity_ai_production and not identity_ai_services:
        raise typer.BadParameter("--identity-ai-production requires --identity-ai-services.")
    if identity_days != 30 and not identity_events:
        raise typer.BadParameter("--identity-days requires --identity-events.")
    if offline and (
        identity_events
        or identity_ai_services
        or identity_ai_production
        or identity_analyzers
        or identity_max_pages != 20
        or identity_max_seconds != 60
    ):
        raise typer.BadParameter(
            "Live identity evidence options cannot be used with offline snapshots; saved evidence is evaluated automatically."
        )
    try:
        declarations = (
            read_inventory(identity_inventory) if identity_inventory is not None else None
        )
    except ValueError as error:
        raise typer.BadParameter(str(error)) from None
    if accounts is not None and not organization:
        raise typer.BadParameter("--accounts requires scan organization.")
    if ous is not None and not organization:
        raise typer.BadParameter("--ous requires scan organization.")
    try:
        selected_checks = parse_check_selection(checks)
        selected_accounts = parse_account_selection(accounts)
        selected_ous = parse_ou_selection(ous)
        selected_resources = parse_resource_selection(resources)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from None
    selection_options = {"selected_checks": selected_checks} if selected_checks is not None else {}
    if selected_resources is not None:
        selection_options["selected_resources"] = selected_resources
    if region is not None and regions is not None:
        raise typer.BadParameter("Choose either --region or --regions.")
    selected_regions = None
    if regions is not None:
        try:
            selected_regions = parse_regions(regions)
        except SessionError:
            raise typer.BadParameter(
                "Use comma-separated valid region names.", param_hint="--regions"
            ) from None
        if snapshot_path is not None and not organization:
            raise typer.BadParameter("--regions cannot be used with an offline snapshot.")
    if region is not None:
        try:
            validate_region(region)
        except SessionError as error:
            raise typer.BadParameter(str(error), param_hint="--region") from None
        if snapshot_path is not None and not organization:
            raise typer.BadParameter("--region cannot be used with an offline snapshot.")
    region_options = (
        {"region": selected_regions[0]}
        if selected_regions is not None
        else ({"region": region} if region is not None else {})
    )
    extra_options = request_options(connect_timeout, read_timeout, timeout, expect_account)
    if (
        snapshot_path is not None
        and not organization
        and any(
            value is not None for value in (connect_timeout, read_timeout, timeout, save_snapshot)
        )
    ):
        raise typer.BadParameter("Request timeouts and --save-snapshot require a live scan.")
    report_destination = report_file or (
        Path("awsherlock-report.html") if output == "html" else None
    )
    if measurements_file is not None:
        invalid_destination = (
            not measurements_file.parent.is_dir()
            or measurements_file.exists()
            or (
                report_destination is not None
                and measurements_file.resolve() == report_destination.resolve()
            )
            or (
                save_snapshot is not None and measurements_file.resolve() == save_snapshot.resolve()
            )
        )
        if invalid_destination:
            raise typer.BadParameter(
                "Measurement destination needs an existing directory and a new path different from report and snapshot destinations."
            )
    if save_snapshot is not None and (
        save_snapshot.exists()
        or (
            report_destination is not None
            and save_snapshot.resolve() == report_destination.resolve()
        )
    ):
        raise typer.BadParameter(
            "Snapshot destination must be new and different from --report-file."
        )
    if role_name is not None and not organization:
        raise typer.BadParameter("--role-name requires scan organization.")
    if (
        snapshot_path is not None
        and not organization
        and any(value is not None for value in (profile, role, role_session_name, external_id))
    ):
        raise typer.BadParameter(
            "AWS authentication options cannot be used with an offline snapshot."
        )
    try:
        selected = parse_services(services)
    except ValueError:
        raise typer.BadParameter(
            "Unsupported service selection.", param_hint="--services"
        ) from None
    started = perf_counter()
    if identity_governance and not offline and "iam" not in selected:
        raise typer.BadParameter("--identity-governance requires iam in --services.")
    identity_options = (
        IdentityOptions(
            inventory=declarations,
            events=identity_events,
            ai_services=identity_ai_services,
            ai_production=identity_ai_production,
            analyzers=identity_analyzers,
            days=identity_days,
            max_pages=identity_max_pages,
            max_seconds=identity_max_seconds,
            regions=tuple(selected_regions or ([region] if region else [])),
        )
        if identity_governance
        else None
    )
    if offline and identity_governance:
        selection_options["identity_governance"] = True
        if declarations is not None:
            selection_options["identity_inventory"] = declarations
    if selected_checks is not None:
        services_by_check = {identifier: owner for identifier, owner, _ in check_catalog()}
        if any(services_by_check[identifier] not in selected for identifier in selected_checks):
            raise typer.BadParameter("Selected checks must belong to the --services selection.")
    if preview:
        snapshot_metadata = None
        if offline:
            try:
                saved = read_snapshot(snapshot_path)
                verify_account_id(saved.metadata.account_id, expect_account)
                if services is not None and any(
                    service not in saved.services for service in selected
                ):
                    raise SnapshotError("Selected service is absent from the snapshot")
                if selected_checks is not None and any(
                    services_by_check[identifier] not in saved.services
                    for identifier in selected_checks
                ):
                    raise SnapshotError("Selected checks are absent from the snapshot")
                snapshot_metadata = saved.metadata
            except (SnapshotError, SessionError) as error:
                message(f"Error: {error}", style=RED, err=True)
                raise typer.Exit(code=1) from None
            except OSError:
                message(
                    "Error: Could not read the snapshot file. Check the path.", style=RED, err=True
                )
                raise typer.Exit(code=1) from None
        if preview_format == "json":
            plan = {
                "schema_version": 1,
                "kind": "scan-preview",
                "mode": (
                    "organization" if organization else "offline" if offline else "single-account"
                ),
                "verification": {
                    "identity": "snapshot_metadata" if offline else "unverified",
                    "organization_membership": "not_discovered" if organization else None,
                },
                "target": {
                    "profile": None if offline else profile,
                    "source_role": None if offline else role,
                    "expected_account": expect_account,
                    "snapshot_path": str(snapshot_path) if offline else None,
                    "snapshot_account": snapshot_metadata.account_id if offline else None,
                    "snapshot_region": snapshot_metadata.region if offline else None,
                    "regions": (
                        ([snapshot_metadata.region] if snapshot_metadata.region else None)
                        if offline
                        else (
                            selected_regions
                            if selected_regions is not None
                            else [region] if region else None
                        )
                    ),
                    "region_source": (
                        "snapshot_metadata"
                        if offline
                        else "explicit" if selected_regions is not None or region else "sdk_default"
                    ),
                    "organization_role_name": (
                        (role_name or "AWSherlockAuditRole") if organization else None
                    ),
                    "accounts": selected_accounts if organization else None,
                    "ous": selected_ous if organization else None,
                },
                "collection": {
                    "services": (
                        selected if services is not None or not offline else list(saved.services)
                    )
                },
                "evaluation": {
                    "checks": selected_checks,
                    "resources": selected_resources,
                    "selectors_affect_collection": False,
                    **({"fail_on": fail_on} if fail_on is not None else {}),
                },
                "destinations": {
                    "report_format": output or "console",
                    "report_file": str(report_destination) if report_destination else None,
                    "snapshot": str(save_snapshot) if save_snapshot else None,
                },
                "options": {
                    "external_id_supplied": external_id is not None,
                    "identity_governance_requested": identity_governance,
                    "max_workers": worker_count,
                    "request_timeouts_configured": any(
                        value is not None for value in (connect_timeout, read_timeout, timeout)
                    ),
                },
            }
            typer.echo(json.dumps(plan, indent=2, ensure_ascii=True, allow_nan=False))
            return
        message("Scan preview: no AWS calls or output files")
        message(
            f"Mode: {'organization' if organization else 'offline snapshot' if offline else 'single account'}"
        )
        if offline:
            message(f"Snapshot: {snapshot_path}")
            message(f"Snapshot account: {snapshot_metadata.account_id}")
            message(f"Snapshot region: {snapshot_metadata.region or 'unknown'}")
            message("Identity: saved snapshot metadata; no live verification")
        else:
            message(f"Profile: {profile or 'SDK default chain (unverified)'}")
            message(f"Source role: {role or 'none'}")
            message(f"Expected account: {expect_account or 'not supplied'} (unverified)")
            message("Identity and credential availability: unverified")
            message(
                f"Regions: {', '.join(selected_regions) if selected_regions else region or 'SDK default (unverified)'}"
            )
            if organization:
                message(f"Target role: {role_name or 'AWSherlockAuditRole'}")
                message(
                    f"Requested accounts: {', '.join(selected_accounts) if selected_accounts else 'all discovered accounts (unknown)'}"
                )
                message(f"Requested OUs: {', '.join(selected_ous) if selected_ous else 'none'}")
                message("Organization membership and target identities: not discovered")
        message(
            f"Services: {', '.join(selected) if services is not None or not offline else ', '.join(saved.services)}"
        )
        message(
            f"Checks for evaluation: {', '.join(selected_checks) if selected_checks else 'all available for selected services'}"
        )
        message(
            f"Resources for evaluation: {', '.join(selected_resources) if selected_resources else 'all collected resources'}"
        )
        message("Checks and resources restrict evaluation; collection scope is unchanged.")
        message(
            f"Report: {output or 'console'}"
            + (f" -> {report_destination}" if report_destination else " -> terminal")
        )
        message(f"Finding threshold: {fail_on or 'off'}")
        message(f"Maximum service workers: {worker_count}")
        message(f"Snapshot destination: {save_snapshot or 'none'} (no file created)")
        if identity_governance:
            message("Identity governance: selected; evidence availability unverified")
        if any(value is not None for value in (connect_timeout, read_timeout, timeout)):
            message("Request timeouts: configured per SDK request; no overall scan deadline")
        if external_id is not None:
            message("External ID: supplied, value hidden")
        return
    sink = (
        snapshot_saver(save_snapshot, bundle=organization or selected_regions is not None)
        if save_snapshot is not None
        else None
    )
    html_scopes: list[HtmlScope] = []
    evaluated_scope_sink = (
        (lambda saved, evaluated: html_scopes.append(HtmlScope(saved, evaluated)))
        if output == "html"
        else None
    )
    work_total = (
        sum(len(names) for _, names in collection_scopes(selected, selected_regions))
        if selected_regions is not None
        else len(selected)
    ) + 2
    measurements = ScanMeasurements() if measurements_file is not None else None
    try:
        measurement_scope = measurements if measurements is not None else nullcontext()
        with (
            measurement_scope,
            scan_activity(
                enabled=not no_progress, show_banner=not no_banner, verbose=verbose
            ) as activity,
        ):
            if organization:
                context = create_scan_context(
                    profile=profile, role=role, **region_options, **extra_options
                )
                if measurements is not None:
                    context = replace(context, measurements=measurements)
                if identity_options is not None:
                    context = replace(context, identity_options=identity_options)
                activity("Discovering accounts", 0, 1)
                show_identity(
                    context, err=True, regions=selected_regions, purpose="organization discovery"
                )

                def target_identity(target: ScanContext) -> None:
                    show_identity(
                        target,
                        err=True,
                        regions=selected_regions,
                        services=selected,
                        purpose="organization target",
                    )

                def account_progress(stage: str, completed: int, total: int) -> None:
                    activity(stage, completed + 1 if completed else 0, total + 1)

                report = scan_organization(
                    context,
                    selected,
                    role_name or "AWSherlockAuditRole",
                    external_id,
                    role_session_name,
                    progress=account_progress,
                    identity_callback=target_identity,
                    **({"max_workers": worker_count} if max_workers is not None else {}),
                    **selection_options,
                    **(
                        {"selected_accounts": selected_accounts}
                        if selected_accounts is not None
                        else {}
                    ),
                    **({"selected_ous": selected_ous} if selected_ous is not None else {}),
                    **({"regions": selected_regions} if selected_regions is not None else {}),
                    **({"snapshot_sink": sink} if sink is not None else {}),
                    **(
                        {"evaluated_scope_sink": evaluated_scope_sink}
                        if evaluated_scope_sink is not None
                        else {}
                    ),
                )
            elif snapshot_path is not None:
                activity("Reading snapshot", 0, 2)
                snapshot = read_snapshot(snapshot_path)
                verify_account_id(snapshot.metadata.account_id, expect_account)
                show_offline_identity(snapshot.metadata.account_id)
                if services is not None:
                    if any(service not in snapshot.services for service in selected):
                        raise SnapshotError("Selected service is absent from the snapshot")
                    snapshot.services = {
                        service: snapshot.services[service] for service in selected
                    }
                activity("Evaluating security checks", 1, 2)
                if selected_checks is not None and any(
                    services_by_check[identifier] not in snapshot.services
                    for identifier in selected_checks
                ):
                    raise SnapshotError("Selected checks are absent from the snapshot")
            else:
                activity("Connecting to AWS", 0, work_total)
                context = create_scan_context(
                    profile=profile,
                    role=role,
                    role_session_name=role_session_name,
                    external_id=external_id,
                    **region_options,
                    **extra_options,
                )
                if measurements is not None:
                    context = replace(context, measurements=measurements)
                if identity_options is not None:
                    context = replace(context, identity_options=identity_options)
                show_identity(context, err=True, regions=selected_regions, services=selected)
                activity("Collecting AWS resources", 1, work_total)

                def service_progress(stage: str, completed: int, total: int) -> None:
                    activity(stage, completed + 1, total + 2)

                if selected_regions is not None:

                    def regional_progress(stage: str, completed: int, total: int) -> None:
                        activity(stage, completed + 1, total + 1)

                    report = scan_regions(
                        context,
                        selected,
                        selected_regions,
                        progress=regional_progress,
                        snapshot_sink=sink,
                        evaluated_scope_sink=evaluated_scope_sink,
                        **({"max_workers": worker_count} if max_workers is not None else {}),
                        **selection_options,
                    )
                else:
                    snapshot = capture_snapshot(
                        context,
                        selected,
                        progress=service_progress,
                        **({"max_workers": worker_count} if max_workers is not None else {}),
                    )
                    if sink is not None:
                        sink(snapshot, context.region or "global")
                    activity("Evaluating security checks", len(selected) + 1, len(selected) + 2)
            if not organization and selected_regions is None:
                report = evaluate_snapshot(snapshot, **selection_options)
                if evaluated_scope_sink is not None:
                    evaluated_scope_sink(snapshot, report)
            if suppression_entries is not None:
                apply_suppressions(report, suppression_entries)
            activity(
                "Scan finished - incomplete coverage" if report.incomplete else "Scan finished",
                1,
                1,
            )
        if output == "html":
            destination = report_file or Path("awsherlock-report.html")
            write_report(render_html(report, scopes=html_scopes), destination)
            message(f"HTML report saved: {terminal_text(str(destination))}", style=GREEN)
        elif output in {"json", "sarif"}:
            content = render_sarif(report) if output == "sarif" else render_json(report)
            if report_file is not None:
                write_report(content, report_file)
                message(
                    f"{output.upper()} report saved: {terminal_text(str(report_file))}", style=GREEN
                )
            else:
                typer.echo(content, nl=False)
        else:
            if summary_only:
                render_console(report, summary_only=True)
            else:
                render_console(report)
        if save_snapshot is not None:
            if save_snapshot.exists():
                message(
                    f"Snapshots saved: {terminal_text(str(save_snapshot))}", style=GREEN, err=True
                )
            else:
                message(
                    "No snapshots saved: no account collection completed.", style=YELLOW, err=True
                )
        if measurements_file is not None and measurements is not None:
            write_report(
                json.dumps(measurements.to_dict(), indent=2, allow_nan=False) + "\n",
                measurements_file,
            )
            message(
                f"Measurements saved: {terminal_text(str(measurements_file))}",
                style=GREEN,
                err=True,
            )
        if stats:
            summary = report.to_dict()["summary"]
            message(
                f"Stats: {perf_counter() - started:.3f}s elapsed / {summary['resources']} resources / "
                f"{summary['checks_evaluated']} checks evaluated / {summary['findings']} findings",
                err=True,
            )
        if report.incomplete:
            raise typer.Exit(code=1)
        if fail_on is not None:
            selected_severities = {"CRITICAL", "HIGH"} if fail_on == "high" else {"CRITICAL"}
            if any(
                finding.severity.value in selected_severities
                and index not in report.suppression_matches
                for index, finding in enumerate(report.findings)
            ):
                raise typer.Exit(code=3)
    except (SessionError, SnapshotError) as error:
        if isinstance(error, SessionError):
            show_session_error(error, profile)
        else:
            message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message(
            "Error: Could not read or create the file. Check paths; existing reports are not overwritten.",
            style=RED,
            err=True,
        )
        raise typer.Exit(code=1) from None


def _interactive_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _guide_selection(value: str, count: int, *, multiple: bool = False) -> list[int]:
    parts = [part.strip() for part in value.split(",")]
    if not parts or any(
        len(part) > 6
        or not part.isascii()
        or not part.isdecimal()
        or int(part) < (1 if multiple else 0)
        or int(part) > count
        for part in parts
    ):
        raise typer.BadParameter(
            "Choose a displayed number" + (" or comma-separated numbers." if multiple else ".")
        )
    if not multiple and len(parts) != 1:
        raise typer.BadParameter("Choose one profile number.")
    return list(dict.fromkeys(int(part) for part in parts))


def _shell_argument(value: str) -> str:
    return "'" + value.replace("'", "''") + "'" if sys.platform == "win32" else shlex.quote(value)


@app.command("guide")
def guide(
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Choose a live scan scope locally and print a command to run."""
    if not _interactive_terminal():
        message(
            "Guide needs an interactive terminal. Use awsherlock scan --preview with explicit options.",
            style=RED,
            err=True,
        )
        raise typer.Exit(code=2)
    try:
        profiles = list_profiles()
    except SessionError as error:
        show_session_error(error, None)
        raise typer.Exit(code=1) from None
    message("0. SDK default credential chain")
    for index, item in enumerate(profiles, 1):
        message(f"{index}. {item.name} (configured region: {item.region or 'unknown'})")
    try:
        profile_number = _guide_selection(
            typer.prompt("Profile number", default="0"), len(profiles)
        )[0]
        profile = profiles[profile_number - 1].name if profile_number else None
        if profile is not None and terminal_text(profile) != profile:
            raise typer.BadParameter("Selected profile contains terminal control characters.")
        region = typer.prompt(
            "Region override (blank uses SDK configuration)", default="", show_default=False
        ).strip()
        if region:
            try:
                validate_region(region)
            except SessionError as error:
                raise typer.BadParameter(str(error), param_hint="region") from None
        supported_services = SERVICES
        for index, service in enumerate(supported_services, 1):
            message(f"{index}. {service}")
        choice = typer.prompt("Services (7 default, or numbers)", default="default").strip().lower()
        services = (
            None
            if choice in {"default", "all"}
            else ",".join(
                supported_services[index - 1]
                for index in _guide_selection(choice, len(supported_services), multiple=True)
            )
        )
    except (KeyboardInterrupt, EOFError, typer.Abort):
        message("Guide cancelled.", style=YELLOW, err=True)
        raise typer.Exit(code=130) from None
    scan(profile=profile, region=region or None, services=services, preview=True)
    command = "awsherlock scan"
    for flag, value in (
        ("--profile", profile),
        ("--region", region or None),
        ("--services", services),
    ):
        if value is not None:
            command += f" {flag} {_shell_argument(value)}"
    message("Run this command to scan:")
    typer.echo(terminal_text(command))


@app.command("cicd")
def cicd_command(
    folder: Annotated[
        Path, typer.Argument(help="Repository folder that contains .github/workflows.")
    ] = Path("."),
    profile: Annotated[
        str | None,
        typer.Option("--profile", help="Also scan AWS pipelines and roles with this profile."),
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option("--regions", help="Also scan AWS in these comma-separated regions."),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop unless this is the scanned AWS account."),
    ] = None,
    output: Annotated[str, typer.Option("--output", help="console (default) or json.")] = "console",
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="Exit 3 for findings at or above: high or medium."),
    ] = None,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Find who can start your pipelines and which AWS roles they enter. Files stay local."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    if fail_on not in {None, "high", "medium"}:
        raise typer.BadParameter("Use high or medium.", param_hint="--fail-on")
    try:
        selected_regions = parse_regions(regions) if regions is not None else None
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None
    from awsherlock.workflows.command import run_cicd

    raise typer.Exit(
        code=run_cicd(
            folder,
            profile=profile,
            regions=selected_regions,
            expect_account=expect_account,
            output=output,
            fail_on=fail_on,
        )
    )


@app.command("load")
def load_command(
    profile: Annotated[
        str | None, typer.Option("--profile", help="AWS profile to measure with.")
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option("--regions", help="Comma-separated regions. Default: the profile's region."),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop unless this is the measured AWS account."),
    ] = None,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=1000, help="Most resources measured per service.")
    ] = 50,
    source: Annotated[
        Path | None, typer.Option("--from", help="Read a saved load file instead of AWS.")
    ] = None,
    save: Annotated[
        Path | None, typer.Option("--save", help="Also save what was measured to a new file.")
    ] = None,
    snapshot_path: Annotated[
        Path | None,
        typer.Option("--snapshot", help="Mark resources that have findings in this snapshot."),
    ] = None,
    output: Annotated[str, typer.Option("--output", help="console (default) or json.")] = "console",
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="Exit 3 for findings at or above: high or medium."),
    ] = None,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Find growing load, limits you will hit and resources that cannot scale. Read-only."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    if fail_on not in {None, "high", "medium"}:
        raise typer.BadParameter("Use high or medium.", param_hint="--fail-on")
    if source is not None and (profile or regions or expect_account):
        raise typer.BadParameter("--from reads a file, so AWS options do not apply.")
    try:
        selected_regions = parse_regions(regions) if regions is not None else None
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None
    from awsherlock.load.command import run_load

    raise typer.Exit(
        code=run_load(
            profile=profile,
            regions=selected_regions,
            expect_account=expect_account,
            limit=limit,
            source=source,
            save=save,
            snapshot_path=snapshot_path,
            output=output,
            fail_on=fail_on,
        )
    )


@app.command("agent")
def agent_command(
    question: Annotated[
        str | None,
        typer.Argument(help="Question to answer. Omit it to start a conversation."),
    ] = None,
    profile: Annotated[
        str | None, typer.Option("--profile", help="AWS profile to scan with.")
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions",
            help="Comma-separated regions the agent may scan. Default: the profile's region.",
        ),
    ] = None,
    snapshot_path: Annotated[
        Path | None,
        typer.Option("--snapshot", help="Answer from a saved snapshot instead of scanning AWS."),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop unless this is the scanned AWS account."),
    ] = None,
    workflows: Annotated[
        Path | None,
        typer.Option("--workflows", help="Repository folder whose workflow files may be read."),
    ] = None,
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help="Who answers: bedrock (default), anthropic, codex (ChatGPT plan) or kiro.",
        ),
    ] = "bedrock",
    model: Annotated[
        str | None,
        typer.Option("--model", help="Model ID, or Bedrock inference profile ID."),
    ] = None,
    model_profile: Annotated[
        str | None,
        typer.Option("--model-profile", help="AWS profile for Bedrock. Default: --profile."),
    ] = None,
    model_region: Annotated[
        str | None,
        typer.Option("--model-region", help="Bedrock region. Default: the first scanned region."),
    ] = None,
    max_turns: Annotated[
        int, typer.Option("--max-turns", min=1, max=100, help="Model turns allowed per question.")
    ] = 15,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Ask an AI agent about your scans. Read-only; can use your ChatGPT or Kiro plan."""
    if question is not None and not question.strip():
        raise typer.BadParameter("The question is empty.", param_hint="QUESTION")
    if snapshot_path is not None and regions is not None:
        raise typer.BadParameter("--snapshot cannot be combined with --regions.")
    if provider == "claude":
        raise typer.BadParameter(
            "Claude plans work in Claude Code. Run awsherlock claude to open it with these tools."
        )
    if provider not in {"bedrock", "anthropic", "codex", "kiro"}:
        raise typer.BadParameter("Use bedrock, anthropic, codex or kiro.", param_hint="--provider")
    if provider != "bedrock" and (model_profile is not None or model_region is not None):
        raise typer.BadParameter("--model-profile and --model-region apply to Bedrock only.")
    try:
        selected_regions = parse_regions(regions) if regions is not None else None
        validate_region(model_region)
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None
    from awsherlock.agent.command import run_agent

    raise typer.Exit(
        code=run_agent(
            question,
            profile=profile,
            regions=selected_regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
            provider=provider,
            model=model,
            model_profile=model_profile,
            model_region=model_region,
            max_turns=max_turns,
        )
    )


@app.command("claude")
def claude_command(
    profile: Annotated[
        str | None, typer.Option("--profile", help="AWS profile to scan with.")
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions",
            help="Comma-separated regions that may be scanned. Default: the profile's region.",
        ),
    ] = None,
    snapshot_path: Annotated[
        Path | None,
        typer.Option("--snapshot", help="Use a saved snapshot instead of scanning AWS."),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop unless this is the scanned AWS account."),
    ] = None,
    workflows: Annotated[
        Path | None,
        typer.Option("--workflows", help="Repository folder whose workflow files may be read."),
    ] = None,
) -> None:
    """Open your own Claude Code with AWSherlock's read-only tools; uses your Claude plan."""
    if snapshot_path is not None and regions is not None:
        raise typer.BadParameter("--snapshot cannot be combined with --regions.")
    try:
        selected_regions = parse_regions(regions) if regions is not None else None
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None
    from awsherlock.agent.command import run_claude

    raise typer.Exit(
        code=run_claude(
            profile=profile,
            regions=selected_regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
        )
    )


@app.command("mcp")
def mcp_command(
    profile: Annotated[
        str | None, typer.Option("--profile", help="AWS profile to scan with.")
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions",
            help="Comma-separated regions that may be scanned. Default: the profile's region.",
        ),
    ] = None,
    snapshot_path: Annotated[
        Path | None,
        typer.Option("--snapshot", help="Serve a saved snapshot instead of scanning AWS."),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option("--expect-account", help="Stop unless this is the scanned AWS account."),
    ] = None,
    workflows: Annotated[
        Path | None,
        typer.Option("--workflows", help="Repository folder whose workflow files may be read."),
    ] = None,
    session_dir: Annotated[
        Path | None, typer.Option("--session-dir", hidden=True, exists=True, file_okay=False)
    ] = None,
    max_scans: Annotated[int | None, typer.Option("--max-scans", hidden=True, min=1)] = None,
) -> None:
    """Serve read-only scan tools to Kiro, Codex and other MCP clients; they start this."""
    if snapshot_path is not None and regions is not None:
        raise typer.BadParameter("--snapshot cannot be combined with --regions.")
    try:
        selected_regions = parse_regions(regions) if regions is not None else None
        validate_account_id(expect_account)
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None
    from awsherlock.agent.command import run_server

    raise typer.Exit(
        code=run_server(
            profile=profile,
            regions=selected_regions,
            snapshot_path=snapshot_path,
            expect_account=expect_account,
            workflows=workflows,
            session_dir=session_dir,
            max_scans=max_scans,
        )
    )


@app.command("identities")
def identities(
    snapshot_path: Annotated[
        Path, typer.Argument(help="Saved normalized snapshot containing IAM collection.")
    ],
    output: Annotated[
        str, typer.Option("--output", help="Identity view format: console (default) or json.")
    ] = "console",
    view: Annotated[
        str,
        typer.Option("--view", help="Review view: all (default), ai, unowned, stale or shared."),
    ] = "all",
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Inspect saved IAM role/user identity summaries without AWS calls."""
    if output not in {"console", "json"}:
        raise typer.BadParameter("Use console or json.", param_hint="--output")
    if view not in {"all", "ai", "unowned", "stale", "shared"}:
        raise typer.BadParameter("Use all, ai, unowned, stale or shared.", param_hint="--view")
    try:
        snapshot = read_snapshot(snapshot_path)
        if "iam" not in snapshot.services:
            message("Error: Snapshot has no IAM collection.", style=RED, err=True)
            raise typer.Exit(code=1)
        report = evaluate_snapshot(snapshot, identity_governance=True)
    except SnapshotError as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message("Error: Could not read the snapshot file.", style=RED, err=True)
        raise typer.Exit(code=1) from None
    selected = select_identity_summaries(report, view)
    if output == "json":
        document = {
            "schema_version": 1 if view == "all" else 2,
            "kind": "identity-view",
            "account_id": snapshot.metadata.account_id,
            "coverage": report.coverage,
            "identities": selected,
        }
        if view != "all":
            document.update(
                {
                    "view": view,
                    "total_identities": len(report.identities),
                    "matched_identities": len(selected),
                }
            )
        typer.echo(json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        if view != "all":
            message(
                f"{view} review view: {len(selected)} of {len(report.identities)} identities matched. "
                "No match does not prove absence; review coverage.",
                style=YELLOW,
            )
        elif not report.identities:
            message(
                "No IAM role/user identities were discovered. Review collection coverage.",
                style=YELLOW,
            )
        render_console(replace(report, identities=selected), summary_only=True)
    if report.incomplete:
        raise typer.Exit(code=1)


@app.command(
    "snapshot",
    epilog=(
        "[bold #ff7e55]Examples[/]\n\n"
        "[#5bfcfc]awsherlock snapshot --output facts.json[/]\n\n"
        "[#5bfcfc]awsherlock snapshot --output facts.json --services iam,s3[/]\n\n"
        "[#5bfcfc]awsherlock scan facts.json --summary-only[/]\n\n"
        "[#ffd369]--output is a required new JSON file path, not a report format. "
        "Existing files are not overwritten. Default: all seven services and SDK "
        "authentication/region. No security rules run during capture. "
        "--role-session-name and --external-id require --role. "
        "--timeout cannot be combined with separate timeout flags. "
        "For organization/multiple regions, use scan --save-snapshot instead.[/]"
    ),
)
def snapshot_command(
    output: Annotated[Path, typer.Option("--output", help="New snapshot JSON file.")],
    services: Annotated[
        str | None,
        typer.Option(
            "--services",
            help="Comma-separated supported services (default: all seven). See --list-services.",
        ),
    ] = None,
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            help="Use a named AWS SDK profile; otherwise use the standard credential chain.",
        ),
    ] = None,
    role: Annotated[
        str | None, typer.Option("--role", help="Assume this IAM role before collecting facts.")
    ] = None,
    role_session_name: Annotated[
        str | None,
        typer.Option(
            "--role-session-name",
            help="Assumed-role session name (default: AWSherlock); requires --role.",
        ),
    ] = None,
    external_id: Annotated[
        str | None,
        typer.Option(
            "--external-id", help="External ID required by the role trust policy; requires --role."
        ),
    ] = None,
    region: Annotated[str | None, typer.Option("--region", help="Override the SDK region.")] = None,
    expect_account: Annotated[
        str | None, typer.Option("--expect-account", help="Required 12-digit AWS account ID.")
    ] = None,
    connect_timeout: Annotated[
        float | None,
        typer.Option("--connect-timeout", help="Socket connection timeout in seconds."),
    ] = None,
    read_timeout: Annotated[
        float | None, typer.Option("--read-timeout", help="Socket read timeout in seconds.")
    ] = None,
    timeout: Annotated[
        float | None, typer.Option("--timeout", help="Set both request timeouts.")
    ] = None,
    max_workers: Annotated[
        int | None,
        typer.Option(
            "--max-workers",
            min=1,
            max=len(SERVICES),
            help="Maximum concurrent service collectors per live scope (default: 4). Bounds collector tasks, not AWS API request rate.",
        ),
    ] = None,
    color: Annotated[
        str | None,
        typer.Option(
            "--color",
            callback=color_option,
            is_eager=True,
            help="Terminal colors: auto, always or never.",
        ),
    ] = None,
) -> None:
    """Collect normalized AWS facts without running security rules."""
    try:
        selected = parse_services(services)
    except ValueError:
        raise typer.BadParameter(
            "Unsupported service selection.", param_hint="--services"
        ) from None
    options = request_options(connect_timeout, read_timeout, timeout, expect_account)
    if region is not None:
        try:
            validate_region(region)
        except SessionError as error:
            raise typer.BadParameter(str(error), param_hint="--region") from None
        options["region"] = region
    try:
        context = create_scan_context(
            profile=profile,
            role=role,
            role_session_name=role_session_name,
            external_id=external_id,
            **options,
        )
        snapshot = capture_snapshot(
            context,
            selected,
            **({"max_workers": max_workers} if max_workers is not None else {}),
        )
        write_snapshot(snapshot, output)
    except (SessionError, SnapshotError) as error:
        message(f"Error: {terminal_text(str(error))}", style=RED, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        message(
            "Error: Could not create snapshot file. Check the path; existing files are not overwritten.",
            style=RED,
            err=True,
        )
        raise typer.Exit(code=1) from None
    message(terminal_banner(), style=ORANGE)
    message(f"Snapshot saved: {terminal_text(str(output))}", style=GREEN)
    if any(result.issues for result in snapshot.services.values()):
        message(
            "Snapshot has incomplete collection coverage; inspect its issues.",
            style=YELLOW,
            err=True,
        )
        raise typer.Exit(code=1)
