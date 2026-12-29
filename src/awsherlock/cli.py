"""The program: a screen for people, and three commands for other programs."""

import math
import os
from pathlib import Path
import re
import sys
from typing import Annotated

import typer

from awsherlock import __version__, updates
from awsherlock.aws.sdk import botocore_config
from awsherlock.aws.session import (
    SessionError,
    create_scan_context,
    validate_account_id,
    validate_region,
    verify_account_id,
)
from awsherlock.catalog import check_catalog
from awsherlock.diagnostics import runtime_diagnostics
from awsherlock.evaluation import Report, evaluate_snapshot
from awsherlock.help import RootHelpGroup, name, show_facts, use_plain_pages
from awsherlock.regional import parse_regions, scan_regions
from awsherlock.registry import SERVICE_SPECS
from awsherlock.reporting import render_json, write_report
from awsherlock.sarif import render_sarif
from awsherlock.scanner import SERVICES, parse_services
from awsherlock.selection import parse_check_selection, parse_resource_selection
from awsherlock.snapshot import (
    SERVICES_AT_ONCE,
    SnapshotError,
    capture_snapshot,
    read_snapshot,
    snapshot_saver,
)
from awsherlock.terminal import Console, done, note, problem

app = typer.Typer(
    name="awsherlock",
    help="A read-only AWS security harness for your terminal.",
    cls=RootHelpGroup,
    add_completion=False,
    pretty_exceptions_enable=False,
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
_SERVICES = (
    "Only these services, separated by commas. Without it: "
    f"{', '.join(spec.identifier for spec in SERVICE_SPECS if spec.default_enabled)}. "
    f"On request: {', '.join(spec.identifier for spec in SERVICE_SPECS if not spec.default_enabled)}"
)


def opens_screen() -> bool:
    """Open the harness only for a person at a terminal, never inside a script or pipe."""
    return (
        sys.stdin is not None
        and sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.environ.get("TERM") != "dumb"
    )


def _for_programs(command: str) -> None:
    """People get the screen. Its pages say more than the JSON of this command."""
    if opens_screen() and not os.environ.get("CI"):
        problem(
            "This is on the screen. The command only writes JSON for CI, to a file or another program.",
            ("awsherlock", f"opens the screen. Then type /{command}"),
        )
        raise typer.Exit(code=2)


def show_version(value: bool) -> None:
    if value:
        Console().print(name().append(f" {__version__}", style="default"))
        raise typer.Exit()


def update_installation(*, main: bool = False) -> None:
    """Install the newest release, or GitHub main for people who try unreleased changes."""
    note("Updating AWSherlock from GitHub main..." if main else "Updating AWSherlock...")
    try:
        done(updates.update(main=main))
    except KeyboardInterrupt:
        note("Stopped.", err=True)
        raise typer.Exit(code=130) from None
    except updates.NotThereYet as error:
        note(str(error), err=True)
        raise typer.Exit(code=1) from None
    except updates.UpdateError as error:
        problem(f"Update failed: {error}")
        raise typer.Exit(code=1) from None


@app.callback()
def main(
    ctx: typer.Context,
    resume: Annotated[
        bool, typer.Option("--resume", "-r", help="Choose an earlier session to go on with")
    ] = False,
    go_on: Annotated[bool, typer.Option("--continue", "-c", help="Open the last session")] = False,
    demo: Annotated[
        bool, typer.Option("--demo", help="Look around in an example account, without AWS")
    ] = False,
    update: Annotated[bool, typer.Option("--update", help="Install the newest release")] = False,
    update_main: Annotated[bool, typer.Option("--update-main", hidden=True)] = False,
    doctor: Annotated[
        bool, typer.Option("--doctor", help="What is installed here, for a bug report")
    ] = False,
    version: Annotated[
        bool,
        typer.Option("--version", callback=show_version, is_eager=True, help="Show the version"),
    ] = False,
) -> None:
    chosen = sum((resume, go_on, demo, update, update_main, doctor))
    if chosen > 1:
        raise typer.BadParameter("Choose only one of these options.")
    if chosen and ctx.invoked_subcommand is not None:
        raise typer.BadParameter("This option stands alone.")
    if doctor:
        show_facts("This installation", list(runtime_diagnostics().items()))
        raise typer.Exit()
    if update or update_main:
        update_installation(main=update_main)
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        if opens_screen():
            from awsherlock.screen.app import run_screen
            from awsherlock.screen.settings import UPDATE

            starts = {"resume": resume, "continue": go_on, "demo": demo}
            start = next((name for name, wanted in starts.items() if wanted), None)
            if run_screen(start=start) == UPDATE:
                update_installation()
            raise typer.Exit()
        if resume or go_on or demo:
            raise typer.BadParameter("This opens the screen, which needs a terminal.")
        ctx.get_help()  # It prints the page itself.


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


def _chosen_regions(region: str | None, regions: str | None) -> list[str] | None:
    """Several regions, or None for one that the profile or --region names."""
    if region is not None and regions is not None:
        raise typer.BadParameter("Choose either --region or --regions.")
    try:
        if region is not None:
            validate_region(region)
        return parse_regions(regions) if regions is not None else None
    except SessionError as error:
        raise typer.BadParameter(str(error)) from None


def _new_file(path: Path | None, option: str) -> None:
    if path is None:
        return
    if path.exists():
        raise typer.BadParameter("This file exists. Choose a new name.", param_hint=option)
    if not path.absolute().parent.is_dir():  # Better now than after the whole scan.
        raise typer.BadParameter(f"There is no folder {path.parent}.", param_hint=option)


@app.command(hidden=True)
def scan(
    file: Annotated[
        Path | None, typer.Argument(help="A saved scan to judge again, without asking AWS")
    ] = None,
    profile: Annotated[
        str | None, typer.Option("--profile", help="AWS profile to use", rich_help_panel="Where")
    ] = None,
    role: Annotated[
        str | None, typer.Option("--role", help="Assume this role first", rich_help_panel="Where")
    ] = None,
    role_session_name: Annotated[
        str | None,
        typer.Option("--role-session-name", help="Name of that session", rich_help_panel="Where"),
    ] = None,
    external_id: Annotated[
        str | None,
        typer.Option("--external-id", help="External ID it asks for", rich_help_panel="Where"),
    ] = None,
    region: Annotated[
        str | None,
        typer.Option(
            "--region", help="One region instead of the profile's", rich_help_panel="Where"
        ),
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions", help="Several regions, separated by commas", rich_help_panel="Where"
        ),
    ] = None,
    expect_account: Annotated[
        str | None,
        typer.Option(
            "--expect-account", help="Stop if this is another account", rich_help_panel="Where"
        ),
    ] = None,
    services: Annotated[
        str | None, typer.Option("--services", help=_SERVICES, rich_help_panel="What")
    ] = None,
    checks: Annotated[
        str | None,
        typer.Option(
            "--checks",
            help="Judge only these checks. Everything is still read",
            rich_help_panel="What",
        ),
    ] = None,
    resources: Annotated[
        str | None,
        typer.Option(
            "--resources",
            help="Judge only these resource names, IDs or ARNs",
            rich_help_panel="What",
        ),
    ] = None,
    output: Annotated[
        str, typer.Option("--output", help="json or sarif", rich_help_panel="Result")
    ] = "json",
    report_file: Annotated[
        Path | None,
        typer.Option(
            "--report-file", help="Write the result to a new file", rich_help_panel="Result"
        ),
    ] = None,
    save_snapshot: Annotated[
        Path | None,
        typer.Option(
            "--save-snapshot",
            help="Also keep the scan as a new file. /open shows it on the screen",
            rich_help_panel="Result",
        ),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on", help="Exit with 3 for high or critical findings", rich_help_panel="Result"
        ),
    ] = None,
    max_workers: Annotated[
        int | None,
        typer.Option(
            "--max-workers",
            min=1,
            max=len(SERVICES),
            help=f"Services that are read at the same time ({SERVICES_AT_ONCE})",
            rich_help_panel="Requests",
        ),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option(
            "--timeout", help="Seconds to connect and to wait", rich_help_panel="Requests"
        ),
    ] = None,
    connect_timeout: Annotated[
        float | None,
        typer.Option(
            "--connect-timeout", help="Only the time to connect", rich_help_panel="Requests"
        ),
    ] = None,
    read_timeout: Annotated[
        float | None,
        typer.Option(
            "--read-timeout", help="Only the time for an answer", rich_help_panel="Requests"
        ),
    ] = None,
    # Without a screen there is nothing to hide any more. Scripts may still say it.
    no_progress: Annotated[bool, typer.Option("--no-progress", hidden=True)] = False,
    no_banner: Annotated[bool, typer.Option("--no-banner", hidden=True)] = False,
    color: Annotated[str | None, typer.Option("--color", hidden=True)] = None,
) -> None:
    """Scan an AWS account and write the findings as JSON or SARIF"""
    if file == Path("organization"):
        raise typer.BadParameter("Scanning a whole organization is not possible in this version.")
    if output not in {"json", "sarif"}:
        raise typer.BadParameter(
            "Use json or sarif. The other reports are on the screen, for example /report.",
            param_hint="--output",
        )
    if fail_on not in {None, "high", "critical"}:
        raise typer.BadParameter("Use high or critical.", param_hint="--fail-on")
    if report_file is None:
        _for_programs("scan")
    live = (profile, role, role_session_name, external_id, region, regions, save_snapshot)
    requests = (max_workers, timeout, connect_timeout, read_timeout)
    if file is not None and any(value is not None for value in live + requests):
        raise typer.BadParameter("A saved scan asks AWS nothing. This option needs a new scan.")
    selected_regions = _chosen_regions(region, regions)
    options = request_options(connect_timeout, read_timeout, timeout, expect_account)
    _new_file(report_file, "--report-file")
    _new_file(save_snapshot, "--save-snapshot")
    if save_snapshot is not None and save_snapshot == report_file:
        raise typer.BadParameter("--save-snapshot and --report-file need different names.")
    try:
        selected = parse_services(services)
        chosen = {
            "selected_checks": parse_check_selection(checks),
            "selected_resources": parse_resource_selection(resources),
        }
    except ValueError as error:
        raise typer.BadParameter(str(error)) from None
    owners = {identifier: owner for identifier, owner, _ in check_catalog()}
    if any(owners[check] not in selected for check in chosen["selected_checks"] or ()):
        raise typer.BadParameter("Selected checks must belong to the --services selection.")
    try:
        if file is not None:
            snapshot = read_snapshot(file)
            verify_account_id(snapshot.metadata.account_id, expect_account)
            judged = {owners[check] for check in chosen["selected_checks"] or ()}
            if not judged | set(selected if services is not None else ()) <= set(snapshot.services):
                raise SnapshotError("The saved scan does not have all of these services")
            if services is not None:
                snapshot.services = {name: snapshot.services[name] for name in selected}
            report = evaluate_snapshot(snapshot, **chosen)
        else:
            context = create_scan_context(
                profile=profile,
                role=role,
                role_session_name=role_session_name,
                external_id=external_id,
                **({"region": (selected_regions or [region])[0]} if region or regions else {}),
                **options,
            )
            note(f"Scanning account {context.account_id} as {context.caller_arn}", err=True)
            save = (
                snapshot_saver(save_snapshot, bundle=selected_regions is not None)
                if save_snapshot is not None
                else None
            )
            if selected_regions is not None:
                report = scan_regions(
                    context,
                    selected,
                    selected_regions,
                    snapshot_sink=save,
                    max_workers=max_workers or SERVICES_AT_ONCE,
                    **chosen,
                )
            else:
                snapshot = capture_snapshot(
                    context, selected, max_workers=max_workers or SERVICES_AT_ONCE
                )
                if save is not None:
                    save(snapshot, context.region or "global")
                report = evaluate_snapshot(snapshot, **chosen)
        content = render_sarif(report) if output == "sarif" else render_json(report)
        if report_file is None:
            typer.echo(content, nl=False)
        else:
            write_report(content, report_file)
            done(f"Saved: {report_file}", err=True)
    except SessionError as error:
        named = f" --profile {profile}" if re.fullmatch(r"[\w.@+-]+", profile or "") else ""
        renew = (f"aws sso login{named}", "renews the sign-in.")
        problem(str(error), renew if error.recovery == "sso" else None)
        raise typer.Exit(code=1) from None
    except SnapshotError as error:
        problem(str(error))
        raise typer.Exit(code=1) from None
    except OSError as error:
        about = f": {error.filename}" if error.filename else ". Check the paths"
        problem(f"Could not read or write a file{about}.")
        raise typer.Exit(code=1) from None
    raise typer.Exit(code=_exit_code(report, fail_on))


def _exit_code(report: Report, fail_on: str | None) -> int:
    """1 when something could not be read, because no finding then means nothing."""
    if report.incomplete:
        return 1
    failing = {None: (), "critical": ("CRITICAL",), "high": ("CRITICAL", "HIGH")}[fail_on]
    return 3 if any(finding.severity in failing for finding in report.findings) else 0


@app.command("cicd", hidden=True)
def cicd_command(
    folder: Annotated[Path, typer.Argument(help="Repository folder")] = Path("."),
    profile: Annotated[
        str | None, typer.Option("--profile", help="Also look up the AWS roles with this profile")
    ] = None,
    regions: Annotated[
        str | None, typer.Option("--regions", help="Regions of your AWS pipelines")
    ] = None,
    expect_account: Annotated[
        str | None, typer.Option("--expect-account", help="Stop if this is another account")
    ] = None,
    output: Annotated[str, typer.Option("--output", help="json or sarif")] = "json",
    fail_on: Annotated[
        str | None, typer.Option("--fail-on", help="Exit with 3 for high or medium findings")
    ] = None,
    color: Annotated[str | None, typer.Option("--color", hidden=True)] = None,
) -> None:
    """Check GitHub workflows and write the findings as JSON or SARIF"""
    if output not in {"json", "sarif"}:
        raise typer.BadParameter("Use json or sarif. People get this on the screen with /cicd.")
    if fail_on not in {None, "high", "medium"}:
        raise typer.BadParameter("Use high or medium.", param_hint="--fail-on")
    _for_programs("cicd")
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
            fail_on=fail_on,
            output=output,
        )
    )


@app.command("mcp", hidden=True)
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
    """Give the read-only tools to Kiro, Codex and other MCP clients. They start this"""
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


use_plain_pages(app)
