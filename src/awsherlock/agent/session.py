"""Scans held in memory for one agent session, with its fixed scope and limits."""

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event

from awsherlock import accepted
from awsherlock.aws.context import ScanContext
from awsherlock.aws.session import SessionError
from awsherlock.coverage_intelligence import coverage_issue_rows
from awsherlock.evaluation import Report, evaluate_snapshot
from awsherlock.gaps import Gap, explain_gaps
from awsherlock.scanner import SERVICES
from awsherlock.load.models import Measurement
from awsherlock.snapshot import (
    SERVICES_AT_ONCE,
    Snapshot,
    SnapshotError,
    capture_regions,
    capture_snapshot,
)

_WORKERS = SERVICES_AT_ONCE


class AgentError(Exception):
    """An expected failure whose message is safe for the model and the user."""


class SignInError(AgentError):
    """AWS did not let anybody in. `recovery` says what kind of help there is."""

    def __init__(self, message: str, recovery: str | None) -> None:
        super().__init__(message)
        self.recovery = recovery


class Stopped(Exception):
    """The person does not want the rest. Not an error, and nothing half done is kept."""


@dataclass(frozen=True)
class Scan:
    scan_id: str
    snapshot: Snapshot
    report: Report


class AgentSession:
    """Own every scan and decide what the model is allowed to scan."""

    def __init__(
        self,
        *,
        connect: Callable[[], ScanContext] | None = None,
        regions: Sequence[str] = (),
        snapshot: Snapshot | None = None,
        max_scans: int | None = 3,
        progress: Callable[[str, int, int], None] | None = None,
        workflow_root: Path | None = None,
        profile: str | None = None,
        expect_account: str | None = None,
    ) -> None:
        self._connect = connect  # Called once, at the first scan.
        self._context: ScanContext | None = None
        self.regions = tuple(regions)
        self.max_scans = max_scans
        self.profile = profile  # Kept so another process can open the same scope.
        self.expect_account = expect_account
        self.progress = progress
        self.stopping = Event()  # Set by another thread to end what is running.
        self.workflow_root = workflow_root  # The only folder the workflow tool may read.
        self.workflow_checks: set[str] = set()
        self.workflow_gaps: list[str] = []
        self.loads: dict[str, Measurement] = {}  # One per region.
        self.used_loads: set[str] = set()
        self.scans: dict[str, Scan] = {}
        self.explained: set[str] = set()
        self._by_scope: dict[tuple[str, tuple[str, ...]], Scan] = {}
        self._used: dict[str, Scan] = {}
        self._scan_calls = 0
        if snapshot is not None:
            self.add_snapshot(snapshot)

    @property
    def can_scan(self) -> bool:
        return self._connect is not None

    def begin_question(self) -> None:
        self._scan_calls = 0
        self._used = {}
        self.used_loads = set()
        self.workflow_gaps = []

    def used_scans(self) -> list[str]:
        return list(self._used)

    def add_snapshot(self, snapshot: Snapshot) -> Scan:
        scan = Scan(f"scan-{len(self.scans) + 1}", snapshot, evaluate_snapshot(snapshot))
        self.scans[scan.scan_id] = scan
        self.mark_accepted(scan)
        return scan

    @staticmethod
    def mark_accepted(scan: Scan) -> None:
        data = scan.snapshot.metadata
        accepted.mark(scan.report, data.account_id, data.region)

    def go_on(self, **_: object) -> None:
        """Called between steps and before each request to AWS."""
        if self.stopping.is_set():
            raise Stopped()

    def _report(self, stage: str, completed: int, total: int) -> None:
        self.go_on()
        if self.progress is not None:
            self.progress(stage, completed, total)

    def _signed_in(self) -> ScanContext:
        if self._context is None:
            assert self._connect is not None
            try:
                self._context = self._connect()
            except SessionError as error:
                raise SignInError(str(error), error.recovery) from None
            if self._context.session is not None:
                self._context.session.events.register("before-call", self.go_on)
        self.go_on()
        return self._context

    def run_scan(
        self, services: list[str], regions: list[str] | None = None, *, refresh: bool = False
    ) -> list[Scan]:
        """Scan each region as one scope, so workload and IAM role facts stay joined."""
        if self._connect is None:
            raise AgentError("This session answers from a saved snapshot and cannot scan AWS.")
        selected = tuple(service for service in SERVICES if service in services)
        unknown = sorted(set(services) - set(SERVICES))
        if unknown:
            raise AgentError(f"Unsupported service: {', '.join(unknown)}.")
        if not selected:
            raise AgentError("Choose at least one service.")
        targets = list(dict.fromkeys(regions)) if regions else list(self.regions)
        outside = [region for region in targets if region not in self.regions]
        if outside:
            raise AgentError(
                f"Region not allowed in this session: {', '.join(outside)}. "
                f"Allowed: {', '.join(self.regions)}."
            )
        missing = [
            region for region in targets if refresh or (region, selected) not in self._by_scope
        ]
        if missing:
            if self.max_scans is not None and self._scan_calls >= self.max_scans:
                raise AgentError(
                    f"The scan limit of {self.max_scans} per question is reached. "
                    "Answer from the scans you have and say what is missing."
                )
            self._scan_calls += 1
            context = self._signed_in()
            contexts = [
                replace(context, region=region, trail_status_cache={}, trail_selector_cache={})
                for region in missing
            ]
            workers = min(_WORKERS, len(selected))
            try:
                if len(contexts) == 1:
                    snapshots = [
                        capture_snapshot(
                            contexts[0], list(selected), self._report, max_workers=workers
                        )
                    ]
                else:
                    snapshots = capture_regions(
                        contexts,
                        list(selected),
                        self._report,
                        max_workers=workers,
                        capture=capture_snapshot,
                    )
            except SnapshotError as error:
                raise AgentError(f"The scan failed: {error}") from None
            for region, snapshot in zip(missing, snapshots):
                self._by_scope[region, selected] = self.add_snapshot(snapshot)
        return [self.get(self._by_scope[region, selected].scan_id) for region in targets]

    def get(self, scan_id: str) -> Scan:
        """Return a scan and remember that the current question relied on it."""
        scan = self.scans.get(scan_id)
        if scan is None:
            known = ", ".join(self.scans) or "none yet"
            raise AgentError(f"Unknown scan ID. Available scans: {known}.")
        self._used[scan_id] = scan
        return scan

    def measure_load(
        self, regions: list[str] | None = None, *, limit: int | None = None, refresh: bool = False
    ) -> list[Measurement]:
        """Measure each region once, or return saved measurements when AWS is not available."""
        from awsherlock.load.collect import DEFAULT_LIMIT, measure

        targets = list(dict.fromkeys(regions or self.regions or self.loads))
        outside = [
            region for region in targets if region not in self.regions and region not in self.loads
        ]
        if outside:
            allowed = ", ".join(dict.fromkeys([*self.regions, *self.loads]))
            raise AgentError(
                f"Region not allowed in this session: {', '.join(outside)}. Allowed: {allowed}."
            )
        missing = [
            region
            for region in targets
            if region in self.regions and (refresh or region not in self.loads)
        ]
        if missing:
            if self.max_scans is not None and self._scan_calls >= self.max_scans:
                raise AgentError(f"The scan limit of {self.max_scans} per question is reached.")
            self._scan_calls += 1
            context = self._signed_in()
        for region in missing:
            self.loads[region] = measure(
                replace(context, region=region),
                limit=limit or DEFAULT_LIMIT,
                progress=self._report,
            )
        if not targets:
            raise AgentError("This session has no load measurements and cannot reach AWS.")
        self.used_loads |= set(targets)
        return [self.loads[region] for region in targets]

    def workflows(self):
        """Read the allowed folder again; files may have changed since the last question."""
        from awsherlock.workflows.reader import WorkflowError
        from awsherlock.workflows.rules import scan_repository

        if self.workflow_root is None:
            raise AgentError("No repository folder was given for this session.")
        try:
            report = scan_repository(self.workflow_root)
        except WorkflowError as error:
            raise AgentError(str(error)) from None
        except OSError:
            raise AgentError("The repository folder could not be read.") from None
        self.workflow_checks = {finding.check.identifier for finding in report.findings}
        self.workflow_gaps = [
            f"workflow file {issue.path}: {issue.message}" for issue in report.issues
        ]
        return report

    def gaps(self) -> list[str]:
        """Describe incomplete coverage in the scans this question used."""
        return [
            *map(str, coverage_gaps(self._used.values())),
            *self.workflow_gaps,
            *(gap for region in sorted(self.used_loads) for gap in self.loads[region].gaps()),
        ]


def coverage_gaps(scans: Iterable[Scan]) -> list[Gap]:
    """What the scans could not check, in words for a person."""
    return explain_gaps(
        (scan.snapshot.metadata.region, entry) for scan in scans for entry in scan.report.coverage
    )


def coverage_rows(scan: Scan) -> list[dict]:
    """Coverage with sanitized reasons; raw AWS messages stay out."""
    return [
        {
            "service": entry["service"],
            "status": entry["status"],
            "resources": entry["resources"],
            "issues": [
                {
                    "reason": issue["reason_code"],
                    "explanation": issue["explanation"],
                    "operation": issue["operation"],
                    "resource_id": issue["resource_id"],
                }
                for issue in coverage_issue_rows(
                    entry["account_id"],
                    scan.snapshot.metadata.region,
                    entry["service"],
                    entry["issues"],
                )
            ],
        }
        for entry in scan.report.coverage
    ]
