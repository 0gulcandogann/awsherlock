"""The commands that scan and show what was found."""

import sys
from pathlib import Path

from rich.text import Text

from awsherlock import accepted, cervus, demo
from awsherlock.agent.command import open_session
from awsherlock.agent.session import (
    Scan,
    coverage_rows,
)
from awsherlock.diff import compare_snapshots
from awsherlock.compliance import SERVICES, benchmark
from awsherlock.escalation import escalation_paths
from awsherlock.fixes import document, fix_for
from awsherlock.investigation_engine import build_investigations
from awsherlock.load.models import Measurement, read_measurements
from awsherlock.load.rules import evaluate, security_links
from awsherlock.leads import BROAD_IAM_CHECKS, investigation_leads
from awsherlock.roles import RoleStory, named, role_stories
from awsherlock.scanner import DEFAULT_SERVICES, parse_services
from awsherlock.screen import theme, views
from awsherlock.screen.first import first_step, sentence
from awsherlock.snapshot import read_snapshot
from awsherlock.suppressions import SuppressionError
from awsherlock.workflows.links import link_roles
from awsherlock.workflows.rules import scan_repository


class Looking:
    """A part of HarnessApp, which has what these methods share."""

    def command_demo(self, value: str) -> None:
        """Findings, workflow files and load of the example account in one step."""
        session = open_session(
            profile=None, regions=None, snapshot_path=demo.snapshot(), expect_account=None
        )
        self.workflow_root = demo.pipeline().resolve()
        self.workflows = scan_repository(self.workflow_root)
        self.loads = read_measurements(demo.load())
        session.loads = {entry.region: entry for entry in self.loads}
        self.snapshot_name = demo.NAME
        self.set_session(session)
        about = (
            "An invented account. Nothing here asks AWS or costs anything. /scan reads your own."
        )
        self.show(Text(about, style=theme.MUTED))
        self.show_first_step()
        self.show_findings(None)

    def show_first_step(self) -> None:
        """Where to begin. What it names is open, so /fix needs no number."""
        item = first_step(self.scans)
        self.opened = self.opened_lead = None
        if isinstance(item, views.LeadItem):
            self.opened_lead = item
            ways = ("/leads", "shows why"), ("/fix", "shows how to correct it")
            self.show(views.start_view(sentence(item.lead, views.resource_names(item.scan)), *ways))
        elif item is not None:
            self.opened = item
            ways = ("1", "shows why"), ("/fix", "shows how to correct it")
            text = f"{item.finding.title}: {item.finding.resource_id}"
            self.show(views.start_view(text, *ways))

    def command_scan(self, value: str) -> None:
        if self.in_demo:  # Whoever types this has seen enough of the example.
            self.use_scope(self.profile, list(self.regions) or None)
        if self.session is None:
            self.ask_region(lambda: self.command_scan(value))
            return
        if not self.session.can_scan:
            self.problem("A saved snapshot is open. Type /new to leave it, then /scan.")
            return
        try:
            services = parse_services(value) if value else list(DEFAULT_SERVICES)
        except ValueError:
            self.problem("Unknown service. Example: /scan iam,lambda,s3, or /scan all")
            return
        self.sign_in_first()
        self.tried = lambda: self.command_scan(value)
        session = self.session
        session.begin_question()

        def done(scans: list[Scan]) -> None:
            self.previous, self.scans = self.scans, scans
            self.show_first_step()
            self.show_findings(None)
            if not value and (rest := views.not_read(scans)):
                self.show(views.not_read_line(rest))
            if self.previous:
                self.show(
                    Text("/diff shows what changed since the scan before.", style=theme.MUTED)
                )
            if any(scan.report.incomplete for scan in scans):
                refused = any(
                    issue["reason"] == "ACCESS_DENIED"
                    for scan in scans
                    for row in coverage_rows(scan)
                    for issue in row["issues"]
                )
                why = "Some checks could not finish. /coverage explains why."
                if refused:
                    why = (
                        "AWS refused some requests. The managed policies SecurityAudit and "
                        "CloudWatchReadOnlyAccess allow them. /coverage lists what is missing."
                    )
                self.show(Text(why, style=theme.MUTED))
            self.advise_on_the_role()
            self.keep_session(scans=True)
            self.offer_to_keep()

        self.work_on(
            f"Scanning {', '.join(services)}",
            lambda: session.run_scan(services, refresh=True),
            done,
        )

    def show_findings(self, word: str | None) -> None:
        found = views.ordered_findings(self.scans, word)
        lived_with = len(views.ordered_findings(self.scans, word, accepted=True))
        if word and not found and not lived_with:
            if strange := views.unknown_word(self.scans, word):
                self.problem(strange)
                return
        self.items, self.shown, self.word = views.grouped(found), views.PAGE, word
        title = f"Findings, {word}" if word else "Findings"
        self.show(views.findings_view(self.items, title, accepted=lived_with))
        try:
            accepted.entries()
        except SuppressionError as error:
            self.problem(f"{error}: ~/.awsherlock/accepted.json. So every finding is listed.")

    def command_findings(self, value: str) -> None:
        if self.need_scans():
            self.show_findings(value.lower() or None)

    def command_more(self, value: str) -> None:
        # These lists have no next page.
        whole = (
            views.LeadItem
            | views.PathItem
            | views.PlanItem
            | views.AcceptedItem
            | views.ProfileItem
            | views.SignInItem
        )
        if not self.items or isinstance(self.items[0], whole):
            self.problem("There is no longer list to continue. Type /findings.")
        elif self.shown >= len(self.items):
            self.problem("That was the end of the list.")
        else:
            if isinstance(self.items[0], views.LoadItem):
                body = views.load_view(self.loads, self.items, start=self.shown)
            elif isinstance(self.items[0], views.HistoryItem):
                body = self.history_page(self.shown)
            elif isinstance(self.items[0], views.RoleItem):
                body = views.roles_view(self.items, start=self.shown)
            elif isinstance(self.items[0], views.WorkflowItem):
                body = views.workflows_view(self.workflows, self.items, start=self.shown)
            else:
                body = views.findings_view(self.items, "Findings, continued", start=self.shown)
            self.show(body)
            self.shown += views.PAGE

    def command_leads(self, value: str) -> None:
        if self.need_scans():
            self.items = [
                views.LeadItem(scan, lead) for scan in self.scans for lead in self.leads(scan)
            ]
            self.show(views.leads_view(self.items))

    def open_item(self, number: int) -> None:
        if not 1 <= number <= len(self.items):
            self.problem("No item has that number. Type /findings or /leads first.")
            return
        item = self.items[number - 1]
        if isinstance(item, views.AcceptedItem):
            if item.item is None:
                self.problem("This scan has no such finding. /accept undo takes the entry back.")
                return
            item = item.item
        if isinstance(item, views.HistoryItem):
            if item.item is None:
                self.problem(
                    "The scan on the page does not have this finding, so it has no details."
                )
                return
            item = item.item
        if isinstance(item, views.GroupItem):
            self.show_findings(f"{self.word or ''} {item.finding.id}".strip().lower())
            return
        if isinstance(item, views.FindingItem):
            self.opened = item
            self.show(views.finding_view(item, self.known_since(item)))
            return
        if isinstance(item, views.ProfileItem):
            self.command_profile(item.name)
            return
        if isinstance(item, views.SignInItem):
            if item.way == "cervus":
                self.show_cervus()
            else:
                self.show_own_ways("configuration")
            return
        if isinstance(item, views.RoleItem):
            self.show_role(item.story)
            return
        if isinstance(item, views.WorkflowItem | views.LoadItem | views.PathItem):
            self.opened = self.opened_lead = None  # /fix has no commands for these.
        if isinstance(item, views.WorkflowItem):
            self.show(views.workflow_view(item))
            return
        if isinstance(item, views.LoadItem):
            self.show(views.load_finding_view(item))
            return
        if isinstance(item, views.PathItem):
            self.show(views.path_view(item))
            return
        if isinstance(item, views.PlanItem):
            self.choose_model(item.plan.provider, item.model.model_id if item.model else None)
            return
        result = build_investigations(item.scan.snapshot, report=item.scan.report)
        lead_id = item.lead["lead_id"]
        match = next(entry for entry in result.investigations if entry.lead_id == lead_id)
        self.opened, self.opened_lead = None, item
        self.show(views.lead_view(item, match.to_dict()))

    def stories(self) -> list[RoleStory]:
        return role_stories(self.scans, self.workflows, self.loads)

    def command_role(self, value: str) -> None:
        """What meets in one role, from the scan, the workflow files and the measured load."""
        if not self.need_scans():
            return
        if not any("iam" in scan.snapshot.services for scan in self.scans):
            self.problem("This needs IAM. Type /scan, or /scan iam,lambda,ec2,ecs,codebuild")
            return
        stories = self.stories()
        if value:
            found = named(stories, value)
            if len(found) == 1:
                self.show_role(found[0])
                return
            if not found:
                self.problem(f"No role of this scan is named {value}. Type /role to list them.")
                return
            stories = found
        self.items, self.shown = [views.RoleItem(story) for story in stories], views.PAGE
        self.show(views.roles_view(self.items))

    def show_role(self, story: RoleStory) -> None:
        """Its findings become the list, so a number opens one and /fix knows it."""
        self.opened = self.opened_lead = None
        about = {(finding.id, finding.resource_id, finding.region) for _, finding in story.findings}
        self.items = [
            item
            for item in views.ordered_findings(self.scans)
            if (item.finding.id, item.finding.resource_id, item.finding.region) in about
        ]
        if story.strong:  # The advice is to narrow its rights first, so /fix 1 does that.
            self.items.sort(key=lambda item: item.finding.id not in BROAD_IAM_CHECKS)
        self.shown, self.word = views.PAGE, None
        can_scan = self.session is not None and self.session.can_scan
        stored = [entry for entry in cervus.entries() if entry.arn == story.role.resource_arn]
        self.show(views.role_view(story, self.items, stored, can_scan=can_scan))

    def advise_on_the_role(self) -> None:
        """A scan needs no strong rights. Say so if the Cervus role it used has them."""
        if not cervus.is_ours(self.profile):
            return
        arns = {entry.arn for entry in cervus.entries() if entry.profile == self.profile}
        if any(story.strong and story.role.resource_arn in arns for story in self.stories()):
            self.show(
                views.notice(
                    f"{self.profile} has strong rights, and a scan needs none of them. A role with "
                    "the managed policies SecurityAudit and CloudWatchReadOnlyAccess is enough."
                )
            )

    def command_paths(self, value: str) -> None:
        if not self.need_scans():
            return
        if not any("iam" in scan.snapshot.services for scan in self.scans):
            self.problem("This needs IAM. Type /scan iam,lambda,ec2")
            return
        seen, items, administrators, unread, missing = set(), [], set(), set(), set()
        for scan in self.scans:
            paths = escalation_paths(scan.snapshot)
            administrators.update(paths.administrators)
            unread.update(paths.unread)
            missing.update(paths.unread_identities)
            for path in paths.found:
                key = path.identity.resource_arn, path.method.method_id, path.targets
                if key not in seen:  # IAM is the same in every region.
                    seen.add(key)
                    items.append(views.PathItem(path))
        self.items = items
        self.show(views.paths_view(items, len(administrators), len(unread), len(missing)))

    def command_cis(self, value: str) -> None:
        if not self.need_scans():
            return
        self.show(views.benchmark_view(benchmark([scan.report for scan in self.scans])))
        scanned = {name for scan in self.scans for name in scan.snapshot.services}
        if self.session is not None and self.session.can_scan and not set(SERVICES) <= scanned:
            self.show(Text(f"For all of them: /scan {','.join(SERVICES)}", style=theme.MUTED))

    def command_fix(self, value: str) -> None:
        """Show how to correct one finding, or save the fixes for all of them."""
        if not self.need_scans():
            return
        if value.lower() == "all":
            findings = [item.finding for item in views.ordered_findings(self.scans)]
            path = self._new_file("awsherlock-fixes", ".md")
            with path.open("x", encoding="utf-8") as output:
                output.write(document(findings))
            what = f"Fixes for {views.count(len(findings), 'finding')} saved: {path}"
            self.show(views.notice(what))
            return
        item = self.opened or self.opened_lead
        if value.isdecimal():
            number = int(value)
            item = self.items[number - 1] if 1 <= number <= len(self.items) else None
            if isinstance(item, views.AcceptedItem | views.HistoryItem) and item.item is not None:
                item = item.item
            if item is not None and not isinstance(item, views.FindingItem | views.LeadItem):
                self.open_item(number)  # It says what to do, but there are no commands for it.
                return
        if isinstance(item, views.LeadItem):
            named = {(entry["check_id"], entry["resource_id"]) for entry in item.lead["findings"]}
            findings = [f for f in item.scan.report.findings if (f.id, f.resource_id) in named]
        elif item is not None:
            self.opened, findings = item, [item.finding]
        else:
            self.problem(
                "Name a number from the list, for example /fix 3, or type /fix all."
                if value
                else "There are commands for findings and leads only. Open one from /findings or "
                "/leads, or type /fix all."
            )
            return
        fixes = [(finding, fix_for(finding)) for finding in findings]
        self.commands_to_copy = "\n".join(call.command() for _, fix in fixes for call in fix.change)
        for finding, fix in fixes:
            self.show(views.fix_view(finding, fix))

    def command_copy(self, value: str) -> None:
        """Whole lines, because the page breaks long commands."""
        if not self.commands_to_copy:
            self.problem("Open a fix that has commands first, for example /fix 3.")
            return
        self.copy_to_clipboard(self.commands_to_copy)
        lines = self.commands_to_copy.count("\n") + 1
        self.show(views.notice(f"{views.count(lines, 'command')} on the clipboard."))

    def command_diff(self, value: str) -> None:
        """Compare with the scan before, or with a snapshot file."""
        if not self.need_scans():
            return
        if value:
            path = Path(value.strip("\"'")).expanduser()
            older, since = [read_snapshot(path)], path.name
        else:
            older = [scan.snapshot for scan in self.previous]
            since = "the scan before"
        if not older:
            self.problem("There is no earlier scan. Scan again, or name a file: /diff before.json")
            return
        before = {(old.metadata.account_id, old.metadata.region): old for old in older}
        changes, matched = {}, False
        for scan in self.scans:
            data = scan.snapshot.metadata
            old = before.get((data.account_id, data.region))
            if old is None:
                continue
            matched = True
            for change in compare_snapshots(old, scan.snapshot)["changes"]:
                key = tuple(
                    change[name] for name in ("status", "check_id", "region", "resource_id")
                )
                changes[key] = change  # IAM and S3 are the same in every region.
        if not matched:
            self.problem("That scan is from another account or region, so it cannot be compared.")
            return
        self.show(views.changes_view(list(changes.values()), since))

    def command_coverage(self, value: str) -> None:
        if not self.need_scans():
            return
        only = value.lower() or None
        if only and not any(only == row["service"] for row in self._coverage()):
            self.problem("That service was not scanned. Example: /coverage s3")
            return
        saved = self.session is not None and not self.session.can_scan
        self.show(views.coverage_view(self.scans, only, saved=saved))

    def _coverage(self) -> list[dict]:
        return [row for scan in self.scans for row in scan.report.coverage]

    def command_cicd(self, value: str) -> None:
        """Read workflow files only. AWS roles come from scans already on the page."""
        folder = Path(value.strip("\"'") or ".").expanduser()
        if self.in_demo and not value:
            folder = demo.pipeline()
        self.workflows = scan_repository(folder)
        links = tuple(link_roles(self.workflows, self.scans))
        self.items = [views.WorkflowItem(item, links) for item in self.workflows.findings]
        self.shown = views.PAGE
        if self.workflow_root != folder.resolve():
            self.workflow_root, self.agent = folder.resolve(), None
            if self.session is not None:
                self.session.workflow_root = self.workflow_root
        self.show(views.workflows_view(self.workflows, self.items))

    def command_load(self, value: str) -> None:
        """Measure AWS, or read a file with measurements."""
        session = self.session
        if self.in_demo and not value:
            self.show_load(read_measurements(demo.load()))
            return
        everything = value.lower() == "all"
        if value and not everything:
            measurements = read_measurements(Path(value.strip("\"'")).expanduser())
            if session is not None:
                session.loads = {entry.region: entry for entry in measurements}
                self.agent = None  # The model may read the file now.
            self.show_load(measurements)
            return
        if session is None:
            self.ask_region(lambda: self.command_load(value))
            return
        if not session.can_scan:
            self.problem(
                "A saved snapshot is open. Add a saved load file, or type /new to leave it."
            )
            return
        self.sign_in_first()
        self.tried = lambda: self.command_load(value)
        session.begin_question()
        most = sys.maxsize if everything else None
        self.work_on(
            "Measuring load",
            lambda: session.measure_load(refresh=True, limit=most),
            self.show_load,
        )

    def show_load(self, measurements: list[Measurement]) -> None:
        self.loads = measurements
        self.items = [
            views.LoadItem(finding, tuple(security_links(finding, self.scans)))
            for entry in measurements
            for finding in evaluate(entry)
        ]
        self.shown = views.PAGE
        self.show(views.load_view(measurements, self.items))

    @staticmethod
    def leads(scan: Scan) -> list[dict]:
        return investigation_leads(scan.snapshot, report=scan.report)["leads"]
