"""The commands that keep something: accepted findings, history, files and sessions."""

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from time import time

from botocore.exceptions import BotoCoreError
from rich.console import RenderableType
from rich.text import Text
from textual.widgets import Static

from awsherlock import accepted
from awsherlock.agent.command import open_session
from awsherlock.agent import goal as goals
from awsherlock.agent.goal import Goal
from awsherlock.agent.session import (
    AgentSession,
)
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.fixes import document
from awsherlock.html_report import HtmlScope
from awsherlock.investigation import (
    InvestigationError,
    build_evidence_pack,
    render_evidence_html,
    render_evidence_json,
)
from awsherlock.reporting import render_html, write_report
from awsherlock.screen import sessions, timeline, views
from awsherlock.agent.command import ANSWERERS
from awsherlock.screen.widgets import written
from awsherlock.snapshot import write_snapshot
from awsherlock.suppressions import MOST_TEXT


class Keeping:
    """A part of HarnessApp, which has what these methods share."""

    def command_evidence(self, value: str) -> None:
        """Put everything that supports one lead into a new folder, to hand it on."""
        if not self.need_scans():
            return
        item = self.opened_lead
        if value:
            listed = value.isdecimal() and 1 <= int(value) <= len(self.items)
            item = self.items[int(value) - 1] if listed else None
        if not isinstance(item, views.LeadItem):
            self.problem("Name a lead from /leads, for example /evidence 1.")
            return
        try:
            pack = build_evidence_pack(item.scan.snapshot, item.lead["lead_id"])
        except InvestigationError as error:
            self.problem(
                f"The evidence of this lead does not fit together, so nothing was saved: {error}"
            )
            return
        named = {(entry["check_id"], entry["resource_id"]) for entry in item.lead["findings"]}
        findings = [f for f in item.scan.report.findings if (f.id, f.resource_id) in named]
        name = item.lead["pattern_id"].lower()
        folder = self._new_file(f"awsherlock-{name}", "").resolve()
        folder.mkdir()  # Never into one that is there already.
        for file, content in (
            ("evidence.html", render_evidence_html(pack)),
            ("evidence.json", render_evidence_json(pack)),
            ("corrections.md", document(findings)),
        ):
            with (folder / file).open("x", encoding="utf-8", newline="\n") as output:
                output.write(content)
        partly = (
            "" if pack["status"] == "COMPLETE" else " A part is missing, and the page says which."
        )
        self.show(
            views.notice(
                f"Evidence saved: {folder}\nOpen evidence.html in a browser. evidence.json is the same for "
                f"programs, and corrections.md has the commands.{partly}\nAccount IDs, ARNs and names "
                "are in there, so look through it before you share it."
            )
        )

    def command_accept(self, value: str) -> None:
        """Take a finding out of the list for some time, with the reason, or put it back."""
        if not self.need_scans():
            return
        first, _, rest = value.partition(" ")
        rest = rest.strip()
        undo = first.lower() == "undo"
        number = rest if undo else first
        if not value:
            self.show_accepted()
            return
        if not number.isdecimal() or not 1 <= int(number) <= len(self.items):
            self.problem(
                "Name a number from /accept, for example /accept undo 1."
                if undo
                else "Name a number from /findings and the reason: /accept 3 public on purpose"
            )
            return
        place = int(number) - 1
        item = self.items[place]
        if undo:
            self.take_back(place)
        elif isinstance(item, views.GroupItem):
            self.problem(f"That row has several findings. Type {number}, then accept one of them.")
        elif not isinstance(item, views.FindingItem):
            self.problem("Only findings of a scan can be accepted. Type /findings first.")
        else:
            days, _, reason = rest.partition(" ")
            if not (days[:-1].isdecimal() and days[-1:].lower() == "d"):
                days, reason = f"{accepted.DAYS}d", rest
            self.live_with(place, reason.strip(), int(days[:-1]))

    def live_with(self, place: int, reason: str, days: int) -> None:
        item = self.items[place]
        if not reason:
            self.problem(f"Say why, for example /accept {place + 1} public on purpose")
            return
        if len(reason) > MOST_TEXT:
            self.problem(f"The reason can have {MOST_TEXT} letters at most.")
            return
        if not 1 <= days <= accepted.MOST_DAYS:
            self.problem(f"Choose 1 to {accepted.MOST_DAYS} days, for example /accept 3 30d why")
            return
        entry = accepted.accept(item.finding, reason, days)
        self.mark_again()
        self.items[place] = replace(item, accepted=entry)
        what = f"{item.finding.id} on {item.finding.resource_id}"
        self.show(
            views.notice(
                f"You accepted {what} until {entry['expires_on']}. /findings leaves it out until "
                "then; reports, /leads and /cis still show it. The account ID, the resource and "
                "your reason are in ~/.awsherlock/accepted.json."
            )
        )

    def take_back(self, place: int) -> None:
        item = self.items[place]
        entry = item.entry if isinstance(item, views.AcceptedItem) else None
        if isinstance(item, views.FindingItem) and item.accepted is not None:
            entry = next((e for e in accepted.entries() if accepted.covers(e, item.finding)), None)
        if entry is None:
            self.problem("That one is not accepted. /accept shows the ones that are.")
            return
        accepted.take_back(entry)
        self.mark_again()
        if isinstance(item, views.FindingItem):
            self.items[place] = replace(item, accepted=None)
            self.show(views.notice("It is in /findings again."))
        else:
            self.show(views.notice("Taken back. /findings lists it if it is still there."))
            self.show_accepted()

    def mark_again(self) -> None:
        for scan in [*self.scans, *self.previous]:
            AgentSession.mark_accepted(scan)
        self._known = (), [], 0, 0

    def show_accepted(self) -> None:
        account = {scan.snapshot.metadata.account_id for scan in self.scans}
        found = views.ordered_findings(self.scans, accepted=True)
        self.items = [
            views.AcceptedItem(
                entry, next((i for i in found if accepted.covers(entry, i.finding)), None)
            )
            for entry in accepted.entries()
            if entry["account_id"] in account
        ]
        self.show(views.accepted_view(self.items, accepted.ran_out))

    def command_history(self, value: str) -> None:
        """Since when findings have been there, and which are gone, from the notes of all scans."""
        if not self.need_scans():
            return
        if not sessions.is_on():
            self.problem("The history needs a note of each scan. /keep on begins with this one.")
            return
        account_id = self.scans[0].snapshot.metadata.account_id
        if not timeline.wants_sessions(account_id):
            self.show_history(account_id)
            return

        def read_sessions() -> None:
            for session in reversed(sessions.listed()):
                if session.account == account_id and session.snapshot_name is None:
                    reader = AgentSession()
                    timeline.add(
                        [reader.add_snapshot(snapshot) for snapshot in sessions.scans(session)]
                    )
            timeline.has_sessions(account_id)

        self.work_on(
            "Looking at earlier sessions", read_sessions, lambda _: self.show_history(account_id)
        )

    def show_history(self, account_id: str) -> None:
        """Open ones first, the worst and then the oldest; then what is gone, the last one first."""
        if not timeline.notes(account_id):
            self.problem(
                "No scan of this account is noted yet. Type /scan. Opened files are not noted."
            )
            return
        here = {
            (item.finding.id, item.finding.region or "", item.finding.resource_id): item
            for lived_with in (False, True)
            for item in views.ordered_findings(self.scans, accepted=lived_with)
        }
        states = (timeline.OPEN, timeline.UNCLEAR, timeline.GONE)

        def place(story: timeline.Story) -> tuple:
            if story.gone is not None:
                return states.index(story.state), -story.gone.timestamp()
            return states.index(story.state), views.rank(story.severity), story.since.timestamp()

        found = sorted(timeline.stories(account_id), key=place)
        self.items = [views.HistoryItem(story, here.get(story.key)) for story in found]
        self.shown = views.PAGE
        self.show(self.history_page(0))

    def history_page(self, start: int) -> RenderableType:
        notes = timeline.notes(self.scans[0].snapshot.metadata.account_id)
        moments = {note["at"] for note in notes}
        first = datetime.fromisoformat(notes[0]["at"])
        now = datetime.now().astimezone()
        return views.history_view(self.items, len(moments), first, now, start=start)

    def known_since(self, item: views.FindingItem) -> str | None:
        """For the page of one finding, if scans are noted."""
        if not sessions.is_on():
            return None
        finding = item.finding
        key = finding.id, finding.region or "", finding.resource_id
        for story in timeline.stories(finding.account_id):
            if story.key == key and story.state == timeline.OPEN:
                return views.since_text(story, datetime.now().astimezone())
        return None

    def command_save(self, value: str) -> None:
        """Keep the normalized facts, without secrets, for /open and /diff."""
        if not self.need_scans():
            return
        target = Path(value.strip("\"'")).expanduser() if value else None
        for scan in self.scans:
            path = target or self._new_file("awsherlock-scan", ".json")
            if len(self.scans) > 1:
                path = path.with_stem(f"{path.stem}-{scan.snapshot.metadata.region}")
            write_snapshot(scan.snapshot, path)
            self.show(views.notice(f"Scan saved: {path.resolve()}"))

    @staticmethod
    def _new_file(name: str, ending: str) -> Path:
        return Path(f"{name}-{datetime.now():%Y%m%d-%H%M%S}{ending}").resolve()

    def command_report(self, value: str) -> None:
        if not self.need_scans():
            return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        target = Path(value or f"awsherlock-report-{stamp}.html").expanduser()
        for scan in self.scans:
            path = target
            if len(self.scans) > 1:
                path = target.with_stem(f"{target.stem}-{scan.snapshot.metadata.region}")
            write_report(
                render_html(scan.report, scopes=[HtmlScope(scan.snapshot, scan.report)]), path
            )
            self.show(views.notice(f"Report saved: {path.resolve()}"))

    def command_open(self, value: str) -> None:
        if not value:
            self.problem("Name a snapshot file, for example /open facts.json")
            return
        path = Path(value.strip("\"'")).expanduser()
        session = open_session(profile=None, regions=None, snapshot_path=path, expect_account=None)
        self.snapshot_name = path.name
        self.set_session(session)
        self.show_first_step()
        self.show_findings(None)

    def keep_session(self, *, scans: bool) -> None:
        """Write this session if somebody said yes to that. The scans only when they are new."""
        if not sessions.is_on() or not (self.scans or self.record.exchanges):
            return
        record = self.record
        record.profile, record.regions = self.profile, list(self.regions)
        record.snapshot_name = self.snapshot_name
        record.provider, record.model = self.provider, self.model
        record.goal = None if self.goal is None else self.goal.text
        if self.scans:
            record.account = self.scans[0].snapshot.metadata.account_id
            record.findings = len(self.known()[0])
        if self.snapshot_name is None and self.session is not None:
            timeline.add(self.session.scans.values())
        snapshots = [scan.snapshot for scan in self.scans] if scans or not self.kept else None
        self.kept = sessions.save(record, snapshots)
        if not self.kept:
            self.problem("This session could not be kept for next time.")

    def offer_to_keep(self) -> None:
        """Ask once, after the first scan. Without an answer the next start asks again."""
        if self.asked_to_keep or not sessions.is_undecided():
            return
        self.asked_to_keep = True
        self.agreeing = (lambda: self.command_keep("on"), lambda: self.command_keep("off"))
        self.show(views.keep_view())

    def command_keep(self, value: str) -> None:
        """Account data goes to the disk only after a clear yes."""
        choice = value.lower()
        if choice not in {"on", "off"}:
            self.show(
                views.notice(
                    f"Keeping sessions is {'on' if sessions.is_on() else 'off'}. With /keep on, your "
                    f"last {sessions.MOST} sessions stay in your home folder with account IDs, "
                    "resource names, questions and answers, and each scan leaves a note for /history. "
                    "No secrets are in them. /keep off deletes everything."
                )
            )
            return
        if not sessions.turn(choice == "on"):
            self.problem("That could not be written to your home folder.")
            return
        if choice == "off":
            self.kept = False
            self.show(views.notice("No session is kept, and those that were are deleted."))
            return
        self.keep_session(scans=True)
        self.show(
            views.notice(
                "Sessions stay on this computer. /resume or awsherlock --resume lists them."
            )
        )

    def command_new(self, value: str) -> None:
        """Start with an empty page. The session before stays in the list if sessions are kept."""
        if self.snapshot_name is None:
            self.use_scope(self.profile, list(self.regions))
        else:
            self.use_scope(self.profile, None)
        self.waiting = None
        self.command_clear("")

    def command_last(self, value: str) -> None:
        """The name that /resume had when only one scan was kept."""
        if any(session.profile == self.profile for session in sessions.listed()):
            found = enumerate(sessions.listed(), start=1)
            self.command_resume(
                next(str(number) for number, session in found if session.profile == self.profile)
            )
            return
        old = sessions.old_scan(self.profile) if self.session and self.session.can_scan else []
        if not old:
            self.command_resume("")
            return
        self.scans = [self.session.add_snapshot(snapshot) for snapshot in old]
        self.show_findings(None)

    def command_resume(self, value: str) -> None:
        """Offer the kept sessions in the menu, or open one of them."""
        self.finish_scope()
        found = sessions.listed()
        if not found:
            hint = "Type /scan to begin." if sessions.is_on() else "Type /keep on to keep them."
            self.problem(f"There is no session to go on with. {hint}")
        elif not value:
            self.set_prompt("/resume ")
        elif not value.isdecimal() or not 0 < int(value) <= len(found):
            self.problem(f"Choose a number from 1 to {len(found)}, or type /resume to see them.")
        else:
            self.open_record(found[int(value) - 1])

    def open_record(self, record: sessions.Session) -> None:
        """Put a session back on the page, with its scans and its conversation."""
        snapshots = sessions.scans(record)
        if record.findings and not snapshots:
            self.problem("The scans of this session cannot be read any more. Type /scan.")
            return
        name = record.snapshot_name
        if name is None:
            try:
                self.use_scope(record.profile, record.regions)
            except (BotoCoreError, SessionError):
                name = f"profile {record.profile}, not found any more"
        if name is not None:
            self.set_session(AgentSession())
            self.snapshot_name = name
        if self.session is None:  # It had no region, so it cannot have scans either.
            self.session = AgentSession()
        self.scans = [self.session.add_snapshot(snapshot) for snapshot in snapshots]
        self.record, self.kept = record, True
        if record.goal is not None:
            self.goal = Goal(record.goal, goals.PAUSED)
        if self.provider is None and record.provider in ANSWERERS:
            self.provider, self.model = record.provider, record.model
        self.query_one("#log").remove_children()
        when = views.ago(max(0.0, time() - record.saved))
        scanned = " Type /scan and then /diff to see what changed since." if snapshots else ""
        self.asked = self.show(views.notice(f"This session is from {when}.{scanned}"))
        if snapshots:
            self.show_findings(None)
        for question, answer in record.exchanges:
            self.asked = self.show(Static(Text(terminal_text(question)), classes="asked"))
            self.show(written(terminal_text(answer, multiline=True)))
        if self.goal is not None:
            what = f"Its goal was not met yet: {self.goal.text}\n/goal resume goes on with it."
            self.show(views.notice(what))
        self.show_answer()
