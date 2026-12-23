"""The harness screen: one page, one prompt, read-only scans and optional questions."""

import importlib.util
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from time import monotonic
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError
from rich.console import RenderableType
from rich.rule import Rule
from rich.segment import Segment
from rich.table import Table
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.filter import LineFilter
from textual.geometry import Region, Size
from textual.strip import Strip
from textual.theme import Theme
from textual.widget import Widget
from textual.widgets import Input, Markdown, OptionList, Static
from textual.widgets.option_list import Option

from awsherlock import __version__
from awsherlock.agent.citations import check_citations
from awsherlock.agent.command import DESTINATIONS, open_session, tool_activity
from awsherlock.agent.session import AgentError, AgentSession, Scan
from awsherlock.agent.subscription import AGENTS, codex_plan, find_program, open_claude
from awsherlock.aws.profiles import list_profiles
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.html_report import HtmlScope
from awsherlock.investigation_engine import build_investigations
from awsherlock.load.models import LoadError, Measurement, read_measurements
from awsherlock.load.rules import evaluate, security_links
from awsherlock.leads import investigation_leads
from awsherlock.regional import parse_regions
from awsherlock.reporting import render_html, write_report
from awsherlock.scanner import DEFAULT_SERVICES, parse_services
from awsherlock.screen import night, theme, views
from awsherlock.screen.hero import FRAMES_PER_SECOND, STEPS, Frame, changes, frame
from awsherlock.snapshot import SnapshotError
from awsherlock.workflows.links import link_roles
from awsherlock.workflows.models import WorkflowReport
from awsherlock.workflows.reader import WorkflowError
from awsherlock.workflows.rules import scan_repository

_FAILURES = (
    AgentError,
    SessionError,
    SnapshotError,
    WorkflowError,
    LoadError,
    BotoCoreError,
    OSError,
)
_NEEDS_VALUE = {"/open", "/region"}
_REPAIR = "pipx install --force awsherlock"


class Prompt(Input):
    """The input line. The app decides what the arrow keys mean."""

    BINDINGS = [
        Binding("up", "app.move(-1)", show=False),
        Binding("down", "app.move(1)", show=False),
        Binding("tab", "app.complete", show=False),
        Binding("escape", "app.dismiss_menu", show=False),
        Binding("ctrl+c", "app.interrupt", show=False),
    ]


class Hero(Widget):
    """The opening picture. It moves only while somebody can see it."""

    step = 0
    picture: Frame = []

    def on_mount(self) -> None:
        if self.app.animation_level != "none":  # TEXTUAL_ANIMATIONS=none keeps it still.
            self.set_interval(1 / FRAMES_PER_SECOND, self.advance)

    def rows(self) -> int:
        # Keep the first page unscrolled: what the rest of it needs depends on the layout.
        if self.app.size.width - 11 >= views.WIDE:
            return max(7, min(21, self.app.size.height - 19))
        return max(7, min(13, self.app.size.height - 16))

    def get_content_height(self, container: Size, viewport: Size, width: int) -> int:
        return len(frame(width, self.rows()))

    def on_resize(self) -> None:
        self.picture = frame(self.size.width, self.rows(), self.step)
        self.refresh()

    def render_line(self, y: int) -> Strip:
        if y >= len(self.picture):
            return Strip.blank(self.size.width, self.rich_style)
        line = Strip([Segment(letter, style) for letter, style in self.picture[y]])
        line = line.apply_style(self.rich_style).simplify()
        return line.adjust_cell_length(self.size.width, self.rich_style)

    def advance(self) -> None:
        if not (self.app.app_focus and self.region.overlaps(self.app.query_one("#log").region)):
            return
        self.step = (self.step + 1) % STEPS
        before, self.picture = self.picture, frame(self.size.width, self.rows(), self.step)
        if self.size.width >= views.WIDE and len(before) == len(self.picture):
            # A large picture updates every other row in turn, which halves the work.
            for y in range(self.step % 2, len(before), 2):
                self.picture[y] = before[y]
        if len(before) != len(self.picture):
            self.refresh(layout=True)
        elif moved := changes(before, self.picture):
            self.refresh(*(Region(x, y, width, 1) for x, y, width in moved))


class HarnessApp(App[None]):
    CSS = theme.CSS
    TITLE = "AWSherlock"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("pageup", "scroll_log(-1)", show=False),
        Binding("pagedown", "scroll_log(1)", show=False),
        Binding("ctrl+c", "interrupt", show=False),
    ]

    def __init__(self, *, profile: str | None = None) -> None:
        super().__init__()
        self.profile = profile
        self.regions: list[str] = []
        self.session: AgentSession | None = None
        self.scans: list[Scan] = []
        self.items: list[
            views.FindingItem | views.LeadItem | views.WorkflowItem | views.LoadItem
        ] = []
        self.loads: list[Measurement] = []
        self.workflows: WorkflowReport | None = None
        self.workflow_root: Path | None = None
        self.shown = 0
        self.provider: str | None = None
        self.model: str | None = None
        self.snapshot_name: str | None = None
        self.agent: Any = None
        self.busy: Static | None = None
        self.history: list[str] = []
        self.position = 0
        self._interrupted = -10.0
        self.night = night.remembered()
        self._night = night.Night()
        self.commands: dict[str, Callable[[str], None]] = {
            "/scan": self.command_scan,
            "/findings": self.command_findings,
            "/more": self.command_more,
            "/leads": self.command_leads,
            "/coverage": self.command_coverage,
            "/cicd": self.command_cicd,
            "/load": self.command_load,
            "/report": self.command_report,
            "/open": self.command_open,
            "/profile": self.command_profile,
            "/region": self.command_region,
            "/model": self.command_model,
            "/claude": self.command_claude,
            "/theme": self.command_theme,
            "/clear": self.command_clear,
            "/help": lambda value: self.show(views.help_view()),
            "/exit": lambda value: self.exit(),
            "/quit": lambda value: self.exit(),
        }

    # Layout

    def get_line_filters(self) -> Sequence[LineFilter]:
        filters = super().get_line_filters()
        return [*filters, self._night] if self.night else filters

    def compose(self) -> ComposeResult:
        wordmark = Text.assemble(
            ("aws", f"bold {theme.ORANGE}"), ("herlock", f"bold {theme.PURPLE}")
        )
        with Vertical(id="page"):
            with Horizontal(id="head"):
                yield Static(wordmark, id="wordmark")
                yield Static(__version__, id="edition", markup=False)
            yield Static(Rule(characters="━", style=theme.INK), id="rule")
            log = VerticalScroll(id="log")
            log.can_focus = False
            yield log
            yield OptionList(id="menu")
            with Horizontal(id="entry"):
                yield Static("›", id="mark")
                yield Prompt(placeholder="Ask a question, or type / for commands", id="prompt")
            with Horizontal(id="status"):
                yield Static(id="scope", markup=False)
                yield Static(id="totals", markup=False)

    def on_mount(self) -> None:
        self.register_theme(
            Theme(
                name="paper",
                primary=theme.PURPLE,
                secondary=theme.INK,
                accent=theme.PURPLE,
                foreground=theme.INK,
                background=theme.PAPER,
                surface=theme.PAPER,
                panel=theme.RAISED,
                dark=False,
            )
        )
        self.theme = "paper"
        self.query_one("#menu").can_focus = False
        self.use_scope(self.profile, None)
        self.welcome()
        self.query_one(Prompt).focus()

    def welcome(self) -> None:
        intro = Static(id="intro")
        intro.update(self.introduction())
        self.query_one("#log").mount(Vertical(Hero(id="hero"), intro, id="welcome"))

    def introduction(self) -> RenderableType:
        pitch = Text("Find AWS misconfigurations\nbefore they become incidents.\n\n")
        pitch.stylize(f"bold {theme.INK}")
        pitch.append("/scan", f"bold {theme.PURPLE}")
        pitch.append(" to begin. It only reads.", theme.MUTED)
        scope = views.facts(
            [
                ("Profile", self.profile or "default"),
                ("Region", ", ".join(self.regions) or "not set, use /region"),
                ("Model", self.model_name()),
            ]
        )
        narrow = Table.grid(expand=True, padding=(0, 4, 0, 1))
        narrow.add_column(no_wrap=True)
        narrow.add_column(ratio=1)
        narrow.add_row(pitch, scope)
        wide = Table.grid(expand=True, padding=(0, 4, 0, 1))
        for _ in range(3):
            wide.add_column(ratio=1)
        wide.add_row(pitch, scope, views.first_steps())
        return views.Wide(narrow, wide)

    def model_name(self) -> str:
        if self.provider is None:
            return "none, commands work without one"
        return f"{self.model or 'default model'}, {DESTINATIONS[self.provider]}"

    def show(self, body: RenderableType | Widget) -> Widget:
        widget = body if isinstance(body, Widget) else Static(views.indented(body))
        self.query_one("#log").mount(widget)
        self.refresh_status()
        return widget

    def problem(self, text: str) -> None:
        self.show(views.notice(text, problem=True))

    def refresh_status(self) -> None:
        if self.snapshot_name is not None:
            region = self.scans[0].snapshot.metadata.region or "global" if self.scans else ""
            scope = [f"snapshot {self.snapshot_name}", region]
        else:
            scope = [self.profile or "default profile", ", ".join(self.regions) or "no region"]
        if self.scans:
            scope.append(self.scans[0].snapshot.metadata.account_id)
        totals = "no scan yet"
        if self.scans:
            leads = sum(len(self.leads(scan)) for scan in self.scans)
            findings = len(views.ordered_findings(self.scans))
            totals = f"{views.count(findings, 'finding')}   {views.count(leads, 'lead')}"
        self.query_one("#scope", Static).update(views.safe("   ".join(scope)))
        self.query_one("#totals", Static).update(totals)

    # Input

    @on(Input.Changed, "#prompt")
    def filter_menu(self, event: Input.Changed) -> None:
        menu = self.query_one("#menu", OptionList)
        menu.clear_options()
        value = event.value
        matches = (
            [entry for entry in views.COMMANDS if entry[0].startswith(value.lower())]
            if value.startswith("/") and " " not in value
            else []
        )
        for name, description in matches:
            menu.add_option(Option(self.menu_label(name, description), id=name))
        menu.set_class(bool(matches), "open")
        if matches:
            menu.highlighted = 0

    @staticmethod
    def menu_label(name: str, description: str, *, chosen: bool = False) -> Text:
        color = theme.ON_DARK if chosen else theme.PURPLE
        return Text.assemble((f"{name:<12}", f"bold {color}"), description)

    @on(OptionList.OptionHighlighted, "#menu")
    def color_menu(self, event: OptionList.OptionHighlighted) -> None:
        """Purple names would vanish on the purple bar, so the chosen one turns light."""
        descriptions = dict(views.COMMANDS)
        for option in event.option_list.options:
            label = self.menu_label(
                option.id, descriptions[option.id], chosen=option.id == event.option_id
            )
            event.option_list.replace_option_prompt(option.id, label)

    def highlighted_command(self) -> str | None:
        menu = self.query_one("#menu", OptionList)
        if not menu.has_class("open") or menu.highlighted is None:
            return None
        return menu.get_option_at_index(menu.highlighted).id

    def action_move(self, step: int) -> None:
        menu = self.query_one("#menu", OptionList)
        if menu.has_class("open"):
            menu.highlighted = ((menu.highlighted or 0) + step) % menu.option_count
        elif self.history:
            self.position = max(0, min(len(self.history), self.position + step))
            old = self.history[self.position] if self.position < len(self.history) else ""
            with self.query_one(Prompt).prevent(Input.Changed):  # Keep the menu closed.
                self.set_prompt(old)

    def set_prompt(self, value: str) -> None:
        prompt = self.query_one(Prompt)
        prompt.value = value
        prompt.cursor_position = len(value)

    def action_complete(self) -> None:
        command = self.highlighted_command()
        if command:
            self.set_prompt(f"{command} ")

    def action_dismiss_menu(self) -> None:
        self.query_one("#menu").remove_class("open")

    def action_scroll_log(self, direction: int) -> None:
        log = self.query_one("#log")
        log.scroll_relative(y=direction * max(1, log.size.height - 2), animate=False)

    def on_unmount(self) -> None:
        close = getattr(self.agent, "close", None)
        if close is not None:
            close()

    def action_interrupt(self) -> None:
        """Copy a selection, else clear the line, else leave on the second press."""
        selected = self.screen.get_selected_text()
        if selected:
            self.copy_to_clipboard(selected)
            self.screen.clear_selection()
        elif self.query_one(Prompt).value:
            self.set_prompt("")
        elif monotonic() - self._interrupted < 2:
            self.exit()
        else:
            self._interrupted = monotonic()
            self.query_one("#totals", Static).update("Press Ctrl+C again to leave")
            self.set_timer(2, self.refresh_status)

    @on(OptionList.OptionSelected, "#menu")
    def choose(self, event: OptionList.OptionSelected) -> None:
        self.submit(event.option_id or "")

    @on(Input.Submitted, "#prompt")
    def enter(self, event: Input.Submitted) -> None:
        self.submit(self.highlighted_command() or event.value)

    def submit(self, line: str) -> None:
        line = line.strip()
        self.action_dismiss_menu()
        if line in _NEEDS_VALUE and self.query_one(Prompt).value.strip() != line:
            self.set_prompt(f"{line} ")
            return
        self.set_prompt("")
        if not line:
            return
        self.history.append(line)
        self.position = len(self.history)
        if line.lower() in {"/exit", "/quit", "exit", "quit"}:
            self.exit()
            return
        asked = Text.assemble(("›  ", f"bold {theme.PURPLE}"), terminal_text(line))
        widget = self.show(Static(asked, classes="asked"))
        if self.busy is not None:
            self.problem("Still working. Wait for the current step to finish.")
        else:
            self.dispatch_line(line)
        self.call_after_refresh(
            self.query_one("#log").scroll_to_widget, widget, top=True, animate=False
        )

    def dispatch_line(self, line: str) -> None:
        if line.isdecimal():
            self.open_item(int(line))
        elif line.startswith("/"):
            name, _, value = line.partition(" ")
            command = self.commands.get(name.lower())
            if command is None:
                self.problem(f"Unknown command {name}. Type /help to see every command.")
            else:
                try:
                    command(value.strip())
                except Exception as error:  # One bad command must not close the page.
                    self.problem(self.explain(error))
        else:
            self.ask(line)

    @staticmethod
    def explain(error: Exception) -> str:
        if isinstance(error, FileExistsError):
            return "That file already exists. Choose another name."
        if isinstance(error, BotoCoreError):
            return "Could not read that AWS profile. Type /profile to see the available ones."
        if isinstance(error, OSError):
            return "Could not read or write that file."
        if isinstance(error, _FAILURES):
            return str(error)
        return f"Unexpected failure ({type(error).__name__})."

    # Background work

    def work_on(self, text: str, job: Callable[[], Any], done: Callable[[Any], None]) -> None:
        """Run a slow job in a thread; only the app thread touches the page."""
        busy = Static(views.indented(Text(text, style=theme.MUTED)))
        self.busy = busy
        self.show(busy)

        def finish(result: Any, failure: Exception | None) -> None:
            self.busy = None
            busy.remove()
            if failure is None:
                done(result)
            else:
                self.problem(self.explain(failure))

        def run() -> None:
            result, failure = None, None
            try:
                result = job()
            except Exception as error:
                failure = error
            if self.is_running:
                self.call_from_thread(finish, result, failure)

        self.run_worker(run, thread=True, exit_on_error=False)

    def step(self, text: str) -> None:
        """Update the activity line from the worker thread."""

        def update() -> None:
            if self.busy is not None:
                self.busy.update(views.indented(Text(terminal_text(text), style=theme.MUTED)))

        if self.is_running:
            self.call_from_thread(update)

    # Scope

    def use_scope(self, profile: str | None, regions: list[str] | None) -> None:
        """Start a new session. Nothing contacts AWS until the first scan."""
        if regions is None:
            try:
                configured = boto3.Session(profile_name=profile).region_name
            except BotoCoreError:
                if profile != self.profile:
                    raise
                configured = None
            regions = [configured] if configured else []
        self.profile, self.regions, self.snapshot_name = profile, regions, None
        self.set_session(
            open_session(profile=profile, regions=regions, snapshot_path=None, expect_account=None)
            if regions
            else None
        )

    def set_session(self, session: AgentSession | None) -> None:
        self.session, self.agent = session, None
        self.scans, self.items, self.shown = [], [], 0
        if session is not None:
            session.progress = lambda stage, completed, total: self.step(
                f"{stage}   {completed} of {total}"
            )
            self.scans = list(session.scans.values())
            session.workflow_root = self.workflow_root
        self.refresh_status()

    def need_scans(self) -> bool:
        if self.scans:
            return True
        self.problem("Nothing scanned yet. Type /scan, or /open a saved snapshot.")
        return False

    @staticmethod
    def leads(scan: Scan) -> list[dict]:
        return investigation_leads(scan.snapshot, report=scan.report)["leads"]

    # Commands

    def command_scan(self, value: str) -> None:
        if self.session is None:
            self.problem("No region is set. Type /region eu-west-1, or another region.")
            return
        if not self.session.can_scan:
            self.problem("A saved snapshot is open. Type /profile to return to AWS.")
            return
        try:
            services = parse_services(value) if value else list(DEFAULT_SERVICES)
        except ValueError:
            self.problem("Unknown service. Example: /scan iam,lambda,s3")
            return
        session = self.session
        session.begin_question()

        def done(scans: list[Scan]) -> None:
            self.scans = scans
            self.show_findings(None)
            if any(scan.report.incomplete for scan in scans):
                self.show(
                    Text("Some checks could not finish. /coverage explains why.", style=theme.MUTED)
                )

        self.work_on(
            f"Scanning {', '.join(services)}",
            lambda: session.run_scan(services, refresh=True),
            done,
        )

    def show_findings(self, word: str | None) -> None:
        self.items, self.shown = views.ordered_findings(self.scans, word), views.PAGE
        title = f"Findings, {word}" if word else "Findings"
        self.show(views.findings_view(self.items, title))

    def command_findings(self, value: str) -> None:
        if self.need_scans():
            self.show_findings(value.lower() or None)

    def command_more(self, value: str) -> None:
        if not self.items or isinstance(self.items[0], views.LeadItem):
            self.problem("There is no longer list to continue. Type /findings.")
        elif self.shown >= len(self.items):
            self.problem("That was the end of the list.")
        else:
            if isinstance(self.items[0], views.LoadItem):
                body = views.load_view(self.loads, self.items, start=self.shown)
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
        if isinstance(item, views.FindingItem):
            self.show(views.finding_view(item))
            return
        if isinstance(item, views.WorkflowItem):
            self.show(views.workflow_view(item))
            return
        if isinstance(item, views.LoadItem):
            self.show(views.load_finding_view(item))
            return
        result = build_investigations(item.scan.snapshot, report=item.scan.report)
        lead_id = item.lead["lead_id"]
        match = next(entry for entry in result.investigations if entry.lead_id == lead_id)
        self.show(views.lead_view(item, match.to_dict()))

    def command_coverage(self, value: str) -> None:
        if self.need_scans():
            self.show(views.coverage_view(self.scans))

    def command_cicd(self, value: str) -> None:
        """Read workflow files only. AWS roles come from scans already on the page."""
        folder = Path(value.strip("\"'") or ".").expanduser()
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
        """Measure AWS, or read a file saved by awsherlock load --save."""
        session = self.session
        if value:
            measurements = read_measurements(Path(value.strip("\"'")).expanduser())
            if session is not None:
                session.loads = {entry.region: entry for entry in measurements}
                self.agent = None  # The model may read the file now.
            self.show_load(measurements)
            return
        if session is None:
            self.problem("No region is set. Type /region eu-west-1, or another region.")
            return
        if not session.can_scan:
            self.problem(
                "A saved snapshot is open. Add a saved load file, or type /profile to return to AWS."
            )
            return
        session.begin_question()
        self.work_on("Measuring load", lambda: session.measure_load(refresh=True), self.show_load)

    def show_load(self, measurements: list[Measurement]) -> None:
        self.loads = measurements
        self.items = [
            views.LoadItem(finding, tuple(security_links(finding, self.scans)))
            for entry in measurements
            for finding in evaluate(entry)
        ]
        self.shown = views.PAGE
        self.show(views.load_view(measurements, self.items))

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
        self.show_findings(None)

    def command_profile(self, value: str) -> None:
        if value:
            self.use_scope(value, None)
            self.show(views.notice(f"Using profile {value}. Type /scan to begin."))
            return
        rows = [(entry.name, entry.region or "no region") for entry in list_profiles()]
        body = views.facts(rows) if rows else Text("No profiles found.", style=theme.MUTED)
        hint = Text("\nType /profile and a name to switch.", style=theme.MUTED)
        self.show(views.section("Profiles", body, hint))

    def command_region(self, value: str) -> None:
        if not value:
            self.problem("Name one or more regions, for example /region eu-west-1,us-east-1")
            return
        self.use_scope(self.profile, parse_regions(value.replace(" ", "")))
        self.show(views.notice(f"Using {', '.join(self.regions)}. Type /scan to begin."))

    def command_model(self, value: str) -> None:
        provider, _, model = value.partition(" ")
        provider = provider.lower()
        if provider == "claude":
            self.command_claude("")
            return
        if provider not in {*DESTINATIONS, "none"}:
            self.show(views.models_view(self.model_name()))
            return
        if provider != "none" and not self.has_package(
            "mcp" if provider in AGENTS else "anthropic"
        ):
            return
        plan = "Your provider bills each one."
        if provider == "codex":
            plan = f"They use your {codex_plan()}."
        elif provider == "kiro":
            find_program("kiro-cli")
            plan = "They use your Kiro plan. This connection has not been tested with Kiro yet."
        self.agent = None
        self.provider = None if provider == "none" else provider
        self.model = model.strip() or None
        if self.provider is None:
            self.show(views.notice("No model. Every command still works."))
            return
        self.show(
            views.notice(
                f"Questions go to {self.model_name()}. {plan}\n"
                "Findings, account IDs, ARNs and resource names are sent with them. "
                "Secret values are never collected."
            )
        )

    def has_package(self, name: str) -> bool:
        if importlib.util.find_spec(name) is not None:
            return True
        self.problem(f"The {name} package is missing. Repair the installation with:\n{_REPAIR}")
        return False

    def command_claude(self, value: str) -> None:
        """Give the terminal to Claude Code and return when the user closes it."""
        if not self.has_package("mcp"):
            return
        session = self.session
        if session is None:
            self.problem("No region is set. Type /region eu-west-1, or another region.")
            return
        find_program("claude")
        with self.suspend():
            print("Opening Claude Code with AWSherlock's read-only tools. Close it to return.\n")
            open_claude(session)
        if len(session.scans) > len(self.scans) or not self.scans:
            self.scans = list(session.scans.values())
        self.show(
            views.notice(
                "Back from Claude Code. New scans are here. Its answers were not checked by "
                "AWSherlock."
            )
        )

    def command_theme(self, value: str) -> None:
        choice = value.lower() or ("light" if self.night else "dark")
        if choice not in {"dark", "light"}:
            self.problem("Type /theme dark or /theme light.")
            return
        self.night = choice == "dark"
        kept = night.remember(self.night)
        for widget in self.screen.walk_children(with_self=True):
            widget.refresh()
        ending = "It stays for next time." if kept else "It could not be saved for next time."
        self.show(views.notice(f"{choice.capitalize()} theme. {ending}"))

    def command_clear(self, value: str) -> None:
        for block in list(self.query_one("#log").children):
            if block.id != "welcome":
                block.remove()
        self.query_one("#intro", Static).update(self.introduction())

    # Questions

    def ask(self, question: str) -> None:
        if self.provider is None:
            self.show(
                views.section(
                    "No model chosen",
                    Text(
                        "Questions need a model. Your ChatGPT, Kiro or Claude plan can answer.",
                        style=theme.INK,
                    ),
                    Text(
                        "\n/model codex uses ChatGPT, /model kiro uses Kiro and /claude opens "
                        "Claude Code. Or keep working for free with /scan, /findings and /leads.",
                        style=theme.MUTED,
                    ),
                )
            )
            return
        session = self.session
        if session is None:
            self.problem("No region is set. Type /region eu-west-1, or another region.")
            return

        def job() -> Any:
            if self.agent is None:
                self.agent = self.create_agent(session)
            return self.agent.ask(question)

        def done(answer: Any) -> None:
            if answer.text:
                safe = terminal_text(answer.text, multiline=True)
                self.show(Markdown(safe, open_links=False))
                checks = views.checks_view(check_citations(answer.text, session), session.gaps())
                if checks is not None:
                    self.show(checks)
            if answer.stopped is not None:
                self.problem(answer.stopped)
            self.show(Text(answer.usage, style=theme.MUTED))
            self.scans = self.scans or list(session.scans.values())
            self.refresh_status()

        self.work_on("Thinking", job, done)

    def create_agent(self, session: AgentSession) -> Any:
        def show_tool(name: str, arguments: dict) -> None:
            self.step(tool_activity(name, arguments))

        if self.provider in AGENTS:
            return AGENTS[self.provider](session, model=self.model, on_tool=show_tool)
        from awsherlock.agent import loop

        region = None
        if self.provider == "bedrock":
            region = (self.regions or [boto3.Session(profile_name=self.profile).region_name])[0]
            if not region:
                raise AgentError("Amazon Bedrock needs a region. Type /region eu-west-1.")
        client = loop.create_client(profile=self.profile, region=region)
        return loop.AgentLoop(
            session,
            client,
            model=self.model or loop.default_model(region),
            on_tool=show_tool,
        )


def run_screen(profile: str | None = None) -> None:
    HarnessApp(profile=profile).run()
