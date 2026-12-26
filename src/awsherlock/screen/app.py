"""The harness screen: one page, one prompt, read-only scans and optional questions."""

import importlib.util
import shutil
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path
from threading import Event, Thread
from time import monotonic, time
from typing import Any

from botocore.exceptions import BotoCoreError
from rich.console import COLOR_SYSTEMS, RenderableType
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Paste, Resize
from textual.filter import LineFilter
from textual.color import Color
from textual.geometry import Region, Size
from textual.strip import Strip
from textual.theme import Theme
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from awsherlock import __version__, accepted, demo, updates
from awsherlock.agent.citations import check_citations
from awsherlock.agent.command import DESTINATIONS, open_session, tool_activity
from awsherlock.agent import goal as goals
from awsherlock.agent.goal import Goal
from awsherlock.agent.plans import MODEL_ID, Plan, find_plans
from awsherlock.agent.session import (
    AgentError,
    AgentSession,
    Scan,
    SignInError,
    coverage_rows,
)
from awsherlock.agent.subscription import (
    AGENTS,
    ClaudeCode,
    codex_plan,
    find_program,
    open_claude,
)
from awsherlock.aws.profiles import list_profiles
from awsherlock.aws.sdk import boto3
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.diff import compare_snapshots
from awsherlock.compliance import SERVICES, benchmark
from awsherlock.escalation import escalation_paths
from awsherlock.fixes import document, fix_for
from awsherlock.html_report import HtmlScope
from awsherlock.investigation import (
    InvestigationError,
    build_evidence_pack,
    render_evidence_html,
    render_evidence_json,
)
from awsherlock.investigation_engine import build_investigations
from awsherlock.load.models import LoadError, Measurement, read_measurements
from awsherlock.load.rules import evaluate, security_links
from awsherlock.leads import investigation_leads
from awsherlock.regional import parse_regions
from awsherlock.reporting import render_html, write_report
from awsherlock.scanner import DEFAULT_SERVICES, parse_services
from awsherlock.screen import cards, complete, night, recall, sessions, theme, timeline, views
from awsherlock.screen.cards import Rim
from awsherlock.screen.commands import COMMANDS
from awsherlock.screen.first import first_step, sentence
from awsherlock.screen.backdrop import HOME, QUIET, WORKING, Backdrop, HarnessScreen, Raw
from awsherlock.snapshot import SnapshotError, read_snapshot, write_snapshot
from awsherlock.suppressions import MOST_TEXT, SuppressionError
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
    SuppressionError,
    BotoCoreError,
    OSError,
)
_NEEDS_VALUE = {"/open", "/region", "/resume"}
_WRITING = "writing the answer"
_DRAFT_EVERY = 0.08  # Seconds; faster than this only costs time.
_AT_ONCE = {"/help", "/theme"}  # They change nothing a running step works with.
_NO_GOAL = {"clear", "stop", "off", "reset", "none", "cancel"}  # As in other harnesses.
_GOAL_AT_ONCE = {"/goal", "/goal pause", *(f"/goal {word}" for word in _NO_GOAL)}
_LONG = 10  # Seconds after which the terminal rings if somebody looked away.
FRAMES_PER_SECOND = 24
UPDATE = "update"  # Returned when the person leaves in order to update.
_REPAIR = "pipx install --force awsherlock"


def written(text: str) -> Any:
    """The text of a model. What draws it is loaded with the first answer."""
    from textual.widgets import Markdown

    return Markdown(text, open_links=False)


class Log(VerticalScroll):
    """The page. Only after its own resize is known how much of it fits."""

    def on_resize(self) -> None:
        self.app.follow()


class Prompt(Input):
    """The input line. The app decides what the arrow keys mean."""

    BINDINGS = [
        Binding("up", "app.move(-1)", show=False),
        Binding("down", "app.move(1)", show=False),
        Binding("tab", "app.complete", show=False),
        Binding("escape", "app.escape", show=False),
        Binding("ctrl+c", "app.interrupt", show=False),
    ]

    def _on_paste(self, event: Paste) -> None:
        """Several lines become one. Textual would drop all but the first without a word."""
        event.prevent_default()
        event.stop()
        text = " ".join(line.strip() for line in event.text.splitlines() if line.strip())
        self.replace(text, *self.selection)


class Activity(Static):
    """What the harness is doing right now, with the steps behind it and the time it took."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.work, _, self.now = text.partition(" ")
        self.steps: list[str] = []
        self.progress: tuple[int, int] | None = None
        self.queue: list[str] = []  # Lines typed meanwhile.
        self.goal: Goal | None = None  # The one that this round is for.
        self.stopping = False
        self.began = monotonic()
        self.turn = 0

    def on_mount(self) -> None:
        self.draw()
        moving = self.app.animation_level != "none"
        self.set_interval(0.1 if moving else 1, self.advance)

    @property
    def seconds(self) -> float:
        return monotonic() - self.began

    def advance(self) -> None:
        self.turn += 1
        self.draw()

    def step(self, text: str, progress: tuple[int, int] | None) -> None:
        if progress is None and text != self.now:
            self.steps += [self.now] if self.now not in ("", _WRITING) else []
        self.now, self.progress = text, progress
        self.draw()

    def draw(self) -> None:
        self.update(views.indented(views.activity(self)))


_ANSWERERS = {**DESTINATIONS, "claude": "Claude Code"}


def remembered_model() -> tuple[str | None, str | None]:
    """Who answered last time. Anything else in the file means nobody."""
    match night.setting("model"):
        case [str(provider), None] if provider in _ANSWERERS:
            return provider, None
        case [str(provider), str(model)] if provider in _ANSWERERS and MODEL_ID.fullmatch(model):
            return provider, model
    return None, None


class HarnessApp(App[str]):
    CSS = theme.CSS
    TITLE = "AWSherlock"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("pageup", "scroll_log(-1)", show=False),
        Binding("pagedown", "scroll_log(1)", show=False),
        Binding("ctrl+c", "interrupt", show=False),
    ]

    def __init__(self, *, profile: str | None = None, start: str | None = None) -> None:
        """`start` is "resume" to choose an earlier session, or "continue" for the last one."""
        super().__init__()
        self.profile = profile
        self.regions: list[str] = []
        self.session: AgentSession | None = None
        self.scans: list[Scan] = []
        self.items: list[
            views.FindingItem
            | views.AcceptedItem
            | views.HistoryItem
            | views.LeadItem
            | views.WorkflowItem
            | views.LoadItem
            | views.PathItem
            | views.PlanItem
        ] = []
        self.previous: list[Scan] = []  # The scans before the ones on the page.
        self.opened: views.FindingItem | None = None
        self.opened_lead: views.LeadItem | None = None
        self.commands_to_copy = ""
        self.loads: list[Measurement] = []
        self.workflows: WorkflowReport | None = None
        self.workflow_root: Path | None = None
        self.shown = 0
        self.provider, self.model = remembered_model()
        self.snapshot_name: str | None = None
        self.agent: Any = None
        self._following = 0.0  # Until when the page follows the content.
        self._placed: float | None = None  # Where it put the page. Elsewhere, a person did.
        self._more, self._telling = False, None  # Whether the page goes on below.
        self._shown_parts: dict[str, object] = {}  # What the parts around the log say now.
        self._known: tuple[tuple[Scan, ...], list[views.FindingItem], int, int] = ((), [], 0, 0)
        self.asked: Widget | None = None  # The last line somebody typed.
        self.waiting: str | None = None  # A question asked before anybody could answer.
        self.goal: Goal | None = None
        self.after_region: Callable[[], None] | None = None  # What waits for a region.
        # What a yes and a no do, while the page waits for one of them.
        self.agreeing: tuple[Callable[[], None], Callable[[], None]] | None = None
        self.start = start
        self.record = sessions.Session()  # This session, as it is kept if somebody said yes.
        self.kept = False  # Whether it was written.
        self.asked_to_keep = False
        self.writing: Any = None  # The answer while it is being written.
        self._drafted, self._drafted_at = "", 0.0
        self.busy: Activity | None = None
        self.backdrop = Backdrop()
        self._drawn = monotonic()
        self._rest = self._late = 0.0
        self._row = 0
        self._fitted: tuple[Size, Region] | None = None
        self._loaded: Event | None = None
        self._region: str | None = None
        self.history: list[str] = recall.lines()
        self.position = len(self.history)
        self.draft = ""  # What was typed before looking at older lines.
        self.entries: dict[str, complete.Entry] = {}  # What the menu offers now.
        self._interrupted = -10.0
        self.night = night.remembered()
        self._night = night.Night()
        self.commands: dict[str, Callable[[str], None]] = {
            "/demo": self.command_demo,
            "/scan": self.command_scan,
            "/findings": self.command_findings,
            "/more": self.command_more,
            "/leads": self.command_leads,
            "/evidence": self.command_evidence,
            "/coverage": self.command_coverage,
            "/paths": self.command_paths,
            "/cis": self.command_cis,
            "/fix": self.command_fix,
            "/copy": self.command_copy,
            "/accept": self.command_accept,
            "/diff": self.command_diff,
            "/history": self.command_history,
            "/save": self.command_save,
            "/cicd": self.command_cicd,
            "/load": self.command_load,
            "/report": self.command_report,
            "/open": self.command_open,
            "/last": self.command_last,
            "/resume": self.command_resume,
            "/new": self.command_new,
            "/keep": self.command_keep,
            "/goal": self.command_goal,
            "/profile": self.command_profile,
            "/region": self.command_region,
            "/model": self.command_model,
            "/claude": self.command_claude,
            "/theme": self.command_theme,
            "/clear": self.command_clear,
            "/update": self.command_update,
            "/help": self.command_help,
            "/exit": lambda value: self.exit(),
            "/quit": lambda value: self.exit(),
        }

    # Layout

    def get_default_screen(self) -> HarnessScreen:
        return HarnessScreen(self.paint)

    def paint(self, y: int, line: dict[int, Strip | None], span: tuple[int, int]) -> None:
        paper = theme.NIGHT[theme.PAPER] if self.night else theme.PAPER
        self.backdrop.night, self.backdrop.colorless = self.night, self.no_color
        self.backdrop.paint(y, line, Color.parse(paper).rgb, span)

    def get_line_filters(self) -> Sequence[LineFilter]:
        filters = super().get_line_filters()
        return [*filters, self._night] if self.night else filters

    def compose(self) -> ComposeResult:
        with Horizontal(id="page", classes="home"):
            with Vertical(id="main"):
                yield Static(classes="space")
                yield Static(id="hero")  # The words are drawn here, by the backdrop.
                log = Log(id="log")
                log.can_focus = False
                yield log
                with Vertical(id="dock"):
                    with Vertical(id="menu-box"):  # Floats just above the prompt.
                        yield Rim("top", classes="line")
                        with Horizontal(id="menu-body"):
                            yield Rim("left", classes="rim")
                            yield OptionList(id="menu")
                            yield Rim("right", classes="rim")
                        yield Rim("bottom", classes="line")
                    with Vertical(id="entry"):
                        yield Rim("top", classes="line")
                        with Horizontal(id="card"):
                            yield Rim("left", classes="rim")
                            with Vertical(id="field"):
                                yield Prompt(
                                    placeholder="Ask a question, or type / for commands",
                                    id="prompt",
                                )
                                yield Static(id="scope", markup=False)
                            yield Rim("right", classes="rim")
                        yield Rim("bottom", classes="line")
                    with Horizontal(id="hints"):
                        yield Static(id="keys", markup=False)
                        yield Static(id="totals", markup=False)
                yield Static(classes="space")
                yield Static(views.edition(__version__, None), id="edition", markup=False)
            side = VerticalScroll(Static(id="facts"), id="side")
            side.can_focus = False
            yield side

    @property
    def at_home(self) -> bool:
        return self.query_one("#page").has_class("home")

    @property
    def open(self) -> bool:
        """Timers may fire once more while the page is being built or taken down."""
        return self.is_running and bool(self.query("#page"))

    def on_resize(self, event: Resize) -> None:
        if not self.open:
            return
        width, height = event.size  # self.size still has the old one here.
        self.query_one("#page").set_class(width >= views.WIDE, "wide")
        self.query_one("#hero").styles.height = max(7, min(14, height - 14))
        if monotonic() < self._following or self.query_one("#log").scroll_y == self._placed:
            self.show_answer()  # Or a smaller window would hide it below.
        self.call_after_refresh(self.refresh_status)
        self.call_after_refresh(self.fit_backdrop)
        for delay in (0.3, 1.2):  # Some terminals drop what was drawn while they change size.
            self.set_timer(delay, self.redraw_all)

    def on_app_focus(self) -> None:
        self.redraw_all()

    def redraw_all(self) -> None:
        if self.open:
            self.fit_backdrop()
            self.look_below()
            self.screen.refresh()

    def fit_backdrop(self) -> None:
        """Follow the page to a new size. In a conversation the center stays where it was."""
        if not self.open:
            return
        size, space = self.size, self.query_one("#hero").region
        if not space.area:  # Not on the page now.
            if self._fitted is not None and self._fitted[0] == size:
                return
            rows = max(7, min(14, size.height - 14))
            space = Region(0, max(0, (size.height - rows - 9) // 2), size.width, rows)
        if self._fitted == (size, space):
            return
        self._fitted = size, space
        self.backdrop.fit(size.width, size.height, space)
        # A very narrow terminal gets the plain name.
        self.query_one("#hero", Static).update("" if self.backdrop.mark else views.name())
        self.set_mood()
        self.screen.refresh()

    def drift(self) -> None:
        """Draw the next moment of the flow. It pauses while another window is in front."""
        now = monotonic()
        waited, self._drawn = now - self._drawn, now
        if not self.open or not self.app_focus or self._batch_count:
            return
        if self._rest > 0:  # A slow computer gets fewer frames, not a slower flow.
            self._rest -= waited
            self._late += waited
            return
        self.fit_backdrop()  # The page may have settled into its new size only now.
        self.backdrop.advance(min(0.2, waited + self._late))
        self._late = 0.0
        # Only changed dots are sent below, so one full row in turn repairs whatever got lost.
        self._row = (self._row + 1) % max(1, self.size.height)
        self.screen.refresh(Region(0, self._row, self.size.width, 1))
        if not self.is_headless:
            codes = self.backdrop.update(COLOR_SYSTEMS[self.console.color_system or "standard"])
            if codes:
                x, y = self.cursor_position
                self._display(self.screen, Raw(f"{codes}\x1b[{y + 1};{x + 1}H"))
        # One heavy frame, such as the first, must not hold the motion for long.
        self._rest = min(0.15, 4 * (monotonic() - now) - 1 / FRAMES_PER_SECOND)

    def set_mood(self) -> None:
        """Bright at home, lively while something runs, faint and slow while somebody reads."""
        mood = HOME if self.at_home else QUIET if self.busy is None else WORKING
        self.backdrop.mood = mood
        if self.animation_level == "none":  # TEXTUAL_ANIMATIONS=none keeps everything still.
            self.backdrop.settle()
            self.screen.refresh()

    def leave_home(self) -> None:
        """The words crumble away and the particles fade behind the answer."""
        if self.at_home:
            self.query_one("#page").remove_class("home")
            self.set_mood()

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
        log = self.query_one("#log")
        self.watch(log, "virtual_size", self.follow, init=False)
        self.watch(log, "scroll_y", self.tell_more_soon, init=False)
        self.refresh_status()
        if self.is_headless:
            self.use_scope(self.profile, None)
        else:  # Reading the region loads the AWS SDK; the page is there before that.
            self._loaded = Event()
            Thread(target=self.load_scope, daemon=True).start()
        self.query_one(Prompt).focus()
        if self.animation_level != "none":
            self.set_interval(1 / FRAMES_PER_SECOND, self.drift)
        if self.start == "demo":
            self.call_after_refresh(self.begin_with_demo)
        elif self.start is not None:
            self.call_after_refresh(self.command_resume, "1" if self.start == "continue" else "")
        if not self.is_headless:
            # A daemon thread, so a slow network never holds the program when it closes.
            Thread(target=self.look_for_update, daemon=True).start()

    def begin_with_demo(self) -> None:
        self.finish_scope()  # Or it would come later and close the demo.
        self.run_line("/demo")

    def look_for_update(self) -> None:
        newer = updates.available()
        if newer is not None and self.is_running:
            with suppress(RuntimeError):  # The page closed in the meantime.
                self.call_from_thread(self.tell_about_update, newer)

    def tell_about_update(self, newer: str) -> None:
        self.query_one("#edition", Static).update(views.edition(__version__, newer))

    def model_name(self) -> str:
        if self.provider is None:
            return "none, commands work without one"
        return f"{self.model or 'default model'}, {_ANSWERERS[self.provider]}"

    def show(self, body: RenderableType | Widget, before: Widget | None = None) -> Widget:
        widget = body if isinstance(body, Widget) else Static(views.indented(body))
        self.leave_home()
        self.query_one("#log").mount(widget, before=before)
        self.refresh_status()
        return widget

    def problem(self, text: str) -> None:
        self.show(views.notice(text, problem=True))

    def put(self, part: str, says: object, draw: Callable[[], RenderableType]) -> None:
        """Draw a part around the log only if it says something new. Otherwise it would flicker."""
        if self._shown_parts.get(part) != says:
            self._shown_parts[part] = says
            self.query_one(part, Static).update(draw())

    def known(self) -> tuple[list[views.FindingItem], int, int]:
        """Findings, leads and accepted findings, worked out once for each set of scans."""
        scans, items, leads, lived_with = self._known
        if len(scans) != len(self.scans) or any(a is not b for a, b in zip(scans, self.scans)):
            items = views.ordered_findings(self.scans)
            leads = sum(len(self.leads(scan)) for scan in self.scans)
            lived_with = len(views.ordered_findings(self.scans, accepted=True))
            self._known = tuple(self.scans), items, leads, lived_with
        return items, leads, lived_with

    def refresh_status(self) -> None:
        if self.snapshot_name is not None:
            region = self.scans[0].snapshot.metadata.region or "global" if self.scans else ""
            scope = [self.snapshot_name, region]
        else:
            missing = "no region" if self._loaded is None else "…"
            scope = [self.profile or "default profile", ", ".join(self.regions) or missing]
        if self.scans:
            scope.append(self.scans[0].snapshot.metadata.account_id)
        scope = [views.safe(part) for part in scope if part]
        model = "no model" if self.provider is None else views.safe(self.model_name())
        items, leads, lived_with = self.known()
        wide = self.query_one("#page").has_class("wide")
        totals = ""
        if self.scans and not (wide and not self.at_home):  # The cards show them.
            totals = f"{views.count(len(items), 'finding')}   {views.count(leads, 'lead')}"
        if self.goal is not None and not wide:
            paused = " paused" if self.goal.state == goals.PAUSED else ""
            totals = f"goal{paused}   {totals.partition('   ')[0]}".rstrip()  # Room is short.
        beside = wide and not self.at_home  # The cards say more there.
        first = "type_command('/open ')" if self.snapshot_name else "submit_line('/profile')"
        labels = [(scope[0], first)]
        labels += [(part, "type_command('/region ')") for part in scope[1:2]]
        if len(scope) > 2 and not beside:
            labels.append((scope[2], "submit_line('/coverage')"))
        labels.append((model.split(",")[-1].strip(), "submit_line('/model')"))
        outer = self.size.width - 8 - (40 if beside else 0)
        room = min(92, outer) if self.at_home else outer
        if sum(len(text) + 5 for text, _ in labels) > room - 8 and len(labels) > 3:
            del labels[2]
        self.put("#scope", (labels, room), lambda: cards.scope(labels, room - 8))
        self.put("#totals", totals, lambda: totals)
        self.tell_more()
        name = self.model_name() if self.provider else None
        says = scope, name, [id(scan) for scan in self.scans], len(items), lived_with
        says += (self.goal and (self.goal.text, views.goal_state(self.goal)),)
        draw = partial(views.side, scope, name, self.scans, items, leads, lived_with, self.goal)
        self.put("#facts", says, draw)

    def tell_more_soon(self) -> None:
        """Wait until the page stands still, or the line would change several times in a row."""
        if self._telling is not None:
            self._telling.stop()
        self._telling = self.set_timer(0.15, self.look_below)

    def look_below(self) -> None:
        if self.open:
            log = self.query_one("#log")
            self._more = round(log.scroll_y) < log.max_scroll_y
            self.tell_more()

    def tell_more(self) -> None:
        """The keys that matter now. In place of a scrollbar they say that a page goes on."""
        more = self._more and not self.at_home
        last = sessions.newest_age(time()) if self.at_home else None
        shown = (self.at_home, more, None if last is None else views.ago(last))
        self.put("#keys", shown, lambda: views.keys(home=self.at_home, more=more, last=last))

    # Input

    @on(Input.Changed, "#prompt")
    def filter_menu(self, event: Input.Changed) -> None:
        entries, sure = self.offers(event.value)
        self.entries = {entry.line: entry for entry in entries}
        menu = self.query_one("#menu", OptionList)
        menu.clear_options()
        menu.add_options(Option(self.menu_label(entry), id=entry.line) for entry in entries)
        self.query_one("#menu-box").styles.height = min(10, len(entries)) + 2
        # On a long page the question itself is behind the menu.
        waits = self.after_region is not None and event.value.lower().startswith("/region")
        self.query_one("#menu-box > Rim", Rim).name_it("Which region?" if waits else "")
        self.open_menu(bool(entries))
        if entries and sure:
            menu.highlighted = 0

    def offers(self, value: str) -> tuple[list[complete.Entry], bool]:
        """Commands, or what the typed command can take, and whether to preselect the first."""
        command, space, rest = value.partition(" ")
        if not value.startswith("/"):
            return [], False
        if not space:
            return complete.commands(value, COMMANDS)
        command = command.lower()
        # Values are never chosen for somebody, but going on with the last session is the usual way.
        return complete.values(command, rest, self.choices(command)), command == "/resume"

    def choices(self, command: str) -> dict[str, list[tuple[str, str]]]:
        """Values that only this page knows, looked up when their command is typed."""
        found: list[tuple[str, str]] = []
        if command == "/profile":
            with suppress(BotoCoreError, OSError):
                found = [(entry.name, entry.region or "no region") for entry in list_profiles()]
        elif command == "/model":
            found = [*_ANSWERERS.items(), ("none", "commands only")]
        elif command == "/help":
            found = [("all", "every command and the keys")]
        elif command == "/theme":
            found = [("dark", ""), ("light", "")]
        elif command == "/resume":
            found = [
                (str(number), views.session_line(session, time()))
                for number, session in enumerate(sessions.listed(), start=1)
            ]
        elif command == "/keep":
            found = [("on", ""), ("off", "delete what was kept")]
        elif command == "/findings":
            counts = Counter(
                word
                for item in self.known()[0]
                for word in (item.finding.severity.value.lower(), item.finding.service)
            )
            found = [(word, views.count(number, "finding")) for word, number in counts.items()]
        elif command == "/coverage":
            partial = {row["service"]: "" for row in self._coverage() if row["issues"]}
            found = list(partial.items())
        elif command == "/fix":
            found = [
                (str(number), f"{item.finding.title}, {item.finding.resource_id}")
                for number, item in enumerate(self.items, start=1)
                if isinstance(item, views.FindingItem)
            ]
            found += [("all", "every finding, saved as Markdown")] if self.scans else []
        elif command == "/evidence":
            found = [
                (str(number), item.lead["title"])
                for number, item in enumerate(self.items, start=1)
                if isinstance(item, views.LeadItem)
            ]
        elif command == "/accept":
            for number, item in enumerate(self.items, start=1):
                if isinstance(item, views.FindingItem) and item.accepted is None:
                    about = f"{item.finding.title}, {item.finding.resource_id}"
                    found.append((f"{number} ", about))
                elif isinstance(item, views.AcceptedItem):
                    found.append((f"undo {number}", item.entry["reason"]))
        return {command: [(name, views.safe(about)) for name, about in found]}

    def open_menu(self, show: bool) -> None:
        for name in ("#menu", "#menu-box"):
            self.query_one(name).set_class(show, "open")

    def menu_label(self, entry: complete.Entry, *, chosen: bool = False) -> Text:
        mark = (f"{cards.DOTS} " if chosen else "  ", theme.ORANGE)
        ink = theme.INK if chosen else theme.MUTED
        room = max(12, *(len(other.name) for other in self.entries.values()))
        name = views.safe(entry.name).ljust(min(room, 34))
        return Text.assemble(mark, (f"{name} ", f"bold {theme.PURPLE}"), (entry.about, ink))

    @on(OptionList.OptionHighlighted, "#menu")
    def color_menu(self, event: OptionList.OptionHighlighted) -> None:
        """Mark the chosen line with the dots that it carries once it is sent."""
        for option in event.option_list.options:
            if option.id in self.entries:
                chosen = option.id == event.option_id
                label = self.menu_label(self.entries[option.id], chosen=chosen)
                event.option_list.replace_option_prompt(option.id, label)

    def highlighted_entry(self) -> complete.Entry | None:
        menu = self.query_one("#menu", OptionList)
        if not menu.has_class("open") or menu.highlighted is None:
            return None
        return self.entries.get(menu.get_option_at_index(menu.highlighted).id or "")

    def action_move(self, step: int) -> None:
        menu = self.query_one("#menu", OptionList)
        if menu.has_class("open"):
            at = menu.highlighted
            first = 0 if step > 0 else menu.option_count - 1
            menu.highlighted = first if at is None else (at + step) % menu.option_count
        elif self.history:
            if self.position == len(self.history):
                self.draft = self.query_one(Prompt).value
            self.position = max(0, min(len(self.history), self.position + step))
            end = self.position == len(self.history)
            old = self.draft if end else self.history[self.position]
            with self.query_one(Prompt).prevent(Input.Changed):  # Keep the menu closed.
                self.set_prompt(old)

    def set_prompt(self, value: str) -> None:
        prompt = self.query_one(Prompt)
        prompt.value = value
        prompt.cursor_position = len(value)

    def action_complete(self) -> None:
        entry = self.highlighted_entry() or next(iter(self.entries.values()), None)
        if entry is not None and self.query_one("#menu").has_class("open"):
            command = " " not in entry.line
            self.set_prompt(f"{entry.line} " if command else entry.line)

    def action_type_command(self, text: str) -> None:
        self.set_prompt(text)
        self.query_one(Prompt).focus()

    def action_submit_line(self, text: str) -> None:
        self.submit(text)

    def action_dismiss_menu(self) -> None:
        self.open_menu(False)

    def action_escape(self) -> None:
        """Close the menu, or stop what is running."""
        if self.query_one("#menu").has_class("open"):
            self.action_dismiss_menu()
        elif self.busy is not None:
            self.stop()

    def action_scroll_log(self, direction: int) -> None:
        self._following = 0.0  # The person decides from here on.
        log = self.query_one("#log")
        step = direction * max(1, log.size.height - 2)
        log.scroll_relative(y=step, animate=False, immediate=True)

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
        elif self.busy is not None and not self.busy.stopping:
            self.stop()
        elif monotonic() - self._interrupted < 2:
            self.exit()
        else:
            self._interrupted = monotonic()
            again = "Press Ctrl+C again to leave"
            self.put("#totals", again, lambda: again)
            self.set_timer(2, self.refresh_status)

    @on(OptionList.OptionSelected, "#menu")
    def choose(self, event: OptionList.OptionSelected) -> None:
        self.take(self.entries.get(event.option_id or ""))

    @on(Input.Submitted, "#prompt")
    def enter(self, event: Input.Submitted) -> None:
        entry = self.highlighted_entry()
        if entry is None:
            self.submit(event.value)
        else:
            self.take(entry)

    def take(self, entry: complete.Entry | None) -> None:
        if entry is None:
            return
        if entry.partial:  # A folder: go on choosing inside it.
            self.set_prompt(entry.line)
            self.query_one(Prompt).focus()
        else:
            self.submit(entry.line)

    def submit(self, line: str) -> None:
        line = line.strip()
        self.finish_scope()
        self.action_dismiss_menu()
        if line in _NEEDS_VALUE and self.query_one(Prompt).value.strip() != line:
            self.set_prompt(f"{line} ")
            return
        self.set_prompt("")
        if not line:
            return
        if line.lower() in {"/exit", "/quit", "exit", "quit"}:
            self.exit()
            return
        if self.history[-1:] != [line]:
            self.history.append(line)
            recall.add(line)
        self.position = len(self.history)
        at_once = line.partition(" ")[0].lower() in _AT_ONCE or line.lower() in _GOAL_AT_ONCE
        if self.busy is not None and not at_once:
            self.busy.queue.append(line)
            self.busy.draw()
            self._following = 0.0
            self.call_after_refresh(self.busy.scroll_visible, animate=False)
        else:
            self.run_line(line)

    def run_line(self, line: str) -> None:
        self.asked = self.show(Static(Text(terminal_text(line)), classes="asked"))
        self.dispatch_line(line)
        self.show_answer()

    def run_next(self, queue: list[str]) -> None:
        """Send the lines that waited, one after the other."""
        while queue and self.busy is None and self.is_running:
            self.run_line(queue.pop(0))
        if queue and self.busy is not None:
            self.busy.queue = [*queue, *self.busy.queue]
            self.busy.draw()
        self.go_on_with_goal()

    def show_answer(self) -> None:
        """Bring the last typed line to the top, with what came of it below."""
        self._following = monotonic() + 1  # Long content learns its height a little later.
        self.call_after_refresh(self.follow)

    def follow(self) -> None:
        if monotonic() < self._following and self.asked is not None and self.asked.is_attached:
            log = self.query_one("#log")
            log.scroll_to_widget(self.asked, top=True, animate=False, force=True, immediate=True)
            self._placed = log.scroll_y
        self.tell_more_soon()

    def agree(self, line: str) -> bool:
        """Take the answer to a yes-or-no question of the page. Anything else is neither."""
        if self.agreeing is None:
            return False
        (yes, no), self.agreeing = self.agreeing, None
        word = line.lower().rstrip(".!")
        if word in {"yes", "y"}:
            yes()
        elif word in {"no", "n"}:
            no()
        else:
            return False
        return True

    def use_claude(self, model: str | None) -> None:
        self.agent, self.provider, self.model = None, "claude", model
        night.write_setting("model", ["claude", model])
        question, self.waiting = self.waiting, None
        self.show(
            views.notice(
                "Questions go to Claude Code, and its answers come back here. "
                "This stays your choice until you change it with /model."
            )
        )
        self.send(question)

    def dispatch_line(self, line: str) -> None:
        if self.agree(line):
            return
        if not line.lower().startswith("/region"):
            self.after_region = None
        if not line.isdecimal() and not line.lower().startswith("/model"):
            self.waiting = None  # Something else came first, so an old question is not sent.
        if line.isdecimal():
            self.open_item(int(line))
        elif line.startswith("/"):
            name, _, value = line.partition(" ")
            command = self.commands.get(name.lower())
            if command is None:
                near = complete.closest(name, self.commands)
                hint = f"Did you mean {near}?" if near else "Type /help to see every command."
                self.problem(f"Unknown command {name}. {hint}")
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
        busy = Activity(text)
        self.busy = busy
        if self.session is not None:
            self.session.stopping.clear()
        self.show(busy)
        self.set_mood()

        def finish(result: Any, failure: Exception | None) -> None:
            self.busy = None
            busy.remove()
            self.set_mood()
            if self.session is not None:
                self.session.stopping.clear()
            mine = busy.goal is not None and self.goal is busy.goal
            held = mine or (busy.stopping and self.goal is not None)  # Stopping holds it too.
            if held and (busy.stopping or failure is not None):
                self.goal.state = goals.PAUSED
            if busy.stopping:
                self.show(views.notice(f"Stopped after {busy.seconds:.0f}s. Nothing was kept."))
            elif busy.seconds >= 1:
                self.show(views.took(busy.work, busy.seconds), before=self.writing)
            if busy.stopping:
                pass  # Whatever still arrived is not wanted any more.
            elif failure is None:
                done(result)
            else:
                self.problem(self.explain(failure))
                if isinstance(failure, SignInError):
                    has_cli = shutil.which("aws") is not None
                    self.show(views.sign_in_view(failure.recovery, self.profile, has_cli=has_cli))
            self.drop_answer()
            self.show_answer()
            if busy.queue and (busy.stopping or failure is not None):
                lines = views.count(len(busy.queue), "waiting line")
                self.show(Text(f"{lines} not sent. ↑ brings them back.", style=theme.MUTED))
            else:
                self.call_after_refresh(self.run_next, busy.queue)
            goes_on = self.goal is not None and self.goal.state == goals.DUE
            if busy.seconds >= _LONG and not self.app_focus and not goes_on:
                self.bell()
            if held and self.goal is not None and self.goal.state == goals.PAUSED:
                self.show(Text("The goal is paused. /goal resume goes on.", style=theme.MUTED))

        def run() -> None:
            result, failure = None, None
            try:
                result = job()
            except Exception as error:
                failure = error
            if self.is_running:
                self.call_from_thread(finish, result, failure)

        self.run_worker(run, thread=True, exit_on_error=False)

    def stop(self) -> None:
        """End what is running before its next step. A question to a program ends at once."""
        if self.busy is None or self.busy.stopping:
            return
        self.busy.stopping, self.busy.now = True, "stopping"
        self.busy.draw()
        if self.session is not None:
            self.session.stopping.set()
        close = getattr(self.agent, "close", None)
        if close is not None:  # Ending a program takes a moment, so not in the page's thread.
            Thread(target=close, daemon=True).start()

    def step(self, text: str, progress: tuple[int, int] | None = None) -> None:
        """Say from the worker thread what is being done now."""

        def update() -> None:
            if self.busy is not None and not self.busy.stopping:
                self.busy.step(terminal_text(text), progress)

        if self.is_running:
            self.call_from_thread(update)

    # An answer while it is being written

    def write(self, text: str) -> None:
        """Show from the worker thread what has been written so far, a few times a second."""
        if monotonic() - self._drafted_at < _DRAFT_EVERY or not self.is_running:
            return
        if self.goal is not None:
            text = goals.draft(text)

        async def update() -> None:
            if self.busy is None or self.busy.stopping:
                return
            safe = terminal_text(text, multiline=True)
            if self.writing is not None:
                await self.go_on_writing(safe)
                return
            self.busy.step(_WRITING, None)
            self.writing, self._drafted = written(safe), safe
            self.leave_home()
            await self.query_one("#log").mount(self.writing)  # Before that it takes no more text.

        self.call_from_thread(update)
        self._drafted_at = monotonic()

    def go_on_writing(self, text: str) -> Any:
        """Add what is new. Only another message, such as one after a tool call, starts over."""
        shown, self._drafted = self._drafted, text
        if text.startswith(shown):
            return self.writing.append(text[len(shown) :])
        return self.writing.update(text)

    def keep_answer(self, text: str) -> None:
        """The finished text stays where it was written."""
        if self.writing is None:
            self.show(written(text))
        else:
            self.go_on_writing(text)
            self.writing, self._drafted = None, ""

    def drop_answer(self) -> None:
        """A stopped or failed answer leaves nothing behind."""
        if self.writing is not None:
            self.writing.remove()
        self.writing, self._drafted = None, ""

    # Scope

    def load_scope(self) -> None:
        with suppress(Exception):  # A broken configuration is reported when it is needed.
            self._region = boto3.Session(profile_name=self.profile).region_name
        self._loaded.set()
        with suppress(RuntimeError):  # The page closed in the meantime.
            self.call_from_thread(self.finish_scope)

    def finish_scope(self) -> None:
        """Whichever comes first: the region is known, or somebody types a command."""
        if self._loaded is None:
            return
        self._loaded.wait()
        self._loaded = None
        self.use_scope(self.profile, [self._region] if self._region else [])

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
        self.previous, self.opened, self.commands_to_copy = [], None, ""
        self.opened_lead = None
        self.record, self.kept, self.goal = sessions.Session(), False, None
        if not self.in_demo and self.workflow_root == demo.pipeline().resolve():
            self.workflow_root, self.workflows, self.loads = None, None, []  # They were the demo's.
        if session is not None:
            session.progress = lambda stage, completed, total: self.step(
                stage.split()[-1].lower(), (completed, total)
            )
            self.scans = list(session.scans.values())
            session.workflow_root = self.workflow_root
        self.refresh_status()

    @property
    def in_demo(self) -> bool:
        return self.snapshot_name == demo.NAME

    def ask_region(self, then: Callable[[], None]) -> None:
        """Open the menu with the regions. Choosing one goes on with what needed it."""
        self.show(
            Text("Which region? Choose one below, or type several with commas.", style=theme.INK)
        )
        self.after_region = then
        self.set_prompt("/region ")
        self.query_one(Prompt).focus()

    def need_scans(self) -> bool:
        if self.scans:
            return True
        self.problem("Nothing scanned yet. Type /scan, or /demo for an example account.")
        return False

    @staticmethod
    def leads(scan: Scan) -> list[dict]:
        return investigation_leads(scan.snapshot, report=scan.report)["leads"]

    # Commands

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
            self.show(views.start_view(sentence(item.lead), *ways))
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
            self.problem("Unknown service. Example: /scan iam,lambda,s3")
            return
        session = self.session
        session.begin_question()

        def done(scans: list[Scan]) -> None:
            self.previous, self.scans = self.scans, scans
            self.show_first_step()
            self.show_findings(None)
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
            self.keep_session(scans=True)
            self.offer_to_keep()

        self.work_on(
            f"Scanning {', '.join(services)}",
            lambda: session.run_scan(services, refresh=True),
            done,
        )

    def show_findings(self, word: str | None) -> None:
        self.items, self.shown = views.ordered_findings(self.scans, word), views.PAGE
        title = f"Findings, {word}" if word else "Findings"
        lived_with = len(views.ordered_findings(self.scans, word, accepted=True))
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
        whole = views.LeadItem | views.PathItem | views.PlanItem | views.AcceptedItem
        if not self.items or isinstance(self.items[0], whole):
            self.problem("There is no longer list to continue. Type /findings.")
        elif self.shown >= len(self.items):
            self.problem("That was the end of the list.")
        else:
            if isinstance(self.items[0], views.LoadItem):
                body = views.load_view(self.loads, self.items, start=self.shown)
            elif isinstance(self.items[0], views.HistoryItem):
                body = self.history_page(self.shown)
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
        if isinstance(item, views.FindingItem):
            self.opened = item
            self.show(views.finding_view(item, self.known_since(item)))
            return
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
            self.problem("Name a number from the list, for example /fix 3, or type /fix all.")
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
        if value:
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
        self.show_first_step()
        self.show_findings(None)

    # Sessions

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
        if self.provider is None and record.provider in _ANSWERERS:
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
        value = value.replace("/region", "")  # Typed again, although it stood there already.
        self.use_scope(self.profile, parse_regions(value.replace(" ", "")))
        then, self.after_region = self.after_region, None
        if then is not None:
            then()
            return
        self.show(views.notice(f"Using {', '.join(self.regions)}. Type /scan to begin."))

    def command_model(self, value: str) -> None:
        provider, _, model = value.partition(" ")
        provider = provider.lower()
        if provider in {*_ANSWERERS, "none"}:
            self.choose_model(provider, model.strip() or None)
            return

        def show(plans: list[Plan]) -> None:
            self.items = views.plan_items(plans)
            now = self.provider, self.model
            self.show(views.models_view(plans, self.items, now, self.waiting is not None))

        self.work_on("Looking for the AI plans on this computer", find_plans, show)

    def choose_model(self, provider: str, model: str | None) -> None:
        """Take this one, and send the question that made the person choose."""
        if provider == "claude":  # It opens another program, so it needs a yes first.
            if self.has_package("mcp"):
                find_program("claude")
                self.agreeing = (
                    lambda: self.use_claude(model),
                    lambda: self.show(views.notice("Nothing was changed.")),
                )
                self.show(views.claude_view(self.waiting is not None))
            return
        question, self.waiting = self.waiting, None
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
        self.model = model
        night.write_setting("model", None if self.provider is None else [self.provider, model])
        if self.provider is None:
            self.show(views.notice("No model. Every command still works."))
            return
        self.show(
            views.notice(
                f"Questions go to {self.model_name()}. {plan}\n"
                "Findings, account IDs, ARNs and resource names are sent with them. "
                "Secret values are never collected. "
                "This stays your choice until you change it with /model."
            )
        )
        self.send(question)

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
            self.ask_region(lambda: self.command_claude(value))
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

    def command_help(self, value: str) -> None:
        self.show(views.help_view(everything=value.lower() == "all"))

    def command_clear(self, value: str) -> None:
        self.query_one("#log").remove_children()
        self.query_one("#page").add_class("home")
        self.refresh_status()
        self.set_mood()

    def command_update(self, value: str) -> None:
        """Leave and let the installer run, but only when there is something to install."""
        if updates.is_working_copy():
            self.problem("This is a working copy of the source. Update it with git pull.")
            return

        def decide(latest: str | None) -> None:
            if latest is None:
                self.problem("PyPI did not answer. Try again later.")
            elif updates.is_newer(latest):
                self.exit(UPDATE)
            else:
                self.show(views.notice(f"{__version__} is the newest version."))

        self.work_on("Checking for a new version", updates.newest, decide)

    # Questions

    # A goal

    def command_goal(self, value: str) -> None:
        """Set a goal and start at once, or say how it is, hold it, go on, or end it."""
        word = value.lower()
        if not value:
            began = monotonic() if self.goal is None else self.goal.began
            self.show(views.goal_view(self.goal, monotonic() - began))
        elif word in _NO_GOAL:
            done = "No goal was set." if self.goal is None else f"Goal ended: {self.goal.text}"
            self.goal = None
            self.show(views.notice(done))
            self.keep_session(scans=False)
        elif word in {"pause", "resume"} and self.goal is None:
            self.problem("No goal is set. Example: /goal findings as a table by service")
        elif word == "pause":
            self.goal.state = goals.PAUSED
            self.show(views.notice("The goal is paused. /goal resume goes on."))
        elif word == "resume":
            self.goal.left = goals.ROUNDS
            self.start_round()
        elif len(value) > goals.LONGEST:
            self.problem(f"A goal can have {goals.LONGEST} letters at most.")
        else:
            self.goal = Goal(value)
            if self.provider not in (None, "claude") and self.session is not None:
                self.show(
                    Text(
                        f"{_ANSWERERS[self.provider]} works on it for up to {goals.ROUNDS} rounds. Each one "
                        "costs as much as a question.",
                        style=theme.MUTED,
                    )
                )
            self.start_round()
        self.refresh_status()

    def start_round(self) -> None:
        goal = self.goal
        goal.state = goals.RUNNING
        if self.provider is None or self.session is None:  # Asking says what is missing.
            self.goal = None
        self.ask(goal.question(), goal)

    def go_on_with_goal(self) -> None:
        """The next round, once nothing else runs or waits."""
        if self.goal is not None and self.goal.state == goals.DUE and self.busy is None:
            self.start_round()
            self.refresh_status()

    def judge(self, goal: Goal, stopped: str | None, verdict: str | None, reason: str) -> None:
        """Say how the goal stands after a round, and whether another one follows."""
        goal.rounds, goal.left, goal.missing = goal.rounds + 1, goal.left - 1, reason
        if self.goal is not goal:  # Somebody ended it or set another one meanwhile.
            return
        rounds = views.count(goal.rounds, "round")
        if verdict == goals.MET:
            self.goal = None
            self.show(views.notice(f"Goal met after {rounds}, {monotonic() - goal.began:.0f}s."))
        elif verdict == goals.IMPOSSIBLE:
            self.goal = None
            self.problem(f"This goal cannot be met. {reason}")
        else:
            if verdict is not None:
                self.show(
                    Text(
                        f"Not yet: {terminal_text(reason) or 'not said what is missing'}",
                        style=theme.MUTED,
                    )
                )
            elif stopped is None:
                self.problem("The answer does not say whether the goal is met.")
            goes_on = goal.state == goals.RUNNING and verdict is not None and goal.left > 0
            # Claude Code opens in front of this page, so a person decides about each round.
            goal.state = goals.DUE if goes_on and self.provider != "claude" else goals.PAUSED
            if goal.state == goals.PAUSED and self.provider == "claude":
                self.show(Text("The goal is paused. /goal resume goes on.", style=theme.MUTED))

    # Questions

    def send(self, question: str | None) -> None:
        """What waited for somebody who can answer it."""
        if question is not None and question.startswith("/goal "):
            self.command_goal(question.removeprefix("/goal "))
        elif question is not None:
            self.ask(question)

    def ask(self, question: str, goal: Goal | None = None) -> None:
        asked = question if goal is None else goal.line
        if self.provider is None:
            self.waiting = asked
            self.command_model("")
            return
        session = self.session
        if session is None:
            self.ask_region(lambda: self.ask(question, goal))
            return

        def job() -> Any:
            if self.agent is None:
                agent = self.create_agent(session)
                agent.remember(self.record.exchanges)
                self.agent = agent
            return self.agent.ask(question)

        def done(answer: Any) -> None:
            text, verdict, reason = answer.text, None, ""
            if goal is not None:
                text, verdict, reason = goals.read(answer.text)
            if text:
                self.keep_answer(terminal_text(text, multiline=True))
                if answer.stopped is None:
                    past = self.record.exchanges
                    if goal is not None and goal.rounds and past and past[-1][0] == asked:
                        past.pop()  # Each round has the whole result.
                    past.append([asked, text])
                citations = check_citations(text, session)
                checks = views.checks_view(citations, session.gaps())
                if checks is not None:
                    self.show(checks)
                if verdict == goals.MET and citations.unbacked:
                    names = ", ".join(citations.unbacked)
                    verdict, reason = goals.NOT_YET, f"No scan has {names}, but the answer does."
            if answer.stopped is not None:
                self.problem(answer.stopped)
            self.show(Text(answer.usage, style=theme.MUTED))
            if goal is not None:
                self.judge(goal, answer.stopped, verdict, reason)
            if text and answer.stopped is None:
                self.keep_session(scans=len(session.scans) > len(self.scans))
            self.scans = self.scans or list(session.scans.values())
            self.refresh_status()

        if self.provider != "claude":
            self.work_on("Thinking", job, done)
            if goal is not None:
                self.busy.goal = goal
                self.busy.work += f", {views.goal_state(goal)}"
                self.busy.draw()
            return
        try:
            if self.agent is None:
                self.agent = ClaudeCode(session, model=self.model)
                self.agent.remember(self.record.exchanges)
            with self.suspend():  # Claude Code gets the whole terminal for as long as it is open.
                print("Claude Code answers your question. When it is done, type /exit there.\n")
                answer = self.agent.ask(question)
        except (AgentError, OSError) as error:
            self.problem(self.explain(error))
            return
        done(answer)

    def create_agent(self, session: AgentSession) -> Any:
        def show_tool(name: str, arguments: dict) -> None:
            session.go_on()
            self.step(tool_activity(name, arguments))

        if self.provider in AGENTS:
            return AGENTS[self.provider](
                session, model=self.model, on_tool=show_tool, on_text=self.write
            )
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
            on_text=self.write,
        )


def run_screen(profile: str | None = None, start: str | None = None) -> str | None:
    """Show the screen until the person leaves. Returns UPDATE when they want the new version."""
    app = HarnessApp(profile=profile, start=start)
    result = app.run()
    if app.kept:
        print("Go on with this session: awsherlock --continue")
    return result
