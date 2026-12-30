"""The harness screen: one page, one prompt, read-only scans and optional questions."""

import os
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import suppress
from functools import partial
from pathlib import Path
from threading import Event, Thread
from time import monotonic, time
from typing import Any

from botocore.exceptions import BotoCoreError
from rich.console import COLOR_SYSTEMS, RenderableType
from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Resize
from textual.filter import LineFilter
from textual.geometry import Region, Size
from textual.strip import Strip
from textual.theme import Theme
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from awsherlock import __version__, demo, updates
from awsherlock.agent.command import open_session
from awsherlock.agent import goal as goals
from awsherlock.agent.goal import Goal
from awsherlock.agent.plans import MODEL_ID
from awsherlock.agent.session import (
    AgentSession,
    Scan,
)
from awsherlock.aws.profiles import list_profiles
from awsherlock.aws.sdk import boto3
from awsherlock.branding import terminal_text
from awsherlock.load.models import Measurement
from awsherlock import cervus
from awsherlock.roles import RIGHTS
from awsherlock.screen import cards, complete, night, recall, sessions, surroundings, theme, views
from awsherlock.screen.cards import Rim
from awsherlock.screen.commands import COMMANDS
from awsherlock.agent.command import ANSWERERS
from awsherlock.screen.asking import NO_GOAL, Asking
from awsherlock.screen.keeping import Keeping
from awsherlock.screen.looking import Looking
from awsherlock.screen.settings import Settings
from awsherlock.screen.widgets import Activity, Log, Prompt
from awsherlock.screen.working import Working
from awsherlock.screen.backdrop import HOME, QUIET, WORKING, Backdrop, HarnessScreen, Raw
from awsherlock.workflows.models import WorkflowReport

_NEEDS_VALUE = {"/open", "/region", "/resume"}
_AT_ONCE = {"/help", "/theme"}  # They change nothing a running step works with.
_GOAL_AT_ONCE = {"/goal", "/goal pause", *(f"/goal {word}" for word in NO_GOAL)}
FRAMES_PER_SECOND = 24
REST = 60  # Seconds without a key or the mouse, after which the particles stand still.


def remembered_model() -> tuple[str | None, str | None]:
    """Who answered last time. Anything else in the file means nobody."""
    match night.setting("model"):
        case [str(provider), None] if provider in ANSWERERS:
            return provider, None
        case [str(provider), str(model)] if provider in ANSWERERS and MODEL_ID.fullmatch(model):
            return provider, model
    return None, None


class HarnessApp(Working, Looking, Keeping, Settings, Asking, App[str]):
    CSS = theme.CSS
    TITLE = "AWSherlock"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("pageup", "scroll_log(-1)", show=False),
        Binding("pagedown", "scroll_log(1)", show=False),
        Binding("ctrl+c", "interrupt", show=False),
    ]

    def __init__(
        self,
        *,
        profile: str | None = None,
        start: str | None = None,
        terminal: str | None = None,
    ) -> None:
        """`start` is "resume" to choose an earlier session, or "continue" for the last one.

        `terminal` is the background of the terminal, if it told.
        """
        super().__init__()
        self.profile = profile if profile is not None else self.kept_profile()
        self.cervus_open: str | None = None  # The Cervus role this program has opened.
        self.regions: list[str] = []
        self.session: AgentSession | None = None
        self.scans: list[Scan] = []
        self.items: list[
            views.FindingItem
            | views.GroupItem
            | views.AcceptedItem
            | views.HistoryItem
            | views.LeadItem
            | views.WorkflowItem
            | views.LoadItem
            | views.PathItem
            | views.RoleItem
            | views.ProfileItem
            | views.SignInItem
            | views.PlanItem
        ] = []
        self.previous: list[Scan] = []  # The scans before the ones on the page.
        self.word: str | None = None  # The filter of the list of findings.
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
        self.tried: Callable[[], None] | None = None  # The last command that asked AWS.
        self.after_sign_in: Callable[[], None] | None = None  # What waits for a way into AWS.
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
        self._drawn = self._touched = monotonic()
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
        self.terminal = terminal
        self.wear(night.choice())
        self.commands: dict[str, Callable[[str], None]] = {
            "/demo": self.command_demo,
            "/scan": self.command_scan,
            "/findings": self.command_findings,
            "/more": self.command_more,
            "/leads": self.command_leads,
            "/evidence": self.command_evidence,
            "/coverage": self.command_coverage,
            "/role": self.command_role,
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
        self.backdrop.look, self.backdrop.colorless = self.look, self.no_color
        self.backdrop.few = self.few_colors
        self.backdrop.paint(y, line, span)

    @property
    def few_colors(self) -> bool:
        return not self.is_headless and self.console.color_system in ("256", "standard")

    def wear(self, choice: str) -> None:
        """Choose the colors: dark, light, or auto, which matches the terminal."""
        self.look = night.look(choice, self.terminal, few=self.few_colors)
        self._recolor = None if self.look == night.LIGHT else night.Recolor(self.look)

    def get_line_filters(self) -> Sequence[LineFilter]:
        filters = super().get_line_filters()
        return [*filters, self._recolor] if self._recolor else filters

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

    async def on_event(self, event: events.Event) -> None:
        if isinstance(event, events.InputEvent | events.Paste | events.Resize | events.AppFocus):
            self._touched = monotonic()
        await super().on_event(event)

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
        if self.busy is None and now - self._touched > REST:
            return  # Nobody is looking closely. The next key or mouse move wakes it.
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
        return f"{self.model or 'default model'}, {ANSWERERS[self.provider]}"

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
                found = [
                    (entry.name, entry.region or "no region")
                    for entry in cervus.others(list_profiles())
                ]
            found += [(entry.profile, entry.how) for entry in cervus.entries()]
        elif command == "/model":
            found = [*ANSWERERS.items(), ("none", "commands only")]
        elif command == "/help":
            found = [("all", "every command and the keys")]
        elif command == "/theme":
            found = [("auto", "matches your terminal"), ("dark", ""), ("light", "")]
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
            found += [(name, "region") for name in sorted(views.scanned(self.scans)[1])]
        elif command == "/role" and self.scans:
            found = [(story.name, RIGHTS[story.rights]) for story in self.stories()]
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
        if not (line.isdecimal() or line.lower().startswith("/profile")):
            self.after_sign_in = None  # Something else is going on by now.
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

    # Scope

    def load_scope(self) -> None:
        with suppress(Exception):  # A broken configuration is reported when it is needed.
            self._region = self.region_of(self.profile)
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

    @staticmethod
    def region_of(profile: str | None) -> str | None:
        """The region a profile comes with. A role of Cervus can have one of its own."""
        if cervus.is_ours(profile):
            known = {entry.profile: entry.region for entry in cervus.entries()}
            if region := known.get(profile):
                return region
            with suppress(BotoCoreError):  # Its AWS profile is checked when the role is opened.
                return boto3.Session(profile_name=cervus.SDK_PROFILE).region_name
            return boto3.Session().region_name
        return boto3.Session(profile_name=profile).region_name

    @staticmethod
    def kept_profile() -> str | None:
        """The Cervus role chosen last time, unless the terminal names a profile itself."""
        kept = night.setting("profile")
        named = os.environ.get("AWS_PROFILE") or cervus.SDK_PROFILE
        if named == cervus.SDK_PROFILE and isinstance(kept, str) and cervus.is_ours(kept):
            if any(entry.profile == kept for entry in cervus.entries()):
                return kept
        return None

    def use_scope(self, profile: str | None, regions: list[str] | None) -> None:
        """Start a new session. Nothing contacts AWS until the first scan."""
        if regions is None:
            try:
                configured = self.region_of(profile)
            except BotoCoreError:
                if profile != self.profile:
                    raise
                configured = None
            regions = [configured] if configured else []
        self.profile, self.regions, self.snapshot_name = profile, regions, None
        self.set_session(
            open_session(
                profile=cervus.sdk_profile(profile),
                regions=regions,
                snapshot_path=None,
                expect_account=None,
            )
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


def run_screen(profile: str | None = None, start: str | None = None) -> str | None:
    """Show the screen until the person leaves. Returns UPDATE when they want the new version."""
    surroundings.name_all_colors(os.environ)
    app = HarnessApp(profile=profile, start=start, terminal=surroundings.ask() or night.told())
    result = app.run()
    if app.kept:
        print("Go on with this session: awsherlock --continue")
    return result
