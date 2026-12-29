"""The parts of the page that are more than text."""

from time import monotonic
from typing import Any

from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.events import Paste
from textual.widgets import Input, Static

from awsherlock.agent.goal import Goal
from awsherlock.screen import views

WRITING = "writing the answer"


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
            self.steps += [self.now] if self.now not in ("", WRITING) else []
        self.now, self.progress = text, progress
        self.draw()

    def draw(self) -> None:
        self.update(views.indented(views.activity(self)))
