"""What runs beside the page: one job at a time, its progress, and an answer while it is written."""

from collections.abc import Callable
from threading import Thread
from time import monotonic
from typing import Any

from botocore.exceptions import BotoCoreError
from rich.text import Text

from awsherlock.agent import goal as goals
from awsherlock.agent.session import (
    AgentError,
    SignInError,
)
from awsherlock.aws.session import SessionError
from awsherlock.branding import terminal_text
from awsherlock.cervus import CervusError
from awsherlock.load.models import LoadError
from awsherlock.screen import theme, views
from awsherlock.screen.widgets import WRITING, Activity, written
from awsherlock.snapshot import SnapshotError
from awsherlock.suppressions import SuppressionError
from awsherlock.workflows.reader import WorkflowError

_FAILURES = (
    CervusError,
    AgentError,
    SessionError,
    SnapshotError,
    WorkflowError,
    LoadError,
    SuppressionError,
    BotoCoreError,
    OSError,
)
_DRAFT_EVERY = 0.08  # Seconds; faster than this only costs time.
_LONG = 10  # Seconds after which the terminal rings if somebody looked away.


class Working:
    """A part of HarnessApp, which has what these methods share."""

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

    def hand_over(self, words: str, job: Callable[[], Any]) -> Any:
        """Give another program the whole terminal, and take it back however that ends."""
        failure, result = None, None
        with self.suspend():  # It does not take the terminal back by itself after an error.
            print(f"{words}\n", flush=True)
            try:
                result = job()
            except Exception as error:
                failure = error
        if failure is not None:
            raise failure
        return result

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
                    self.help_to_sign_in(failure.recovery)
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
            self.busy.step(WRITING, None)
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
