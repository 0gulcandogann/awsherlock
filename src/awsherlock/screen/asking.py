"""Questions for the model, and a goal it works towards."""

from time import monotonic
from typing import Any

from rich.text import Text

from awsherlock.agent.citations import check_citations
from awsherlock.agent.command import tool_activity
from awsherlock.agent import goal as goals
from awsherlock.agent.goal import Goal
from awsherlock.agent.session import (
    AgentError,
    AgentSession,
)
from awsherlock.agent.subscription import (
    AGENTS,
    ClaudeCode,
)
from awsherlock.branding import terminal_text
from awsherlock import cervus
from awsherlock.cervus import CervusError
from awsherlock.screen import theme, views
from awsherlock.agent.command import ANSWERERS

NO_GOAL = {"clear", "stop", "off", "reset", "none", "cancel"}  # As in other harnesses.


class Asking:
    """A part of HarnessApp, which has what these methods share."""

    def command_goal(self, value: str) -> None:
        """Set a goal and start at once, or say how it is, hold it, go on, or end it."""
        word = value.lower()
        if not value:
            began = monotonic() if self.goal is None else self.goal.began
            self.show(views.goal_view(self.goal, monotonic() - began))
        elif word in NO_GOAL:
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
                        f"{ANSWERERS[self.provider]} works on it for up to {goals.ROUNDS} rounds. Each one "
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
        try:
            if session.can_scan or self.provider == "bedrock":
                self.sign_in_first()  # The answer may need a scan, which cannot ask any more.
        except CervusError as error:
            if goal is not None:
                goal.state = goals.PAUSED
            self.problem(self.explain(error))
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
            answer = self.hand_over(
                "Claude Code answers your question. When it is done, type /exit there.",
                lambda: self.agent.ask(question),
            )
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
            region = (self.regions or [self.region_of(self.profile)])[0]
            if not region:
                raise AgentError("Amazon Bedrock needs a region. Type /region eu-west-1.")
        client = loop.create_client(profile=cervus.sdk_profile(self.profile), region=region)
        return loop.AgentLoop(
            session,
            client,
            model=self.model or loop.default_model(region),
            on_tool=show_tool,
            on_text=self.write,
        )
