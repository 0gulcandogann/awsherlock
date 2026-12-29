"""The commands about the account, the model and the program itself."""

import importlib.util

from rich.text import Text

from awsherlock import __version__, updates
from awsherlock.agent.plans import Plan, find_plans
from awsherlock.agent.subscription import (
    AGENTS,
    codex_plan,
    find_program,
    open_claude,
)
from awsherlock.aws.profiles import list_profiles
from awsherlock.regional import parse_regions
from awsherlock.screen import night, theme, views
from awsherlock.agent.command import ANSWERERS

UPDATE = "update"  # Returned when the person leaves in order to update.
_REPAIR = "pipx install --force awsherlock"


class Settings:
    """A part of HarnessApp, which has what these methods share."""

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
        if provider in {*ANSWERERS, "none"}:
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
        choice = value.lower() or ("light" if self.look.night else "dark")
        kept = True
        if night.is_color(choice):  # The background of a terminal that does not tell it.
            self.terminal = choice.upper()
            kept, choice = night.write_setting("background", self.terminal), "auto"
        elif choice not in {"auto", "dark", "light"}:
            self.problem(
                "Type /theme auto, /theme dark or /theme light, or the background of your "
                "terminal, for example /theme #1E1E1E."
            )
            return
        self.wear(choice)
        kept = night.remember(choice) and kept
        for widget in self.screen.walk_children(with_self=True):
            widget.refresh()
        ending = "It stays for next time." if kept else "It could not be saved for next time."
        if choice != "auto":
            about = f"{choice.capitalize()} theme."
        elif self.terminal:
            about = "The theme matches your terminal."
        else:
            about = (
                "This terminal does not tell its color. Type its background once, for example "
                "/theme #1E1E1E, and the theme matches it."
            )
        self.show(views.notice(f"{about} {ending}"))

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
