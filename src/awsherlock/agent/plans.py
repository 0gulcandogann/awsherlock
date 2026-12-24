"""Which AI programs on this computer can answer, and which models their plan offers.

Each program is asked about its own sign-in. That sends no question, and nothing here reads
tokens or keeps names, email addresses or organizations.
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
import re
import subprocess

from awsherlock.agent.session import AgentError
from awsherlock.agent.subscription import codex_plan, find_program

_TIMEOUT = 15
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}")
_MOST_MODELS = 8


@dataclass(frozen=True)
class Model:
    model_id: str
    name: str
    about: str


@dataclass(frozen=True)
class Plan:
    provider: str
    title: str
    plan: str
    note: str = ""
    ready: bool = True
    billed: bool = False  # Paid for by use instead of with a plan.
    models: tuple[Model, ...] = ()


def _run(program: str, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*find_program(program), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=_TIMEOUT,
    )


def codex_models() -> tuple[Model, ...]:
    """The models Codex lists for this plan. The command is for debugging, so expect nothing."""
    try:
        rows = json.loads(_run("codex", "debug", "models").stdout)["models"]
        return tuple(
            Model(row["slug"], str(row["display_name"]), str(row.get("description") or ""))
            for row in rows
            if row.get("visibility") == "list" and MODEL_ID.fullmatch(row["slug"])
        )[:_MOST_MODELS]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return ()


def codex() -> Plan:
    plan = codex_plan()
    return Plan("codex", "Codex", plan, "ready", billed="billed" in plan, models=codex_models())


def claude() -> Plan:
    done = _run("claude", "auth", "status")
    try:
        status = json.loads(done.stdout)
        signed_in = status["loggedIn"] is True
    except (ValueError, KeyError, TypeError):
        raise AgentError("Open Claude Code once to see whether it is signed in.") from None
    if not signed_in:
        raise AgentError("Claude Code is not signed in. Run claude auth login.")
    kind = status.get("subscriptionType")
    known = isinstance(kind, str) and re.fullmatch(r"[a-z_ ]{2,20}", kind)
    plan = f"Claude {kind.replace('_', ' ').title()} plan" if known else "your Claude sign-in"
    return Plan("claude", "Claude Code", plan, "answers in Claude Code and brings it back")


def kiro() -> Plan:
    if _run("kiro-cli", "whoami").returncode != 0:
        raise AgentError("Kiro is not signed in. Run kiro-cli login.")
    return Plan("kiro", "Kiro", "Kiro plan", "ready, not tested with Kiro yet")


def _look(entry: tuple[str, str, Callable[[], Plan]]) -> Plan:
    provider, title, find = entry
    try:
        return find()
    except AgentError as error:
        return Plan(provider, title, "", str(error), ready=False)
    except (OSError, subprocess.SubprocessError):
        return Plan(provider, title, "", f"{title} did not answer.", ready=False)


def find_plans() -> list[Plan]:
    """Ask every program at once. Plans come first, then what is billed by use."""
    programs = (
        ("codex", "Codex", codex),
        ("claude", "Claude Code", claude),
        ("kiro", "Kiro", kiro),
    )
    with ThreadPoolExecutor(len(programs)) as pool:
        plans = list(pool.map(_look, programs))
    key = "your API key" if os.environ.get("ANTHROPIC_API_KEY") else "needs an API key or a sign-in"
    return [
        *plans,
        Plan("bedrock", "Amazon Bedrock", "your AWS account", billed=True),
        Plan("anthropic", "Anthropic API", key, billed=True),
    ]
