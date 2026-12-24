"""Finding the AI plans on a computer, with stand-ins for the programs."""

import json
import sys

import pytest

from awsherlock.agent import plans
from awsherlock.agent.session import AgentError

ROWS = [
    {"slug": "model-b", "display_name": "Model B", "description": "Fast.", "visibility": "list"},
    {"slug": "hidden", "display_name": "Hidden", "visibility": "hide"},
    {"slug": "bad name; rm", "display_name": "Bad", "visibility": "list"},
]
CLAUDE = {
    "loggedIn": True,
    "subscriptionType": "max",
    "email": "private@example.com",
    "orgName": "Private Org",
}


@pytest.fixture
def programs(monkeypatch, tmp_path):
    """Each program prints what the test gives it; one that is not given is not installed."""
    answers = {"codex": (0, json.dumps({"models": ROWS})), "claude": (0, json.dumps(CLAUDE))}

    def find(name):
        if name not in answers:
            raise AgentError(f"{name} was not found. Install it.")
        code, text, *wait = answers[name]
        script = f"import sys, time; time.sleep({sum(wait)}); "
        script += f"sys.stdout.write({text!r}); sys.exit({code})"
        return [sys.executable, "-c", script]

    monkeypatch.setattr(plans, "find_program", find)
    monkeypatch.setattr(plans, "codex_plan", lambda: "ChatGPT plan")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return answers


def found():
    return {plan.provider: plan for plan in plans.find_plans()}


def test_plans_models_and_what_is_missing(programs):
    seen = found()
    assert list(seen) == ["codex", "claude", "kiro", "bedrock", "anthropic"]
    assert seen["codex"].plan == "ChatGPT plan" and seen["codex"].ready
    assert seen["codex"].models == (plans.Model("model-b", "Model B", "Fast."),)
    assert seen["claude"].plan == "Claude Max plan"
    assert not seen["kiro"].ready and "was not found" in seen["kiro"].note
    assert seen["bedrock"].billed and "needs an API key" in seen["anthropic"].plan


def test_private_details_are_not_kept(programs):
    text = repr(plans.find_plans())
    assert "private@example.com" not in text and "Private Org" not in text


@pytest.mark.parametrize("answer", ["", "not json", "[]", '{"models": 3}', '{"models": [{}]}'])
def test_codex_still_works_without_a_model_list(programs, answer):
    programs["codex"] = (0, answer)
    codex = found()["codex"]
    assert codex.ready and codex.models == ()


@pytest.mark.parametrize(
    "answer,said",
    [
        ('{"loggedIn": false}', "not signed in"),
        ("Unknown command", "Open Claude Code once"),
        ("[]", "Open Claude Code once"),
    ],
)
def test_claude_without_a_sign_in(programs, answer, said):
    programs["claude"] = (1, answer)
    claude = found()["claude"]
    assert not claude.ready and said in claude.note


@pytest.mark.parametrize("kind", [None, 7, "<b>evil</b>"])
def test_strange_plan_names_are_not_shown(programs, kind):
    programs["claude"] = (0, json.dumps({"loggedIn": True, "subscriptionType": kind}))
    assert found()["claude"].plan == "your Claude sign-in"


@pytest.mark.parametrize("code,ready", [(0, True), (1, False)])
def test_kiro_sign_in(programs, code, ready):
    programs["kiro-cli"] = (code, "")
    assert found()["kiro"].ready is ready


def test_a_program_that_hangs_or_breaks_is_only_not_ready(programs, monkeypatch):
    monkeypatch.setattr(plans, "_TIMEOUT", 0.2)
    programs.update(codex=(0, "", 5), claude=(0, "", 5))
    seen = found()
    assert not seen["claude"].ready and "did not answer" in seen["claude"].note
    assert seen["codex"].ready and seen["codex"].models == ()


def test_api_key_for_codex_counts_as_billed(programs, monkeypatch):
    monkeypatch.setattr(plans, "codex_plan", lambda: "OpenAI API key, billed by use")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    seen = found()
    assert seen["codex"].billed and seen["anthropic"].plan == "your API key"
