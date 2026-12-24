"""Questions that Claude Code answers in its own window, with a stand-in for Claude Code.

The stand-in reads the configuration it is given and starts the real tool server from it.
"""

import json
from pathlib import Path
import sys
import tempfile

import pytest

from awsherlock.agent import exchange, subscription
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.subscription import ClaudeCode
from awsherlock.snapshot import read_snapshot

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"
FAKE = r"""
import json, sys
from pathlib import Path
import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

here, arguments = Path(__file__).parent, sys.argv[1:]
mode = (here / "mode").read_text()
config = json.loads(Path(arguments[arguments.index("--mcp-config") + 1]).read_text(encoding="utf-8"))
entry = config["mcpServers"]["awsherlock"]

async def main():
    server = StdioServerParameters(command=entry["command"], args=entry["args"])
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        tools = {t.name: t.annotations.read_only_hint for t in (await session.list_tools()).tools}
        question = (await session.call_tool("read_question", {})).content[0].text
        await session.call_tool("list_findings", {"scan_id": "scan-1"})
        saved = []
        if mode != "leaves":
            for text in ("", "Draft.", "Önce rolü düzelt [AWSH-LAMBDA-002]."):
                result = await session.call_tool("save_answer", {"answer": text})
                saved.append(bool(result.is_error))
        with (here / "calls").open("a", encoding="utf-8") as calls:
            calls.write(json.dumps(
                {"arguments": arguments, "tools": tools, "question": question, "saved": saved}) + "\n")

anyio.run(main)
"""


@pytest.fixture
def claude(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    (tmp_path / "claude.py").write_text(FAKE, encoding="utf-8")
    (tmp_path / "mode").write_text("answers")
    monkeypatch.setattr(
        subscription, "find_program", lambda name: [sys.executable, str(tmp_path / "claude.py")]
    )
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def calls():
        lines = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    calls.folder = tmp_path
    return calls


def demo():
    return AgentSession(snapshot=read_snapshot(DEMO))


def test_the_question_goes_there_and_the_last_answer_comes_back(claude):
    session = demo()
    agent = ClaudeCode(session)
    question = 'Hangi rol önce? "& calc.exe'
    answer = agent.ask(question)
    assert answer.text == "Önce rolü düzelt [AWSH-LAMBDA-002]." and answer.stopped is None
    assert answer.usage == "Claude Code" and session.used_scans() == ["scan-1"]
    (call,) = claude()
    assert question in call["question"] and "You are AWSherlock" in call["question"]
    # Never on a command line, where Windows could take a part of it for a command.
    assert not any("calc" in part or "Hangi" in part for part in call["arguments"])
    assert "-p" not in call["arguments"] and "--print" not in call["arguments"]
    # Options that take several words would swallow a prompt that comes after them.
    assert call["arguments"][0].startswith("Call the awsherlock tool read_question")
    assert call["tools"]["read_question"] and not call["tools"]["save_answer"]
    assert call["saved"] == [True, False, False]  # An empty answer is refused.
    assert not list(claude.folder.glob("awsherlock-*"))  # Nothing stays behind.


def test_the_next_question_knows_the_earlier_answer(claude):
    agent = ClaudeCode(demo(), model="opus")
    agent.ask("First?")
    agent.ask("And then?")
    first, second = claude()
    assert "Earlier in this conversation" not in first["question"]
    assert "Önce rolü düzelt" in second["question"] and "And then?" in second["question"]
    assert second["arguments"][1:3] == ["--model", "opus"]


def test_leaving_without_an_answer_says_so_and_is_not_remembered(claude):
    (claude.folder / "mode").write_text("leaves")
    agent = ClaudeCode(demo())
    answer = agent.ask("First?")
    assert answer.text == "" and "before it saved an answer" in answer.stopped
    agent.ask("Again?")
    assert "Earlier in this conversation" not in claude()[1]["question"]


def test_an_unsafe_model_name_is_refused(claude):
    with pytest.raises(AgentError):
        ClaudeCode(demo(), model='x" & calc')


def test_other_programs_get_no_question_tools(tmp_path):
    pytest.importorskip("mcp")
    from test_agent_server import talk

    exchange.save(demo(), tmp_path)
    assert "read_question" not in talk(["--session-dir", str(tmp_path)])["tools"]
    exchange.write_question(tmp_path, "Why?")
    reply = talk(["--session-dir", str(tmp_path)], [("read_question", {})])
    assert reply["results"][0] == [False, "Why?"]


def test_a_very_long_answer_is_cut(tmp_path):
    assert exchange.read_answer(tmp_path) is None
    exchange.write_answer(tmp_path, "a" * 200_000)
    assert len(exchange.read_answer(tmp_path)) == 100_000
    exchange.write_answer(tmp_path, "  \n")
    assert exchange.read_answer(tmp_path) is None
