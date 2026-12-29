"""Stand in for Codex, Claude Code and Kiro in scripts/walk_screen.py. No model is asked.

python scripts/stand_in_agent.py codex|claude|kiro-cli arguments...
"""

import json
from pathlib import Path
import sys
from time import sleep


def answer(name: str, question: str) -> str:
    """Say who answers and how many earlier answers came along."""
    now = question.rsplit("\nQuestion: ", 1)[-1]  # Earlier ones come along.
    if now.startswith("This is a goal: "):
        return "The names only.\nGOAL: not yet, the checks are missing"
    if now.startswith("Go on with this goal: "):
        return "| Role | Check |\n| --- | --- |\n| webhook | AWSH-IAM-001 |\n\nGOAL: met"
    earlier = question.count("\nAnswer: ") + question.startswith("Answer: ")
    return f"Answer from {name} after {earlier} earlier [AWSH-LAMBDA-002]."


def codex(arguments: list[str]) -> None:
    if arguments == ["--version"]:
        print("codex-cli 0.179.0")
    elif arguments[:2] == ["login", "status"]:
        print("Logged in using ChatGPT", file=sys.stderr)
    elif arguments[:2] == ["features", "list"]:
        print("shell_tool stable true")
    elif arguments[:2] == ["debug", "models"]:
        print(json.dumps({"models": []}))
    else:
        question = sys.stdin.read()
        if "Take your time" in question.rsplit("Question:", 1)[-1]:
            sleep(120)
        item = {"type": "agent_message", "text": answer("codex", question)}
        print(json.dumps({"type": "item.completed", "item": item}), flush=True)


def kiro(arguments: list[str]) -> None:
    if arguments[:1] != ["whoami"]:
        print("> " + answer("kiro", sys.stdin.read()))


def claude(arguments: list[str]) -> None:
    if arguments[:2] == ["auth", "status"]:
        print(json.dumps({"loggedIn": True, "subscriptionType": "pro"}))
        return
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    path = Path(arguments[arguments.index("--mcp-config") + 1])
    entry = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["awsherlock"]

    async def talk() -> None:
        server = StdioServerParameters(command=entry["command"], args=entry["args"])
        async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            question = (await session.call_tool("read_question", {})).content[0].text
            await session.call_tool("save_answer", {"answer": answer("claude", question)})

    anyio.run(talk)


if __name__ == "__main__":
    {"codex": codex, "claude": claude, "kiro-cli": kiro}[sys.argv[1]](sys.argv[2:])
