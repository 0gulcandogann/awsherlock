"""Use the screen in a real terminal from the first start to the next one, as a person would.

    python scripts/walk_screen.py path/to/awsherlock

Looks around with --demo, opens the demo scan, asks all five kinds of models, changes the window size, stops a question,
leaves and goes on with the session. Models are stand-ins on this computer, AWS is never asked, and
the home folder is a temporary one. Needs pyte and ptyprocess, or pywinpty on Windows.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from threading import Lock, Thread
from time import monotonic, sleep

import pyte

WINDOWS = sys.platform == "win32"
if WINDOWS:
    from winpty import PtyProcess
else:
    from ptyprocess import PtyProcessUnicode as PtyProcess

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent / "examples" / "demo-investigation-snapshot.json"
PROMPT = "Ask a question, or type / for commands"
SIZE, SMALLER = (110, 40), (90, 30)  # Columns and rows, without the cards on the right.
_PAGE_DOWN = "\x1b[6~"
_DOTS = re.compile("[\u2800-\u28ff]")


class Models(BaseHTTPRequestHandler):
    """The Anthropic API with a stream, and Amazon Bedrock without one."""

    def log_message(self, *arguments: object) -> None:
        pass

    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        name = "bedrock" if "/model/" in self.path else "anthropic"
        earlier = sum(message["role"] == "assistant" for message in asked["messages"])
        text = f"Answer from {name} after {earlier} earlier [AWSH-LAMBDA-002]."
        usage = {"input_tokens": 1, "output_tokens": 1}
        message = {"id": "msg_1", "type": "message", "role": "assistant", "model": "stand-in"}
        message |= {"stop_reason": "end_turn", "stop_sequence": None, "usage": usage}
        block = {"type": "text", "text": text}
        if name == "bedrock" or not asked.get("stream"):
            self.reply("application/json", json.dumps({**message, "content": [block]}))
            return
        start = {**message, "content": [], "stop_reason": None}
        end = {"delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": usage}
        events = (
            {"type": "message_start", "message": start},
            {"type": "content_block_start", "index": 0, "content_block": {**block, "text": ""}},
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text},
            },
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", **end},
            {"type": "message_stop"},
        )
        lines = (f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)
        self.reply("text/event-stream", "".join(lines))

    def reply(self, kind: str, text: str) -> None:
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Page:
    """The program in a terminal, and what a person sees of it."""

    def __init__(self, command: list[str], env: dict[str, str], cwd: str | None = None) -> None:
        self.screen = pyte.Screen(*SIZE)
        self.stream, self.lock, self.written = pyte.Stream(self.screen), Lock(), []
        self.process = PtyProcess.spawn(command, cwd=cwd, env=env, dimensions=SIZE[::-1])
        self.reader = Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self) -> None:
        while True:
            try:
                text = self.process.read(65536)
            except (EOFError, OSError):
                return
            with self.lock:
                self.written.append(text)
                self.stream.feed(text)

    @property
    def text(self) -> str:
        with self.lock:
            return " ".join(_DOTS.sub(" ", "\n".join(self.screen.display)).split())

    def see(self, *words: str, within: float = 40) -> None:
        end = monotonic() + within
        while not all(word in self.text for word in words):
            if monotonic() > end or not self.process.isalive():
                state = "is open" if self.process.isalive() else "HAS CLOSED"
                with self.lock:
                    shown = "\n".join(line.rstrip() for line in self.screen.display)
                raise SystemExit(f"Not on the page: {words}. The program {state}.\n{shown}")
            sleep(0.05)

    def press(self, keys: str) -> None:
        self.process.write(keys)
        sleep(0.4)  # A person is not faster, and Esc must not become part of another key.

    def enter(self, line: str) -> None:
        self.press(line)
        self.press("\r")

    def resize(self, size: tuple[int, int]) -> None:
        with self.lock:
            self.screen.resize(size[1], size[0])
        self.process.setwinsize(size[1], size[0])

    def leave(self) -> str:
        """Type /exit and return what is left on the terminal."""
        before = len(self.written)
        self.enter("/exit")
        end = monotonic() + 20
        while self.process.isalive() and monotonic() < end:
            sleep(0.1)
        if self.process.isalive():
            raise SystemExit("/exit did not close the program.")
        self.reader.join(3)
        return "".join(self.written[before:])


def walk(command: list[str], env: dict[str, str]) -> Iterator[str]:
    """Each part ends with its name. Wherever something is missing, the page is printed."""
    page = Page([*command, "--demo"], env, cwd=env["HOME"])  # Far away from the repository.
    page.see("Start here", "example-webhook-handler", "example account", PROMPT)
    page.enter("/fix")
    page.see("update-function-url-config", PROMPT)
    page.enter("/cicd")
    page.see("example-webhook-role", PROMPT)
    page.enter("/role webhook")
    page.see("ways from outside lead to these rights", PROMPT)
    page.leave()
    yield "shows a lead, its correction and its role with --demo alone"

    nowhere = {name: text for name, text in env.items() if name != "AWS_DEFAULT_REGION"}
    page = Page([*command, "--demo"], nowhere, cwd=env["HOME"])
    page.see("Start here", PROMPT)
    page.enter("/scan iam")
    page.see("Which region?", "Africa (Cape Town)")
    page.enter("eu-central-1")  # "/region" stands there already.
    page.see("Problem", "eu-central-1", PROMPT)  # Nothing answers here, so it ends with a reason.
    page.leave()
    yield "leaves the demo for a scan, and asks for the region that is missing"

    page = Page(command, env)
    page.see(PROMPT, "no model", "/demo an example account")
    yield "opens"

    page.enter(f"/open {DEMO}")
    page.see("AdministratorAccess", "Findings")
    page.enter("/fix 3")
    page.see("aws iam", PROMPT)
    page.enter("/cis")
    page.see("Foundations Benchmark", "page down more below", PROMPT)
    page.press(_PAGE_DOWN)
    page.see("not a certification", PROMPT)
    yield "shows findings, a correction and the benchmark"

    page.enter("/findings")
    page.see("8 findings", PROMPT)
    page.enter("/accept 1 public on purpose")
    page.see("You accepted AWSH-LAMBDA-001", "7 findings")
    page.enter("/findings")
    page.see("1 more finding you accepted", PROMPT)
    yield "leaves an accepted finding out of the list"

    # A question that is typed before a model is chosen must survive every step until the answer.
    page.enter("Which role first?")
    page.see("Choose who answers", "Codex", "Claude Code", "Kiro")
    page.enter("/model claude")
    page.see("Type yes or no")
    page.enter("yes")
    page.see("Answer from claude after 0 earlier", PROMPT)
    yield "asks before it opens Claude Code, keeps the question and shows the answer"

    for number, name in enumerate(("codex", "kiro", "anthropic", "bedrock"), start=1):
        page.enter(f"/model {name}")
        page.see("Questions go to", PROMPT)
        page.enter(f"What about {name}?")
        page.see(f"Answer from {name} after {number} earlier", PROMPT)
    yield "gets answers from the other four, and each knows the earlier ones"

    page.enter("/model codex")
    page.enter("Take your time?")
    page.see("Thinking")
    page.press("\x1b")
    page.see("Stopped after", PROMPT)
    yield "stops a question with Esc"

    page.enter("/leads")
    page.see("related", PROMPT)
    for size in (SMALLER, SIZE):
        sleep(1.5)  # Longer than the page follows a new result by itself.
        page.resize(size)
        sleep(1.5)  # Until it is drawn again. What was there before must not count.
        page.see("related", PROMPT, "OpenAI Codex")
    yield "keeps its text when the window changes"

    page.enter("/keep on")
    page.see("Sessions stay on this computer")
    left = page.leave()
    if "awsherlock --continue" not in left:
        raise SystemExit(f"Nothing said how to go on:\n{left[-500:]}")
    yield "leaves with /exit and says how to go on"

    page = Page([*command, "--resume"], env)
    page.see("Which role first?", "OpenAI Codex")  # In the menu, with the model of last time.
    page.press("\r")
    page.see("What about bedrock?", "Answer from bedrock", PROMPT)
    page.enter("And now?")
    page.see("Answer from codex after 5 earlier", PROMPT)
    page.leave()
    page = Page([*command, "--continue"], env)
    page.see("And now?", "Answer from codex after 5 earlier", PROMPT)
    yield "goes on with the session, and the model still knows it"

    page.enter("/accept")
    page.see("public on purpose", "Accepted findings")
    page.enter("/accept undo 1")
    page.see("Nothing is accepted in this account", "8 findings")
    yield "still knows what was accepted, and takes it back"

    page.enter("/goal roles as a table with their checks")
    page.see("Not yet: the checks are missing", "webhook", "Goal met after 2 rounds", PROMPT)
    yield "works towards a goal by itself until it is met"

    page.enter("/keep off")
    page.see("those that were are deleted")
    home = Path(env["HOME"]) / ".awsherlock"
    if any((home / name).exists() for name in ("sessions", "timeline")):
        raise SystemExit("/keep off left something behind.")
    page.leave()
    yield "deletes the sessions"


@contextmanager
def surroundings(python: Path) -> Iterator[dict[str, str]]:
    """A home of its own, stand-ins on the path, and nothing that could reach AWS or a model."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), Models)
    Thread(target=server.serve_forever, daemon=True).start()
    models = f"http://127.0.0.1:{server.server_port}"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        home, programs = Path(folder).resolve() / "user", Path(folder).resolve() / "bin"
        home.mkdir()
        programs.mkdir()
        for name in ("codex", "claude", "kiro-cli"):
            start = f'"{python}" "{HERE / "stand_in_agent.py"}" {name}'
            path = programs / (f"{name}.cmd" if WINDOWS else name)
            path.write_text(f"@{start} %*\n" if WINDOWS else f'#!/bin/sh\nexec {start} "$@"\n')
            path.chmod(0o755)
        kept = {k: v for k, v in os.environ.items() if not k.startswith(("AWS", "ANTHROPIC"))}
        nowhere = "http://127.0.0.1:9"
        yield kept | {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "PATH": f"{programs}{os.pathsep}{kept['PATH']}",
            "TERM": "xterm-256color",
            "AWSHERLOCK_NO_UPDATE_CHECK": "1",
            "AWS_ACCESS_KEY_ID": "testing",
            "AWS_SECRET_ACCESS_KEY": "testing",
            "AWS_DEFAULT_REGION": "eu-west-1",
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_ENDPOINT_URL": nowhere,
            "ANTHROPIC_API_KEY": "testing",
            "ANTHROPIC_BASE_URL": models,
            "ANTHROPIC_BEDROCK_BASE_URL": models,
        }
    server.shutdown()


def main(program: str) -> int:
    path = Path(program).resolve()
    python = path.with_name("python.exe" if WINDOWS else "python")
    with surroundings(python) as env:
        began = monotonic()
        for part in walk([str(path)], env):
            print(f"{monotonic() - began:5.1f}s  {part}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
