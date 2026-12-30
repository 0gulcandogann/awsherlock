"""Ask an AI program the user already installed and signed in to, on their own plan.

AWSherlock starts the official program and never touches its sign-in. Claude plans may not
be used this way by other products, so Claude Code is opened for the user, who sees and steers
it. It gets the question and saves its answer through AWSherlock's tools.
"""

from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
from threading import Timer

from awsherlock.agent.answer import Answer
from awsherlock.agent.exchange import read_answer, shared_folder, write_question
from awsherlock.agent.prompt import SYSTEM_PROMPT
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.tools import scan_summaries

TIMEOUT = 900
_REMEMBERED = 6
_REMEMBERED_CHARACTERS = 20_000
_INSTALL = {
    "codex": "Install Codex and run codex login: https://developers.openai.com/codex/cli",
    "kiro-cli": "Install Kiro CLI and run kiro-cli login: https://kiro.dev/docs/cli/",
    "claude": "Install Claude Code and sign in: https://code.claude.com/docs/en/setup",
}
# With Cervus the credentials belong to a session, whose name is no secret.
_AWS_VARIABLE = re.compile(r"AWS_[A-Z0-9_]+|CERVUS_(?:SESSION|SOCKET|CONFIG)")
# Everything in Codex that could act outside AWSherlock's read-only tools.
_CODEX_FEATURES = {
    "apps",
    "browser_use",
    "browser_use_external",
    "computer_use",
    "goals",
    "hooks",
    "image_generation",
    "in_app_browser",
    "memories",
    "multi_agent",
    "plugins",
    "shell_tool",
    "sleep_tool",
    "tool_suggest",
    "unified_exec",
    "view_image",
}
# Codex adds its own coding instructions, the user's skills and more to every step. None of it
# helps here and all of it counts against the plan. Tried with this version; older ones may
# refuse a setting, so they keep their defaults.
_CODEX_LEAN_FROM = (0, 179)
_CODEX_LEAN = (
    "agents.enabled=false",
    "features.code_mode.direct_only_tool_namespaces=['mcp__awsherlock']",
    "include_collaboration_mode_instructions=false",
    "include_environment_context=false",
    "include_permissions_instructions=false",
    "skills.bundled.enabled=false",
    "skills.include_instructions=false",
)
_ONLY_TOOLS = "Use only the awsherlock tools. Do not run commands, read files or browse."
_TERMINAL_CODES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-_])")


def find_program(name: str) -> list[str]:
    path = shutil.which(name)
    # Windows also looks in the current folder, which may be a repository somebody else wrote.
    if path is None or not Path(path).is_absolute():
        raise AgentError(f"{name} was not found. {_INSTALL[name]}")
    return [path]


def _safe(value: str) -> str:
    """Refuse characters that a Windows .cmd launcher would run as part of a command."""
    if re.search(r"""['"%&|<>^!\r\n]""", value):
        raise AgentError(
            "A profile, model or folder name contains a character that cannot be passed on safely."
        )
    return value


def server_command(
    session: AgentSession, folder: Path, *, max_scans: int | None = None
) -> list[str]:
    """Start the MCP server on the shared folder, with the scope this session allows."""
    # -P keeps Python from importing modules out of the folder the program was started in.
    command = [sys.executable, "-P", "-m", "awsherlock", "mcp", "--session-dir", str(folder)]
    if max_scans is not None:
        command += ["--max-scans", str(max_scans)]
    if session.can_scan:
        command += ["--regions", ",".join(session.regions)]
        if session.profile is not None:
            command += ["--profile", session.profile]
        if session.expect_account is not None:
            command += ["--expect-account", session.expect_account]
    if session.workflow_root is not None:
        command += ["--workflows", str(session.workflow_root)]
    return command


def _toml(value: str) -> str:
    return f"'{_safe(value)}'"


def _stop(process: subprocess.Popen) -> None:
    """End the program and everything it started; a launcher script is only its parent."""
    if process.poll() is not None:
        return
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.kill()


def codex_plan() -> str:
    """Say what a question costs. This command reads the sign-in type and sends nothing."""
    try:
        result = subprocess.run(
            [*find_program("codex"), "login", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise AgentError("Codex did not start. Run codex login status to see why.") from None
    text = result.stdout + result.stderr
    if "ChatGPT" in text:
        return "ChatGPT plan"
    if result.returncode == 0 and "API key" in text:
        return "OpenAI API key, billed by use"
    raise AgentError("Codex is not signed in. Run codex login.")


class SubscriptionAgent:
    """One conversation. Each question starts the program again with recent answers."""

    program = ""
    source = ""
    instructed = False  # Whether the program gets the instructions outside the question.

    def __init__(
        self,
        session: AgentSession,
        *,
        model: str | None = None,
        on_tool: Callable[[str, dict], None] | None = None,
        on_text: Callable[[str], None] | None = None,
    ) -> None:
        self.session = session
        self.model = _safe(model) if model else None
        self.on_tool = on_tool
        self.on_text = on_text
        self._program = find_program(self.program)
        self._process: subprocess.Popen | None = None
        self._past: deque[tuple[str, str]] = deque(maxlen=_REMEMBERED)

    def command(self, folder: Path) -> list[str]:
        raise NotImplementedError

    def read(self, lines: Iterator[str]) -> Answer:
        raise NotImplementedError

    def remember(self, past: Iterable[Sequence[str]]) -> None:
        """Go on with a conversation from an earlier session."""
        self._past.extend((question, answer) for question, answer in past)

    def ask(self, question: str) -> Answer:
        self.session.begin_question()
        with shared_folder(self.session) as folder:
            answer = self._run(self.command(folder), self._prompt(question), folder)
        if answer.stopped is None:
            self._past.append((question, answer.text))
        return answer

    def close(self) -> None:
        """Stop a question that is still running, so leaving does not wait for it."""
        if self._process is not None:
            _stop(self._process)

    def _prompt(self, question: str) -> str:
        facts = {
            "allowed_regions": list(self.session.regions),
            "can_scan": self.session.can_scan,
            "existing_scans": scan_summaries(self.session),
            "can_read_workflows": self.session.workflow_root is not None,
        }
        past = "\n\n".join(f"Question: {asked}\nAnswer: {told}" for asked, told in self._past)
        return "\n\n".join(
            part
            for part in (
                *(() if self.instructed else (SYSTEM_PROMPT, _ONLY_TOOLS)),
                f"Session: {json.dumps(facts, sort_keys=True)}",
                f"Earlier in this conversation:\n{past[-_REMEMBERED_CHARACTERS:]}" if past else "",
                f"Question: {question}",
            )
            if part
        )

    def _run(self, command: list[str], prompt: str, folder: Path) -> Answer:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=folder,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=sys.platform != "win32",
            )
        except OSError:
            raise AgentError(f"{self.program} could not be started.") from None
        self._process = process
        if self.session.stopping.is_set():  # Between the key and the start of the program.
            _stop(process)
        late = []

        def stop() -> None:
            late.append(True)
            _stop(process)

        timer = Timer(TIMEOUT, stop)
        timer.start()
        try:
            try:
                process.stdin.write(prompt)
                process.stdin.close()
            except OSError:
                pass  # It ended early; its output and exit code say why.
            answer = self.read(iter(process.stdout.readline, ""))
            code = process.wait()
        finally:
            timer.cancel()
            _stop(process)
            process.wait()
            process.stdout.close()
            self._process = None
        if late:
            return Answer(answer.text, "Stopped after 15 minutes.", 0, answer.tokens, self.source)
        if answer.stopped is None and (code != 0 or not answer.text):
            raise AgentError(
                f"{self.program} ended without an answer. Your plan's limit may be reached, or it "
                f"needs a new sign-in. Try the same question in {self.program} itself."
            )
        return answer


class CodexAgent(SubscriptionAgent):
    program = "codex"

    def __init__(self, session: AgentSession, **options) -> None:
        super().__init__(session, **options)
        self.source = codex_plan()
        self._disabled = self._features()
        self.instructed = self._version() >= _CODEX_LEAN_FROM
        self._answered = False

    def _version(self) -> tuple[int, ...]:
        try:
            shown = subprocess.run(
                [*self._program, "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=30,
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            return (0,)
        found = re.search(r"(\d+)\.(\d+)", shown)
        return tuple(map(int, found.groups())) if found else (0,)

    def ask(self, question: str) -> Answer:
        try:
            return super().ask(question)
        except AgentError:
            if not self.instructed or self._answered:
                raise
            self.session.go_on()  # Somebody stopped it; asking again would cost their plan.
        # It stopped before it did anything: a newer Codex may refuse one of the settings.
        self.instructed = False
        return super().ask(question)

    def _features(self) -> list[str]:
        """Turn off only features this Codex version knows; unknown names are errors."""
        try:
            listed = subprocess.run(
                [*self._program, "features", "list"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=30,
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            raise AgentError("Codex did not start.") from None
        known = {line.split()[0] for line in listed.splitlines() if line.strip()}
        if "shell_tool" not in known:
            raise AgentError("This Codex version cannot turn off its shell. Update Codex.")
        return sorted(known & _CODEX_FEATURES)

    def command(self, folder: Path) -> list[str]:
        program, *arguments = server_command(self.session, folder, max_scans=self.session.max_scans)
        variables = [name for name in os.environ if _AWS_VARIABLE.fullmatch(name)]
        server = {
            "command": _toml(program),
            "args": f"[{', '.join(map(_toml, arguments))}]",
            "env_vars": f"[{', '.join(map(_toml, sorted(variables)))}]",
            # Without this Codex may send the question before the tools are ready.
            "required": "true",
            "startup_timeout_sec": "60",
            "tool_timeout_sec": "600",
            "default_tools_approval_mode": "'approve'",
        }
        command = [*self._program, "exec", "--ignore-user-config", "--ignore-rules"]
        command += ["--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", "--json"]
        for name in self._disabled:
            command += ["--disable", name]
        command += ["-c", "web_search='disabled'"]
        if self.instructed:
            path = folder / "instructions.md"
            path.write_text(f"{SYSTEM_PROMPT}\n{_ONLY_TOOLS}\n", encoding="utf-8")
            for setting in (*_CODEX_LEAN, f"model_instructions_file={_toml(str(path))}"):
                command += ["-c", setting]
        for key, value in server.items():
            command += ["-c", f"mcp_servers.awsherlock.{key}={value}"]
        if self.model:
            command += ["--model", self.model]
        return [*command, "-"]

    def read(self, lines: Iterator[str]) -> Answer:
        text, stopped, tokens = "", None, 0
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            self._answered = True
            kind, item = event.get("type"), event.get("item")
            item = item if isinstance(item, dict) else {}
            if kind == "item.started" and item.get("type") == "mcp_tool_call" and self.on_tool:
                arguments = item.get("arguments")
                self.on_tool(
                    str(item.get("tool")), arguments if isinstance(arguments, dict) else {}
                )
            elif kind == "item.completed" and item.get("type") == "agent_message":
                text = str(item.get("text") or "")
                if self.on_text and text:
                    self.on_text(text)  # Codex hands out whole messages, not pieces of them.
            elif kind == "turn.completed" and isinstance(event.get("usage"), dict):
                usage = event["usage"]
                tokens = sum(
                    value
                    for name in ("input_tokens", "output_tokens")
                    if isinstance(value := usage.get(name), int)
                )
            elif kind == "turn.failed":
                stopped = "Codex stopped before it finished. Your plan's limit may be reached."
        return Answer(text, stopped, 0, tokens, self.source)


class KiroAgent(SubscriptionAgent):
    """Written from Kiro's documentation; see the design for what was not tested."""

    program = "kiro-cli"
    source = "Kiro plan"

    def command(self, folder: Path) -> list[str]:
        program, *arguments = server_command(self.session, folder, max_scans=self.session.max_scans)
        server = {"command": program, "args": arguments}
        # This agent sees no built-in tools, so it cannot read files or run commands.
        files = {
            "settings/mcp.json": {"mcpServers": {"awsherlock": server}},
            "agents/awsherlock.json": {
                "name": "awsherlock",
                "tools": ["@awsherlock"],
                "includeMcpJson": True,
            },
        }
        for name, content in files.items():
            path = folder / ".kiro" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(content), encoding="utf-8")
        command = [*self._program, "chat", "--v3", "--no-interactive", "--require-mcp-startup"]
        command += ["--agent", "awsherlock", "--trust-tools=@awsherlock", "--wrap", "never"]
        return [*command, "--model", self.model] if self.model else command

    def read(self, lines: Iterator[str]) -> Answer:
        written = text = ""
        for line in lines:
            written += line
            text = _TERMINAL_CODES.sub("", written).strip().removeprefix("> ")
            if self.on_text and text:
                self.on_text(text)
        return Answer(text, None, 0, 0, self.source)


AGENTS = {"codex": CodexAgent, "kiro": KiroAgent}
# Always the same words: the question itself never becomes part of a command line.
_FETCH = (
    "Call the awsherlock tool read_question. It returns my question and how to answer it. "
    "Then save your answer with the awsherlock tool save_answer."
)


class ClaudeCode(SubscriptionAgent):
    """Open Claude Code with a question. The person watches, and leaves when it has answered."""

    program = "claude"
    source = "Claude Code"

    def ask(self, question: str) -> Answer:
        self.session.begin_question()
        with shared_folder(self.session) as folder:
            write_question(folder, self._prompt(question))
            options = ["--model", self.model] if self.model else []
            _run_claude(self._program, self.session, folder, [_FETCH, *options])
            text = read_answer(folder)
        if text is None:
            return Answer(
                "", "Claude Code was closed before it saved an answer.", 0, 0, self.source
            )
        self._past.append((question, text))
        return Answer(text, None, 0, 0, self.source)


def open_claude(session: AgentSession) -> int:
    """Hand the terminal to the user's own Claude Code with the read-only tools attached."""
    program = find_program("claude")
    session.begin_question()
    with shared_folder(session) as folder:
        return _run_claude(program, session, folder)


def _run_claude(
    program: list[str], session: AgentSession, folder: Path, first: Sequence[str] = ()
) -> int:
    command, *arguments = server_command(session, folder)
    config = folder / "claude-mcp.json"
    config.write_text(
        json.dumps({"mcpServers": {"awsherlock": {"command": command, "args": arguments}}}),
        encoding="utf-8",
    )
    # The options below take every word that follows, so the question comes before them.
    options = ["--mcp-config", str(config), "--allowedTools", "mcp__awsherlock"]
    # Ctrl+C belongs to Claude Code while it has the terminal.
    previous = signal.signal(signal.SIGINT, lambda number, frame: None)
    try:
        return subprocess.run([*program, *first, *options]).returncode
    except OSError:
        raise AgentError("Claude Code could not be started.") from None
    finally:
        signal.signal(signal.SIGINT, previous)
