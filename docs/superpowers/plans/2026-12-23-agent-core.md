# Agent Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `awsherlock agent "question"` answers from AWSherlock scans, with cited check IDs.

**Architecture:** Plain Python tool functions wrap existing snapshot, evaluation and lead code over an in-memory session. The Anthropic SDK's tool runner drives them against Amazon Bedrock. Code, not the model, prints coverage gaps and checks citations.

**Tech Stack:** Python 3.11+, Typer, Rich, `anthropic[bedrock]>=1.17,<2` as an optional extra.

**Spec:** [2026-12-23-agent-core-design.md](../specs/2026-12-23-agent-core-design.md)

## Global Constraints

- Read-only: no tool may write to disk, run a command or call a non-collector AWS API.
- Only `agent/loop.py` imports `anthropic`, and only when an agent question runs.
- Limits per question: 15 turns, 3 scans, 200,000 tokens (new input plus output).
- Default model: Claude Opus 5.5; refusal fallback: Claude Opus 4.8.
- CI never calls a model or AWS.
- Ruff and Black clean at line length 100.

## Review Focus

- A Lambda URL and its role scanned with `--regions` must still produce a Lead (Task 1).
- Expired or missing AWS sign-in must give a short error, not a traceback (Task 3, 4).
- A follow-up question after a stopped one must still work (Task 3).
- A question answered from a reused scan must still show that scan's gaps (Task 1, 4).
- Terminal control characters in the model's answer must not reach the terminal (Task 4).

### Task 1: Session and tools

**Files:** Create `src/awsherlock/agent/{__init__,session,tools}.py`, `tests/test_agent_tools.py`

**Interfaces - produces:**
- `AgentError(Exception)`: message is safe to show to the model and the user.
- `Scan(scan_id: str, snapshot: Snapshot, report: Report)`
- `AgentSession(*, context: ScanContext | None = None, regions: Sequence[str] = (), snapshot: Snapshot | None = None, max_scans: int = 3)` with `begin_question()`, `run_scan(services: list[str], regions: list[str] | None) -> list[Scan]`, `get(scan_id: str) -> Scan`, `gaps() -> list[str]`, `scans: dict[str, Scan]`, `explained: set[str]`, `can_scan: bool`
- `build_tools(session: AgentSession) -> list[Callable[..., str]]`

- [ ] Write tests: seven tools (six with a snapshot); every tool returns JSON; findings page at 50 with a total; a region outside the session is refused; the fourth scan in one question is refused and `begin_question()` resets it; an identical scan is reused; the synthetic Lambda snapshot yields a Lead; `gaps()` covers reused scans; an unknown scan ID raises `AgentError`.
- [ ] Run `pytest tests/test_agent_tools.py`; expect import failure. Implement. Run again; expect pass. Commit.

### Task 2: Citations

**Files:** Create `src/awsherlock/agent/citations.py`, `tests/test_agent_citations.py`

**Interfaces - produces:** `check_citations(answer: str, session: AgentSession) -> Citations` with `unbacked: tuple[str, ...]` and `explained_only: tuple[str, ...]`

- [ ] Write tests: a reported check ID and Lead pattern pass; an invented ID is unbacked; an ID seen only through `describe_check` is explained only; matching ignores case.
- [ ] Run; expect failure. Implement. Run; expect pass. Commit.

### Task 3: Model loop

**Files:** Create `src/awsherlock/agent/{loop,prompt}.py`, `tests/test_agent_loop.py`

**Interfaces - produces:**
- `default_model(region: str) -> str`, `model_prefix(region: str) -> str`
- `create_client(*, profile: str | None, region: str, http_client=None) -> AnthropicBedrock`
- `Answer(text: str, stopped: str | None, turns: int, tokens: int)`; `stopped` is `None` when answered
- `AgentLoop(session, client, *, model: str, max_turns: int = 15, max_tokens: int = 200_000, on_tool: Callable[[str, dict], None] | None = None)` with `ask(question: str) -> Answer`

- [ ] Write tests with a mock HTTP transport: answer after a tool call; two tools in one turn return one user message; a tool error is sent as `is_error`; turn and token limits stop; refusal uses the fallback; double refusal stops; 403 and missing credentials raise `AgentError`; history rolls back after a stopped question; the system prompt and tools are byte-identical between requests; at most four cache breakpoints.
- [ ] Run; expect failure. Implement. Run; expect pass. Commit.

### Task 4: Command

**Files:** Create `src/awsherlock/agent/command.py`, `tests/test_agent_command.py`; modify `src/awsherlock/cli.py`, `src/awsherlock/help.py`

**Interfaces - produces:** `run_agent(question: str | None, *, profile, regions, snapshot_path, expect_account, model, model_profile, model_region, max_turns) -> int`, the exit code

- [ ] Write tests: answer on stdout and progress on stderr; gaps and unbacked IDs printed by code; privacy line first; missing extra gives the install command and exit 1 without importing the SDK for other commands; `--snapshot` with `--profile` alone does not open an AWS session; conversation ends on `exit` and end of input; Ctrl+C exits 130; control characters are escaped.
- [ ] Run; expect failure. Implement. Run; expect pass. Commit.

### Task 5: Packaging, CI and docs

**Files:** Modify `pyproject.toml`, `.github/workflows/ci.yml`, `.github/scripts/release.py`, `README.md`, `docs/architecture.md`, `docs/changelog.md`

- [ ] Add the `agent` extra. In CI, run the suite without it, then install it and run `tests/test_agent_*.py`. Require the agent modules in release artifacts. Document use, permissions, privacy, cost and limits.
- [ ] Run the full suite, lint, build and installed smoke test. Commit.
