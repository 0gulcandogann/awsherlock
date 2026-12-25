"""Run Claude on Amazon Bedrock or the Anthropic API with the session's read-only tools.

This is the only module that imports the optional Anthropic SDK.
"""

from collections.abc import Callable, Iterable, Sequence
import functools
import json
import logging
import os
from typing import Any

import anthropic
from anthropic import (
    Anthropic,
    AnthropicBedrock,
    BetaFallbackState,
    BetaRefusalFallbackMiddleware,
    beta_tool,
)
from anthropic.lib.tools import ToolError
from botocore.exceptions import BotoCoreError
import httpx2

from awsherlock.agent.answer import Answer
from awsherlock.agent.prompt import SYSTEM_PROMPT
from awsherlock.agent.session import AgentError, AgentSession
from awsherlock.agent.tools import build_tools, scan_summaries

# On Bedrock, Opus 5.6 needs 30-day prompt retention turned on for the account and has no
# EU profile, so there it is opt-in.
_BEDROCK_MODEL = "claude-opus-5-5"
_ANTHROPIC_MODEL = "claude-opus-5-6"
_FALLBACK_MODEL = "claude-opus-4-8"
_JP_REGIONS = {"ap-northeast-1", "ap-northeast-3"}
_AU_REGIONS = {"ap-southeast-2", "ap-southeast-4"}
_REPLY_TOKENS = 16_000
_REMEMBERED = 6  # Answers of an earlier session.

# Without a handler, Python prints the SDK's tool tracebacks to the user's terminal.
logging.getLogger("anthropic").addHandler(logging.NullHandler())


def model_prefix(region: str) -> str:
    """Choose the inference profile that keeps requests in the region's geography."""
    if region.startswith("eu-"):
        return "eu"
    if region.startswith(("us-east-", "us-west-")):
        return "us"
    if region in _JP_REGIONS:
        return "jp"
    return "au" if region in _AU_REGIONS else "global"


def default_model(region: str | None) -> str:
    """Region is the Bedrock region, or None for the Anthropic API."""
    if region is None:
        return _ANTHROPIC_MODEL
    return f"{model_prefix(region)}.anthropic.{_BEDROCK_MODEL}"


def create_client(
    *, profile: str | None, region: str | None, **options: Any
) -> Anthropic | AnthropicBedrock:
    """Use the provider's normal credentials. A declined question is retried on Opus 4.8."""
    if region is None:
        options["middleware"] = [BetaRefusalFallbackMiddleware([{"model": _FALLBACK_MODEL}])]
        try:
            return Anthropic(**options)
        except anthropic.AnthropicError as error:
            raise AgentError(_error_text(error, bedrock=False)) from None
    fallback = f"{model_prefix(region)}.anthropic.{_FALLBACK_MODEL}"
    if os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
        profile = None  # As in the AWS SDKs, a Bedrock API key wins; the client rejects both.
    return AnthropicBedrock(
        aws_profile=profile,
        aws_region=region,
        middleware=[BetaRefusalFallbackMiddleware([{"model": fallback}])],
        **options,
    )


def _error_text(error: Exception, *, bedrock: bool) -> str:
    """Explain the failure without the response body, which can name accounts and roles."""
    if not bedrock:
        return _anthropic_error_text(error)
    if isinstance(error, (anthropic.AuthenticationError, anthropic.PermissionDeniedError)):
        return (
            "Amazon Bedrock denied the request. Check that your AWS sign-in is current, that it "
            "allows bedrock:InvokeModel, and that the account has access to the model."
        )
    if isinstance(error, (anthropic.NotFoundError, anthropic.BadRequestError)):
        return (
            "Amazon Bedrock rejected the request. The model may not be available in this region "
            "or account; try another one with --model or --model-region."
        )
    if isinstance(error, anthropic.RateLimitError):
        return "Amazon Bedrock is limiting requests for this account. Try again later."
    if isinstance(error, anthropic.APIStatusError):
        return f"Amazon Bedrock returned an error (HTTP {error.status_code}). Try again later."
    if isinstance(error, (anthropic.APIConnectionError, httpx2.HTTPError)):
        return "Could not reach Amazon Bedrock. Check your network and --model-region."
    return "Could not sign in to Amazon Bedrock with your AWS credentials."


def _anthropic_error_text(error: Exception) -> str:
    if isinstance(error, anthropic.NotFoundError):
        return "The Anthropic API does not offer this model to your account; try --model."
    if isinstance(error, anthropic.BadRequestError):
        return (
            "The Anthropic API rejected the request. Check --model, your credit balance and "
            "your organization's data retention setting."
        )
    if isinstance(error, anthropic.RateLimitError):
        return "The Anthropic API is limiting requests for this account. Try again later."
    if isinstance(error, (anthropic.APIConnectionError, httpx2.HTTPError)):
        return "Could not reach the Anthropic API. Check your network."
    if isinstance(error, anthropic.APIStatusError) and error.status_code not in (401, 403):
        return f"The Anthropic API returned an error (HTTP {error.status_code}). Try again later."
    return "Could not sign in to the Anthropic API. Run ant auth login, or set ANTHROPIC_API_KEY."


def _reporting_errors(tool: Callable[..., str]) -> Callable[..., str]:
    @functools.wraps(tool)
    def run(*args: Any, **kwargs: Any) -> str:
        try:
            return tool(*args, **kwargs)
        except AgentError as error:
            raise ToolError(str(error)) from None
        except Exception as error:
            raise ToolError(f"The tool failed ({type(error).__name__}).") from None

    return run


class AgentLoop:
    """One conversation. History only grows, so prompt caching keeps working."""

    def __init__(
        self,
        session: AgentSession,
        client: Anthropic | AnthropicBedrock,
        *,
        model: str,
        max_turns: int = 15,
        max_tokens: int = 200_000,
        on_tool: Callable[[str, dict], None] | None = None,
        on_text: Callable[[str], None] | None = None,
    ) -> None:
        self.session = session
        self.client = client
        self.model = model
        self.max_turns = max_turns
        self.max_tokens = max_tokens
        self.on_tool = on_tool
        self.on_text = on_text
        self._tools = [beta_tool(_reporting_errors(tool)) for tool in build_tools(session)]
        self._system = [
            {"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}
        ]
        # The SDK's fallback for declined questions cannot read a stream in Bedrock's format.
        self._streams = not isinstance(client, AnthropicBedrock)
        self._history: list[dict] = []
        self._cached_block: dict | None = None
        self._fallback = BetaFallbackState()

    def remember(self, past: Iterable[Sequence[str]]) -> None:
        """Go on with a conversation from an earlier session."""
        for question, answer in list(past)[-_REMEMBERED:]:
            told = {"role": "assistant", "content": answer}
            self._history = [*self._history, self._question(question), told]

    def ask(self, question: str) -> Answer:
        """Answer one question. A question that fails or stops leaves no history."""
        self.session.begin_question()
        try:
            with self._fallback:
                return self._run(question)
        except (
            anthropic.AnthropicError,
            BotoCoreError,
            RuntimeError,
            TypeError,
            httpx2.HTTPError,  # The connection broke while the answer was coming in.
        ) as error:
            bedrock = isinstance(self.client, AnthropicBedrock)
            raise AgentError(_error_text(error, bedrock=bedrock)) from None

    def _question(self, question: str) -> dict:
        if self._history:
            return {"role": "user", "content": question}
        facts = {
            "allowed_regions": list(self.session.regions),
            "can_scan": self.session.can_scan,
            "existing_scans": scan_summaries(self.session),
            "can_read_workflows": self.session.workflow_root is not None,
        }
        return {
            "role": "user",
            "content": [
                {"type": "text", "text": f"Session: {json.dumps(facts, sort_keys=True)}"},
                {"type": "text", "text": question},
            ],
        }

    def _run(self, question: str) -> Answer:
        history = [*self._history, self._question(question)]
        runner = self.client.beta.messages.tool_runner(
            model=self.model,
            max_tokens=_REPLY_TOKENS,
            system=self._system,
            tools=self._tools,
            messages=history,
            output_config={"effort": "medium"},
            stream=self._streams,
        )
        turns = tokens = 0
        text = ""
        try:
            for item in runner:
                message = self._follow(item) if self._streams else item
                turns += 1
                usage = message.usage
                tokens += (
                    usage.input_tokens
                    + (usage.cache_creation_input_tokens or 0)
                    + usage.output_tokens
                )
                text = "\n\n".join(block.text for block in message.content if block.type == "text")
                if self.on_text is not None and text and not self._streams:
                    self.on_text(text)
                if message.stop_reason != "tool_use":
                    stopped = _stop_text(message.stop_reason)
                    if stopped is None:
                        history.append({"role": "assistant", "content": message.content})
                        self._history = history
                    return Answer(text, stopped, turns, tokens)
                if turns >= self.max_turns:
                    stopped = f"Stopped at the limit of {self.max_turns} model turns."
                    return Answer(text, stopped, turns, tokens)
                if tokens >= self.max_tokens:
                    stopped = f"Stopped at the limit of {self.max_tokens:,} tokens."
                    return Answer(text, stopped, turns, tokens)
                if self.on_tool is not None:
                    for block in message.content:
                        if block.type == "tool_use":
                            self.on_tool(block.name, dict(block.input))
                results = runner.generate_tool_call_response()
                self._move_cache_breakpoint(results["content"][-1])
                history += [{"role": "assistant", "content": message.content}, results]
        finally:
            runner.close()
        raise AgentError("The model stopped without an answer.")

    def _follow(self, stream: Any) -> Any:
        """Hand on the text while the model writes it."""
        written = ""
        for piece in stream.text_stream:
            self.session.go_on()  # Leaving closes the stream, so the model stops writing.
            written += piece
            if self.on_text is not None:
                self.on_text(written)
        return stream.get_final_message()

    def _move_cache_breakpoint(self, block: dict) -> None:
        """Bedrock allows four breakpoints: keep one on the prompt and one on the newest result."""
        if self._cached_block is not None:
            self._cached_block.pop("cache_control", None)
        block["cache_control"] = {"type": "ephemeral"}
        self._cached_block = block


def _stop_text(reason: str | None) -> str | None:
    if reason in ("end_turn", "stop_sequence"):
        return None
    if reason == "refusal":
        return (
            "The model declined this question. Rephrase it, or use awsherlock scan, "
            "which does not need a model."
        )
    if reason == "max_tokens":
        return "The answer was cut off at the reply length limit."
    return "The model stopped before it finished the answer."
