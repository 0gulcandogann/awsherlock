"""The model loop runs against scripted Bedrock responses; no network or AWS calls."""

import json
from pathlib import Path
import sys

import pytest

pytest.importorskip("anthropic")
import anthropic  # noqa: E402
import httpx2  # noqa: E402

from awsherlock.agent.loop import AgentLoop, create_client, default_model  # noqa: E402
from awsherlock.agent.session import AgentError, AgentSession, Stopped  # noqa: E402
from awsherlock.snapshot import read_snapshot  # noqa: E402

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"
MODEL = "eu.anthropic.claude-opus-5-5"


def reply(*content, stop="end_turn", tokens=100, **extra):
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": list(content),
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": tokens, "output_tokens": 10},
        **extra,
    }


def text(value):
    return {"type": "text", "text": value}


def use(name, identifier="toolu_1", **arguments):
    return {"type": "tool_use", "id": identifier, "name": name, "input": arguments}


REFUSAL = reply(stop="refusal", stop_details={"type": "refusal", "category": "cyber"})


def events(answer):
    """A finished reply as the events of a stream, its text in pieces of four characters."""
    yield {"type": "message_start", "message": {**answer, "content": [], "stop_reason": None}}
    for index, block in enumerate(answer["content"]):
        if block["type"] == "text":
            start = {"type": "text", "text": ""}
            words = block["text"]
            pieces = [words[at : at + 4] for at in range(0, len(words), 4)]
            deltas = [{"type": "text_delta", "text": piece} for piece in pieces]
        else:
            start = {**block, "input": {}}
            deltas = [{"type": "input_json_delta", "partial_json": json.dumps(block["input"])}]
        yield {"type": "content_block_start", "index": index, "content_block": start}
        for delta in deltas:
            yield {"type": "content_block_delta", "index": index, "delta": delta}
        yield {"type": "content_block_stop", "index": index}
    ending = {key: answer.get(key) for key in ("stop_reason", "stop_sequence", "stop_details")}
    yield {"type": "message_delta", "delta": ending, "usage": answer["usage"]}
    yield {"type": "message_stop"}


class Bedrock:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []
        self.urls = []

    def __call__(self, request):
        self.urls.append(str(request.url))
        self.requests.append(json.loads(request.content))
        answer = self.replies.pop(0)
        if isinstance(answer, int):
            return httpx2.Response(answer, json={"message": "account 123456789012 denied"})
        if self.requests[-1].get("stream"):
            lines = (f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events(answer))
            kind = {"content-type": "text/event-stream"}
            return httpx2.Response(200, headers=kind, content=(line.encode() for line in lines))
        return httpx2.Response(200, json=answer)


@pytest.fixture
def make(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic")

    def build(*replies, **options):
        server = Bedrock(*replies)
        client = create_client(
            profile=None,
            region="eu-west-1",
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(server)),
            max_retries=0,
        )
        session = AgentSession(snapshot=read_snapshot(DEMO))
        return AgentLoop(session, client, model=MODEL, **options), server

    return build


@pytest.mark.parametrize(
    ("region", "prefix"),
    [
        ("eu-central-1", "eu"),
        ("us-east-1", "us"),
        ("ap-northeast-1", "jp"),
        ("ap-southeast-2", "au"),
        ("sa-east-1", "global"),
        ("ap-south-1", "global"),
    ],
)
def test_default_model_stays_in_the_region_geography(region, prefix):
    assert default_model(region) == f"{prefix}.anthropic.claude-opus-5-5"


def test_answer_after_a_tool_call(make):
    calls = []
    loop, server = make(
        reply(use("list_findings", scan_id="scan-1"), stop="tool_use"),
        reply(text("Fix it [AWSH-LAMBDA-001].")),
        on_tool=lambda name, arguments: calls.append((name, arguments)),
    )
    answer = loop.ask("What first?")
    assert answer.text == "Fix it [AWSH-LAMBDA-001]." and answer.stopped is None
    assert answer.turns == 2 and answer.tokens == 220
    assert calls == [("list_findings", {"scan_id": "scan-1"})]
    result = server.requests[1]["messages"][-1]["content"][0]
    assert result["type"] == "tool_result" and "AWSH-LAMBDA-001" in json.dumps(result)
    assert "eu.anthropic.claude-opus-5-5" in server.urls[0]


def test_parallel_tools_return_in_one_user_message(make):
    loop, server = make(
        reply(
            use("list_leads", "toolu_1", scan_id="scan-1"),
            use("get_coverage", "toolu_2", scan_id="scan-1"),
            stop="tool_use",
        ),
        reply(text("Done.")),
    )
    loop.ask("Leads?")
    last = server.requests[1]["messages"][-1]
    assert last["role"] == "user"
    assert [block["tool_use_id"] for block in last["content"]] == ["toolu_1", "toolu_2"]


def test_expected_and_invalid_tool_errors_reach_the_model_briefly(make):
    loop, server = make(
        reply(use("list_findings", scan_id="scan-9"), stop="tool_use"),
        reply(use("get_finding", scan_id="scan-1", index="many"), stop="tool_use"),
        reply(text("Recovered.")),
    )
    assert loop.ask("Try").text == "Recovered."
    first = server.requests[1]["messages"][-1]["content"][0]
    assert first["is_error"] and "Unknown scan ID" in json.dumps(first)
    second = server.requests[2]["messages"][-1]["content"][0]
    assert second["is_error"] and "Traceback" not in json.dumps(second)


def test_prefix_is_stable_and_cached(make):
    loop, server = make(
        reply(use("list_leads", scan_id="scan-1"), stop="tool_use"),
        reply(use("get_coverage", scan_id="scan-1"), stop="tool_use"),
        reply(text("One.")),
        reply(text("Two.")),
    )
    loop.ask("First")
    loop.ask("Second")
    for request in server.requests:
        assert request["system"] == server.requests[0]["system"]
        assert request["tools"] == server.requests[0]["tools"]
        assert 1 <= json.dumps(request).count('"cache_control"') <= 4
    assert server.requests[0]["system"][0]["cache_control"]
    questions = [m for m in server.requests[3]["messages"] if m["role"] == "user"]
    assert "First" in json.dumps(questions[0]) and "Second" in json.dumps(questions[-1])


def test_turn_limit_stops_and_the_next_question_still_works(make):
    loop, server = make(
        reply(use("list_leads", scan_id="scan-1"), stop="tool_use"),
        reply(use("list_leads", scan_id="scan-1"), stop="tool_use"),
        reply(text("Fresh.")),
        max_turns=2,
    )
    answer = loop.ask("Loop")
    assert answer.turns == 2 and "2 model turns" in answer.stopped
    assert loop.ask("Again").text == "Fresh."
    assert len(server.requests[2]["messages"]) == 1


def test_token_limit_ignores_cached_input(make):
    cached = reply(use("list_leads", scan_id="scan-1"), stop="tool_use", tokens=10)
    cached["usage"]["cache_read_input_tokens"] = 900_000
    loop, _ = make(
        cached,
        reply(use("list_leads", scan_id="scan-1"), stop="tool_use", tokens=5_000),
        max_tokens=1_000,
    )
    answer = loop.ask("Expensive")
    assert answer.turns == 2 and "1,000 tokens" in answer.stopped


def test_refusal_falls_back_to_the_second_model(make):
    loop, server = make(REFUSAL, reply(text("Answered."), model="claude-opus-4-8"))
    answer = loop.ask("Risky?")
    assert answer.text == "Answered." and answer.stopped is None
    assert "eu.anthropic.claude-opus-4-8" in server.urls[1]


def test_double_refusal_points_to_the_plain_scan(make):
    loop, _ = make(REFUSAL, REFUSAL)
    answer = loop.ask("Risky?")
    assert "declined" in answer.stopped and "awsherlock scan" in answer.stopped


def test_cut_off_answer_is_reported(make):
    loop, _ = make(reply(text("Half an"), stop="max_tokens"))
    answer = loop.ask("Long")
    assert answer.text == "Half an" and "cut off" in answer.stopped


@pytest.mark.parametrize(
    ("status", "hint"),
    [
        (403, "bedrock:InvokeModel"),
        (404, "--model"),
        (400, "--model"),
        (429, "later"),
        (500, "500"),
    ],
)
def test_bedrock_errors_are_short_and_hide_the_body(make, status, hint):
    loop, _ = make(status)
    with pytest.raises(AgentError, match=hint) as caught:
        loop.ask("Hello")
    assert "123456789012" not in str(caught.value)


def test_missing_credentials_are_explained(make, monkeypatch):
    loop, _ = make(reply(text("unused")))
    monkeypatch.setattr("boto3.Session.get_credentials", lambda self: None)
    with pytest.raises(AgentError, match="credentials"):
        loop.ask("Hello")


def test_bedrock_api_key_in_the_environment_wins_over_a_profile(monkeypatch):
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "synthetic")
    client = create_client(profile="production", region="eu-west-1")
    assert client.api_key == "synthetic" and client.aws_profile is None


@pytest.fixture
def make_anthropic(monkeypatch, tmp_path):
    for name in ("API_KEY", "AUTH_TOKEN", "PROFILE", "BASE_URL"):
        monkeypatch.delenv(f"ANTHROPIC_{name}", raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path))

    def build(*replies, key="synthetic"):
        if key:
            monkeypatch.setenv("ANTHROPIC_API_KEY", key)
        server = Bedrock(*replies)
        client = create_client(
            profile=None,
            region=None,
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(server)),
            max_retries=0,
        )
        session = AgentSession(snapshot=read_snapshot(DEMO))
        return AgentLoop(session, client, model=default_model(None)), server

    return build


def test_anthropic_api_answers_with_the_same_tools(make_anthropic):
    loop, server = make_anthropic(
        reply(use("list_leads", scan_id="scan-1"), stop="tool_use"), reply(text("Done."))
    )
    assert loop.ask("Leads?").text == "Done."
    assert server.urls[0].startswith("https://api.anthropic.com/v1/messages")
    assert server.requests[0]["model"] == "claude-opus-5-6"
    assert len(server.requests[0]["tools"]) == 8


def test_anthropic_refusal_falls_back(make_anthropic):
    loop, server = make_anthropic(REFUSAL, reply(text("Answered."), model="claude-opus-4-8"))
    assert loop.ask("Risky?").text == "Answered."
    assert server.requests[1]["model"] == "claude-opus-4-8"


@pytest.mark.parametrize(
    ("status", "hint"),
    [(401, "ant auth login"), (404, "--model"), (400, "credit"), (429, "later"), (529, "529")],
)
def test_anthropic_errors_are_short(make_anthropic, status, hint):
    loop, _ = make_anthropic(status)
    with pytest.raises(AgentError, match=hint) as caught:
        loop.ask("Hello")
    assert "Bedrock" not in str(caught.value) and "123456789012" not in str(caught.value)


def test_missing_anthropic_credentials_are_explained(make_anthropic):
    with pytest.raises(AgentError, match="ant auth login"):
        make_anthropic(reply(text("unused")), key=None)[0].ask("Hello")


def test_failed_question_leaves_no_history(make):
    loop, server = make(500, reply(text("Fine.")))
    with pytest.raises(AgentError):
        loop.ask("Broken")
    loop.ask("Working")
    assert "Broken" not in json.dumps(server.requests[1])


def test_the_answer_is_handed_on_while_it_is_written(make_anthropic):
    loop, server = make_anthropic(
        reply(text("Looking."), use("list_leads", scan_id="scan-1"), stop="tool_use"),
        reply(text("Fix the role first.")),
    )
    seen = []
    loop.on_text = seen.append
    assert loop.ask("Leads?").text == "Fix the role first."
    assert seen == ["Look", "Looking.", "Fix ", "Fix the ", "Fix the role", "Fix the role fir"] + [
        "Fix the role first."
    ]
    assert all(request["stream"] for request in server.requests)


def test_bedrock_hands_on_whole_messages_and_keeps_its_fallback(make):
    loop, server = make(
        reply(text("Looking."), use("list_leads", scan_id="scan-1"), stop="tool_use"),
        REFUSAL,
        reply(text("Done.")),
    )
    seen = []
    loop.on_text = seen.append
    assert loop.ask("Leads?").text == "Done." and seen == ["Looking.", "Done."]
    assert all("stream" not in url for url in server.urls)


def test_leaving_in_the_middle_of_an_answer_stops_the_model(make_anthropic):
    loop, _ = make_anthropic(reply(text("word " * 200)), reply(text("Next.")))
    seen = []

    def hear(written):
        seen.append(written)
        loop.session.stopping.set()

    loop.on_text = hear
    with pytest.raises(Stopped):
        loop.ask("Long?")
    assert seen == ["word"]
    loop.session.stopping.clear()
    loop.on_text = None
    assert loop.ask("Again?").text == "Next."  # Nothing of the stopped question is left.


def test_a_connection_that_breaks_in_the_answer_is_explained(make_anthropic, monkeypatch):
    loop, _ = make_anthropic(reply(text("never seen")))
    whole = events

    def broken(answer):
        yield from list(whole(answer))[:2]
        raise httpx2.ReadError("reset by 10.0.0.1")

    monkeypatch.setattr(sys.modules[__name__], "events", broken)
    with pytest.raises(AgentError, match="network") as caught:
        loop.ask("Hello")
    assert "10.0.0.1" not in str(caught.value)
