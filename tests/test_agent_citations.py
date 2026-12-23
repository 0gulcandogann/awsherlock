"""Cited IDs are compared with scan results by code, not by the model."""

import json
from pathlib import Path

import pytest

from awsherlock.agent.citations import check_citations
from awsherlock.agent.session import AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.snapshot import read_snapshot

DEMO = Path(__file__).resolve().parents[1] / "examples/demo-investigation-snapshot.json"


@pytest.fixture
def session():
    return AgentSession(snapshot=read_snapshot(DEMO))


def test_reported_checks_and_leads_are_backed(session):
    answer = "Fix it [AWSH-LAMBDA-001], [awsh-lambda-002]; lead LAMBDA-URL-BROAD-ROLE."
    result = check_citations(answer, session)
    assert result.unbacked == () and result.explained_only == ()


def test_invented_and_unreported_ids_are_listed_once(session):
    answer = "AWSH-KMS-002 and AWSH-FAKE-999, again AWSH-KMS-002, STALE-BROAD-IAM-ROLE."
    result = check_citations(answer, session)
    assert result.unbacked == ("AWSH-FAKE-999", "AWSH-KMS-002", "STALE-BROAD-IAM-ROLE")


def test_looked_up_check_is_explained_not_found(session):
    describe = {tool.__name__: tool for tool in build_tools(session)}["describe_check"]
    assert json.loads(describe(check_id="awsh-kms-002"))["Check"] == "AWSH-KMS-002"
    result = check_citations("AWSH-KMS-002 looks at key policies.", session)
    assert result.unbacked == () and result.explained_only == ("AWSH-KMS-002",)


def test_answer_without_ids_has_nothing_to_check(session):
    result = check_citations("Nothing to report.", session)
    assert result.unbacked == () and result.explained_only == ()
