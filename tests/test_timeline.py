"""Since when a finding has been there: only as much as the scans can tell."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json

import pytest

from awsherlock.agent.session import AgentSession
from awsherlock.collectors.common import CollectionIssue
from awsherlock.screen import night, sessions, timeline, views
from awsherlock.snapshot import read_snapshot
from test_screen import DEMO, aws, screen

__all__ = ["aws"]
ACCOUNT = "000000000000"
ROLE = "AWSH-IAM-001", "", "example-webhook-role"
NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)


def scan(days_ago, *, without=(), region="eu-central-1", services=None, broken=()):
    """The demo scan at another time, without some resources or services."""
    snapshot = read_snapshot(DEMO)
    data = replace(
        snapshot.metadata,
        scan_id=f"{days_ago}-{region}-{services}",
        started_at=NOW - timedelta(days=days_ago),
        region=region,
    )
    kept = {}
    for name, result in snapshot.services.items():
        if services is not None and name not in services:
            continue
        resources = [entry for entry in result.resources if entry.resource_id not in without]
        issues = result.issues
        if name in broken:
            issues = [CollectionIssue(name, "list", "denied")]
        kept[name] = replace(result, resources=resources, issues=issues)
    return AgentSession(snapshot=replace(snapshot, metadata=data, services=kept)).scans["scan-1"]


def story(key=ROLE):
    return next((entry for entry in timeline.stories(ACCOUNT) if entry.key == key), None)


def test_the_first_scan_knows_only_a_lower_limit():
    timeline.add([scan(10)])
    timeline.add([scan(0)])
    found = story()
    assert found.state == timeline.OPEN and not found.exact and found.marks == ("seen", "seen")
    assert "at least 10 days" in views.since_text(found, NOW)


def test_an_earlier_scan_without_it_makes_the_day_exact():
    timeline.add([scan(12, without=["example-webhook-role"])])
    timeline.add([scan(10)])
    timeline.add([scan(3)])
    found = story()
    assert found.exact and found.since == NOW - timedelta(days=10)
    assert views.since_text(found, NOW).endswith(", 10 days")


def test_it_is_gone_only_after_a_scan_that_looked():
    timeline.add([scan(9)])
    timeline.add([scan(6, services=["lambda"])])  # Says nothing about IAM.
    assert story().state == timeline.OPEN and len(story().marks) == 1
    timeline.add([scan(5, without=["example-webhook-role"], broken=["iam"])])
    assert story().state == timeline.UNCLEAR and story().marks[-1] == "unknown"
    timeline.add([scan(4, without=["example-webhook-role"])])
    found = story()
    assert found.state == timeline.GONE and found.gone == NOW - timedelta(days=4)
    timeline.add([scan(1)])
    found = story()
    assert found.state == timeline.OPEN and found.before == 1 and found.exact
    assert found.since == NOW - timedelta(days=1)


def test_a_check_that_is_new_says_nothing_about_older_scans():
    timeline.add([scan(9, without=["example-webhook-role"])])
    timeline.add([scan(1)])
    path = next(night.SETTINGS.with_name("timeline").iterdir())
    content = json.loads(path.read_text(encoding="utf-8"))
    content["notes"][0]["checks"].remove("AWSH-IAM-001")  # It came with a later version.
    path.write_text(json.dumps(content), encoding="utf-8")
    assert not story().exact and story().marks == ("unknown", "seen")


def test_another_region_tells_nothing_about_a_function():
    url = "AWSH-LAMBDA-001", "eu-central-1", "example-webhook-handler"
    timeline.add([scan(5)])
    timeline.add([scan(1, region="us-east-1", without=[url[2], ROLE[2]])])
    assert story(url).state == timeline.OPEN and len(story(url).marks) == 1
    assert story().state == timeline.GONE  # IAM is the same in every region.


def test_regions_of_one_scan_are_one_moment_and_a_scan_is_noted_once():
    pair = [scan(5), scan(5, region="us-east-1")]
    timeline.add(pair)
    timeline.add(pair)
    assert len(timeline.notes(ACCOUNT)) == 2 and len(story().marks) == 1


def test_only_so_many_notes_stay(monkeypatch):
    monkeypatch.setattr(timeline, "MOST", 3)
    for days in (9, 8, 7, 6):
        timeline.add([scan(days)])
    assert len(timeline.notes(ACCOUNT)) == 3 and story().since == NOW - timedelta(days=8)


@pytest.mark.parametrize("text", ["{", "[]", '{"schema_version": 1, "notes": [{}]}'])
def test_a_damaged_file_is_as_good_as_none(text):
    timeline.add([scan(1)])
    next(night.SETTINGS.with_name("timeline").iterdir()).write_text(text, encoding="utf-8")
    assert timeline.notes(ACCOUNT) == [] and timeline.stories(ACCOUNT) == []
    assert timeline.add([scan(0)]) and len(timeline.notes(ACCOUNT)) == 1


def test_notes_have_no_evidence_and_no_account_in_the_name():
    timeline.add([scan(1)])
    path = next(night.SETTINGS.with_name("timeline").iterdir())
    text = path.read_text(encoding="utf-8")
    assert ACCOUNT not in path.name and "evidence" not in text and "arn:aws" not in text


async def show(screen, *scans):
    """Put scans of AWS on the page, as /scan does."""
    screen.app.snapshot_name = None
    for one in scans:
        session = AgentSession(snapshot=one.snapshot)
        screen.app.set_session(session)
        screen.app.scans = list(session.scans.values())
        screen.app.keep_session(scans=True)
    screen.app.refresh_status()


@screen()
async def test_the_page_lists_open_and_gone_and_opens_one(screen):
    night.write_setting("keep", True)
    await screen.enter("/region eu-central-1")
    await show(screen, scan(12), scan(3, without=["example-batch-role"]))
    await screen.enter("/history")
    page = " ".join(screen.page().split())
    assert "2 scans since 2026-12-13" in page and "7 open" in page and "1 gone" in page
    assert page.index("Open") < page.index("Gone") and "example-batch-role" in page
    gone = [entry for entry in screen.app.items if entry.story.state == timeline.GONE]
    assert [entry.item for entry in gone] == [None] and gone[0] is screen.app.items[-1]
    await screen.enter("1")
    assert "Since" in screen.page() and "at least" in screen.page()
    await screen.enter("/fix 1")
    await screen.enter(str(len(screen.app.items)))
    assert "does not have this finding" in " ".join(screen.page().split())


@screen()
async def test_nothing_is_noted_without_a_yes_and_off_deletes(screen):
    folder = night.SETTINGS.with_name("timeline")
    await screen.enter("/region eu-central-1")
    await show(screen, scan(3))
    assert not folder.exists()
    await screen.enter("/history")
    assert "/keep on begins with this one" in " ".join(screen.page().split())
    await screen.enter("/keep on")
    assert len(timeline.notes(ACCOUNT)) == 1
    await screen.enter("/history")
    assert "This is the first scan that is noted" in " ".join(screen.page().split())
    await screen.enter("/keep off")
    assert not folder.exists()


@screen()
async def test_sessions_from_before_are_noted_once(screen):
    night.write_setting("keep", True)
    old = scan(20)
    record = sessions.Session(account=ACCOUNT, findings=8)
    assert sessions.save(record, [old.snapshot])
    await screen.enter("/region eu-central-1")
    await show(screen, scan(1))
    await screen.enter("/history")
    assert len(timeline.notes(ACCOUNT)) == 2 and not timeline.wants_sessions(ACCOUNT)
    assert "at least" in screen.page()


@screen()
async def test_opened_files_are_not_noted(screen):
    night.write_setting("keep", True)
    await screen.enter("/history")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/history")
    assert "Opened files are not noted" in " ".join(screen.page().split())
    assert timeline.notes(ACCOUNT) == []


@screen()
async def test_more_goes_on_in_a_long_history(screen, monkeypatch):
    monkeypatch.setattr(views, "PAGE", 5)
    night.write_setting("keep", True)
    await screen.enter("/region eu-central-1")
    await show(screen, scan(1))
    await screen.enter("/history")
    assert "3 more. Type /more" in " ".join(screen.page().split())
    await screen.enter("/clear")
    await screen.enter("/more")
    assert "AWSH-S3-003" in screen.page() and "more. Type" not in screen.page()
