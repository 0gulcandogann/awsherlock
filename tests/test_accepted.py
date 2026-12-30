"""Findings a person lives with for now: out of the list, and nowhere else."""

from datetime import date, datetime, timedelta, timezone
import json
import os

import pytest

from awsherlock import accepted
from awsherlock.agent.session import AgentSession
from awsherlock.agent.tools import build_tools
from awsherlock.compliance import benchmark
from awsherlock.leads import investigation_leads
from awsherlock.screen import views
from awsherlock.snapshot import read_snapshot
from awsherlock.suppressions import SuppressionError
from test_screen import DEMO, aws, screen

__all__ = ["aws"]


def scans():
    return list(AgentSession(snapshot=read_snapshot(DEMO)).scans.values())


def change(**values):
    data = json.loads(accepted.FILE.read_text(encoding="utf-8"))
    data["suppressions"][0].update(values)
    accepted.FILE.write_text(json.dumps(data), encoding="utf-8")


def test_only_the_list_changes():
    before = scans()[0]
    first = views.ordered_findings([before])[0].finding
    entry = accepted.accept(first, "public on purpose")
    assert (
        entry["expires_on"]
        == (datetime.now(timezone.utc).date() + timedelta(days=accepted.DAYS)).isoformat()
    )
    after = scans()[0]
    listed = views.ordered_findings([after])
    assert len(listed) == len(before.report.findings) - 1
    assert first.to_dict() not in [item.finding.to_dict() for item in listed]
    [mine] = views.ordered_findings([after], accepted=True)
    assert mine.finding.to_dict() == first.to_dict()
    assert mine.accepted["reason"] == "public on purpose"
    assert after.report.findings == before.report.findings
    assert after.report.incomplete == before.report.incomplete
    assert benchmark([after.report]) == benchmark([before.report])
    leads = [investigation_leads(scan.snapshot, report=scan.report) for scan in (before, after)]
    assert leads[0]["leads"] == leads[1]["leads"]


def test_a_new_reason_replaces_the_old_one_and_undo_removes_it():
    finding = scans()[0].report.findings[0]
    accepted.accept(finding, "one")
    entry = accepted.accept(finding, "two", 7)
    assert [old["reason"] for old in accepted.entries()] == ["two"]
    accepted.take_back(entry)
    assert accepted.entries() == [] and scans()[0].report.suppression_audit is None


def test_it_comes_back_after_its_last_day():
    accepted.accept(scans()[0].report.findings[0], "for now")
    today = datetime.now(timezone.utc).date()
    change(expires_on=today.isoformat())
    assert len(views.ordered_findings(scans(), accepted=True)) == 1
    change(expires_on=(today - timedelta(days=1)).isoformat())
    assert views.ordered_findings(scans(), accepted=True) == []
    assert accepted.ran_out(accepted.entries()[0])


@pytest.mark.parametrize(
    "other",
    [{"account_id": "111122223333"}, {"region": "ap-south-1"}, {"resource_id": "another"}],
)
def test_it_counts_only_for_the_same_account_region_and_resource(other):
    accepted.accept(scans()[0].report.findings[0], "for now")
    change(**other)
    [scan] = scans()
    assert views.ordered_findings([scan], accepted=True) == []
    # The report of this scan says nothing about another account or region.
    assert (scan.report.suppression_audit is None) == ("resource_id" not in other)


def test_a_damaged_file_hides_nothing_and_is_not_replaced():
    accepted.FILE.write_text("{", encoding="utf-8")
    [scan] = scans()
    assert len(views.ordered_findings([scan])) == len(scan.report.findings)
    with pytest.raises(SuppressionError):
        accepted.accept(scan.report.findings[0], "for now")
    assert accepted.FILE.read_text(encoding="utf-8") == "{"


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such file modes")
def test_only_the_owner_can_read_the_file():
    accepted.accept(scans()[0].report.findings[0], "for now")
    assert accepted.FILE.stat().st_mode & 0o777 == 0o600


def test_a_model_learns_the_reason_but_not_who_wrote_it():
    entry = accepted.accept(scans()[0].report.findings[0], "for now")
    session = AgentSession(snapshot=read_snapshot(DEMO))
    tools = {tool.__name__: tool for tool in build_tools(session)}
    rows = json.loads(tools["list_findings"]("scan-1"))["findings"]
    assert rows[0]["accepted"] == {"reason": "for now", "until": entry["expires_on"]}
    costs = {row["check_id"]: row["correction_cost"] for row in rows}
    assert (
        "NAT gateway costs" in costs["AWSH-EC2-005"]
        and costs["AWSH-IAM-001"] == "no charge is known"
    )
    assert "owner" not in json.dumps(rows) and all("accepted" not in row for row in rows[1:])


@screen()
async def test_accept_list_and_take_back(screen):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/accept 1 public on purpose")
    [entry] = accepted.entries()
    assert entry["reason"] == "public on purpose" and entry["expires_on"] in screen.page()
    assert "7 findings" in screen.page() or len(screen.app.known()[0]) == 7
    await screen.enter("/clear")
    await screen.enter("/findings")
    assert len(screen.app.items) == 7 and "1 more finding you accepted" in screen.page()
    await screen.enter("/clear")
    await screen.enter("/accept")
    page = screen.page()
    assert "Accepted findings" in page and "public on purpose" in page and "● accepted" in page
    await screen.enter("1")
    assert "public on purpose" in screen.page() and "AWSH-LAMBDA-001" in screen.page()
    await screen.enter("/accept undo 1")
    assert accepted.entries() == [] and len(screen.app.known()[0]) == 8


@screen()
async def test_numbers_stay_while_the_list_is_open(screen):
    await screen.enter(f"/open {DEMO}")
    second, third = (screen.app.items[place].finding for place in (1, 2))
    begun = datetime.now(timezone.utc).date()
    await screen.enter("/accept 2 30d known")
    await screen.enter("/accept 3 known too")
    kept = accepted.entries()
    assert [entry["check_id"] for entry in kept] == [second.id, third.id]
    day = date.fromisoformat(kept[0]["expires_on"]) - timedelta(days=30)
    assert begun <= day <= datetime.now(timezone.utc).date()  # Midnight can pass in between.
    await screen.enter("/accept undo 2")
    assert [entry["check_id"] for entry in accepted.entries()] == [third.id]


@pytest.mark.parametrize(
    ("line", "says"),
    [
        ("/accept 1", "Say why"),
        ("/accept 99 why", "Name a number from /findings"),
        ("/accept x why", "Name a number from /findings"),
        ("/accept undo 1", "That one is not accepted"),
        ("/accept undo", "Name a number from /accept"),
        ("/accept 1 0d why", "Choose 1 to 365 days"),
        ("/accept 1 " + "x" * 201, "200 letters"),
    ],
)
def test_what_is_missing_is_said(line, says):
    @screen()
    async def ask(screen):
        await screen.enter(f"/open {DEMO}")
        await screen.enter(line)
        assert says in " ".join(screen.page().split()) and not accepted.FILE.exists()

    ask()


@screen()
async def test_leads_cannot_be_accepted_and_a_scan_is_needed(screen):
    await screen.enter("/accept 1 why")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("/accept 1 why")
    assert "Only findings of a scan" in screen.page() and not accepted.FILE.exists()


@screen()
async def test_the_page_says_that_the_file_is_damaged(screen):
    accepted.FILE.write_text("{", encoding="utf-8")
    await screen.enter(f"/open {DEMO}")
    assert len(screen.app.items) == 8 and "every finding is listed" in " ".join(
        screen.page().split()
    )


@screen()
async def test_the_menu_waits_for_the_reason(screen):
    await screen.enter(f"/open {DEMO}")
    screen.app.set_prompt("/accept ")
    await screen.pilot.pause()
    await screen.pilot.press("down", "enter")
    assert screen.app.query_one("#prompt").value == "/accept 1 "
