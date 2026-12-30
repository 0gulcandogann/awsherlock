"""The page must not mislead: about filters, what was not read, and what /fix is about."""

from dataclasses import replace

import pytest

from awsherlock.registry import SERVICE_SPECS
from awsherlock.scanner import DEFAULT_SERVICES, SERVICES, parse_services
from awsherlock.screen import app as screen_app, views
from test_screen import DEMO, aws, screen

__all__ = ["aws"]


def words(screen):
    return " ".join(screen.page().split())


async def fresh(screen, line):
    await screen.enter("/clear")
    await screen.enter(line)
    return words(screen)


@screen(size=(120, 60))
async def test_a_filter_knows_regions_checks_and_names(screen):
    await screen.enter(f"/open {DEMO}")
    for word, number in (
        ("eu-central-1", 6),
        ("global", 2),
        ("awsh-s3-003", 1),
        ("webhook", 3),
        ("medium example-demo", 2),
        ("high", 4),
    ):
        page = await fresh(screen, f"/findings {word}")
        found = [item.finding for item in screen.app.items]
        assert f"Findings, {word}" in page and len(found) == number, (word, len(found))


@screen(size=(120, 60))
async def test_an_unknown_word_is_not_called_secure(screen):
    await screen.enter(f"/open {DEMO}")
    before = list(screen.app.items)
    page = await fresh(screen, "/findings hihg")
    assert "Did you mean high?" in page and "No findings" not in page
    assert screen.app.items == before  # The numbers still belong to the list from before.
    assert "ecs was not scanned" in await fresh(screen, "/findings ecs")
    assert "No findings" in await fresh(screen, "/findings critical")  # Known, and none.


@screen(size=(120, 60))
async def test_fix_does_not_go_back_to_an_older_lead(screen):
    await screen.enter("/demo")
    for command in ("/load", "/cicd"):
        await screen.enter("/leads")
        await screen.enter("1")
        assert "update-function-url-config" in await fresh(screen, "/fix")
        await screen.enter(command)
        await screen.enter("1")
        page = await fresh(screen, "/fix")
        assert "commands for findings and leads only" in page and "aws lambda" not in page


@screen(size=(120, 60))
async def test_a_scan_says_what_it_did_not_read(screen, aws):
    await screen.enter("/scan")
    page = words(screen)
    assert (
        "Not read: rds, guardduty" in page
        and f"/scan all reads all {len(SERVICES)} services" in page
    )
    assert "Not read: rds" in await fresh(screen, "/coverage")
    assert "Not read" not in await fresh(screen, "/coverage iam")
    assert "Not read" not in await fresh(screen, "/scan iam")  # Somebody chose that.
    await fresh(screen, "/scan all")
    assert aws.scans[-1][1] == list(SERVICES)


@screen(size=(120, 60))
async def test_a_saved_scan_cannot_be_scanned_again(screen):
    await screen.enter(f"/open {DEMO}")
    page = await fresh(screen, "/coverage")
    assert "Not read:" in page and "/scan all" not in page


def test_all_is_every_service():
    assert parse_services("all") == parse_services(" ALL ") == list(SERVICES)
    assert parse_services(None) == list(DEFAULT_SERVICES)
    with pytest.raises(ValueError):
        parse_services("iam,all")


def crowded(screen, number=8):
    """The demo scan with one check that many roles share, and an instance with a name."""
    scan = screen.app.scans[0]
    one = next(f for f in scan.report.findings if f.id == "AWSH-IAM-001")
    for place in range(number):
        name = f"copy-{place}"
        about = {"resource_id": name, "resource_arn": f"arn:aws:iam::000000000000:role/{name}"}
        scan.report.findings.append(replace(one, id="AWSH-IAM-003", **about))
    ec2 = scan.snapshot.services["ec2"].resources
    index = next(i for i, item in enumerate(ec2) if item.resource_type == "instance")
    ec2[index] = replace(ec2[index], data={**ec2[index].data, "name": "shop-bastion"})
    screen.app._known = ((), [], 0, 0)
    return ec2[index].resource_id


@screen(size=(120, 60))
async def test_many_findings_of_one_check_share_a_row(screen):
    await screen.enter(f"/open {DEMO}")
    crowded(screen)
    page = await fresh(screen, "/findings")
    (place,) = [n for n, i in enumerate(screen.app.items, 1) if isinstance(i, views.GroupItem)]
    assert (
        "8 resources: copy-0, copy-1 and 6 more" in page and "● 12 high" in page
    )  # Every one counts.
    assert "several findings" in await fresh(screen, f"/accept {place} later")
    page = await fresh(screen, str(place))
    assert "Findings, awsh-iam-003" in page and len(screen.app.items) == 8
    await fresh(screen, "/accept 1 known")
    await fresh(screen, "/findings high")
    page = await fresh(screen, str(len(screen.app.items)))
    assert "Findings, high awsh-iam-003" in page and len(screen.app.items) == 7


@screen(size=(120, 60))
async def test_a_resource_shows_the_name_people_gave_it(screen):
    await screen.enter(f"/open {DEMO}")
    identifier = crowded(screen)
    page = await fresh(screen, "/findings bastion")
    assert f"shop-bastion ({identifier})" in page and len(screen.app.items) == 2
    assert f"shop-bastion ({identifier})" in await fresh(screen, "1")


def test_what_the_internet_may_reach_comes_first():
    assert {check.split("-")[1] for check in views._FROM_OUTSIDE} >= {"S3", "EC2", "LAMBDA", "SQS"}
    known = {check.identifier for spec in SERVICE_SPECS for check in spec.checks}
    assert views._FROM_OUTSIDE <= known


@screen()
async def test_the_particles_rest_when_nobody_types(screen, monkeypatch):
    app, moved = screen.app, []
    monkeypatch.setattr(app.backdrop, "advance", moved.append)
    app._touched -= screen_app.REST + 1
    app.drift()
    assert moved == []
    await screen.pilot.press("a")
    app._rest = 0
    app.drift()
    assert len(moved) >= 1
