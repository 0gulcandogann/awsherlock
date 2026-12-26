"""The page must not mislead: about filters, what was not read, and what /fix is about."""

import pytest

from awsherlock.scanner import DEFAULT_SERVICES, SERVICES, parse_services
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
    assert "Not read: rds, guardduty" in page and "/scan all reads all 22 services" in page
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
