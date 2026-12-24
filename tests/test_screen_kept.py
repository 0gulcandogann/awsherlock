"""Going on with the last scan: only after a clear yes, and gone after a no."""

import json
import os
import time

import pytest

from awsherlock.screen import kept, night, views
from awsherlock.snapshot import read_snapshot
from test_screen import DEMO, aws, screen  # noqa: F401 - aws is a fixture for every test here


def files():
    folder = night.SETTINGS.with_name("scans")
    return sorted(path.name for path in folder.glob("*")) if folder.exists() else []


@screen()
async def test_nothing_is_kept_without_a_yes(screen):
    await screen.enter("/scan")
    assert files() == []
    await screen.enter("/last")
    assert "No scan is kept. Type /keep on" in screen.page()
    await screen.enter("/keep")
    page = " ".join(screen.page().split())
    assert "Keeping the last scan is off" in page and "account IDs and resource names" in page
    assert files() == [] and not kept.is_on()


@screen()
async def test_a_kept_scan_is_there_next_time_and_can_be_compared(screen):
    app = screen.app
    await screen.enter("/scan")
    await screen.enter("/keep on")  # What is on the page already is kept too.
    assert len(files()) == 1
    found = [item.finding.id for item in app.items]
    app.use_scope(app.profile, list(app.regions))  # As after a new start.
    assert app.scans == []
    await screen.enter("/clear")
    assert "/last scan, just now" in " ".join(str(app.query_one("#keys").render()).split())
    await screen.enter("/last")
    page = " ".join(screen.page().split())
    assert [item.finding.id for item in app.items] == found and "This scan of account" in page
    assert app.session.can_scan
    await screen.enter("/scan")
    await screen.enter("/diff")
    assert "the scan before" in screen.page()


@screen()
async def test_no_deletes_what_was_kept_and_leaves_the_theme(screen):
    night.remember(True)
    await screen.enter("/keep on")
    await screen.enter("/scan")
    assert len(files()) == 1
    await screen.enter("/keep off")
    assert files() == [] and "what was kept is deleted" in " ".join(screen.page().split())
    assert not night.SETTINGS.with_name("scans").exists()
    assert night.remembered()  # Another choice in the same file.
    await screen.enter("/scan")
    assert files() == []


@screen()
async def test_a_saved_snapshot_is_never_mixed_with_a_profile(screen):
    await screen.enter("/keep on")
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/last")
    assert "Type /profile and a name first" in " ".join(screen.page().split())
    await screen.enter("/keep on")
    assert files() == []


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(night, "SETTINGS", tmp_path / "home" / "screen.json")


def test_profiles_have_their_own_scan_and_any_name(home):
    snapshot = read_snapshot(DEMO)
    assert kept.turn(True)
    assert kept.save("prod/../../eu", [snapshot]) and kept.save(None, [snapshot, snapshot])
    assert len(files()) == 2 and all(name.endswith(".json") for name in files())
    assert len(kept.load("prod/../../eu")) == 1 and len(kept.load(None)) == 2
    assert kept.load("other") == [] and kept.age("other", time.time()) is None
    assert kept.load(None)[0].to_dict() == snapshot.to_dict()
    if os.name == "posix":
        path = next(night.SETTINGS.with_name("scans").glob("*"))
        assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("content", ["", "{", "[1]", "null", json.dumps([{"schema_version": 9}])])
def test_an_unusable_file_is_as_good_as_none(home, content):
    kept.turn(True)
    kept.save(None, [read_snapshot(DEMO)])
    next(night.SETTINGS.with_name("scans").glob("*")).write_text(content, encoding="utf-8")
    assert kept.load(None) == []


def test_a_home_that_cannot_be_written_is_said(tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(night, "SETTINGS", blocker / "screen.json")
    assert not kept.turn(True) and not kept.is_on()
    assert not kept.save(None, [read_snapshot(DEMO)])


@pytest.mark.parametrize(
    "seconds,text",
    [
        (0, "just now"),
        (59, "just now"),
        (60, "1 minute ago"),
        (7_300, "2 hours ago"),
        (90_000, "1 day ago"),
        (900_000, "10 days ago"),
    ],
)
def test_ages(seconds, text):
    assert views.ago(seconds) == text
