"""New releases: when AWSherlock looks for them, what it believes and how it installs them."""

import io
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from awsherlock import __version__, updates
from awsherlock.cli import app


@pytest.fixture(autouse=True)
def place(monkeypatch, tmp_path):
    """An ordinary installation in an empty folder, with nothing remembered."""
    for name in (updates.OFF, "CI"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(updates, "STATE", tmp_path / "state" / "update.json")
    monkeypatch.setattr(updates, "is_working_copy", lambda: False)
    monkeypatch.setattr(updates.sys, "prefix", str(tmp_path / "awsherlock"))
    (tmp_path / "awsherlock").mkdir()
    return tmp_path / "awsherlock"


def answer(monkeypatch, body):
    asked = []

    def urlopen(url, headers, timeout):
        asked.append((url, headers))
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())

    monkeypatch.setattr(updates, "urlopen", urlopen)
    return asked


def release(version, **more):
    return {"info": {"version": version, "requires_python": ">=3.11", **more}}


@pytest.mark.parametrize(
    "version,than,newer",
    [
        ("0.13.0", "0.12.1", True),
        ("0.12.10", "0.12.9", True),
        ("1.0.0", "0.99.0", True),
        ("0.12.1", "0.12.1", False),
        ("0.9.0", "0.12.1", False),
        ("0.13.0rc1", "0.12.1", False),
        ("", "0.12.1", False),
        ("0.13.0", "unknown", False),
    ],
)
def test_versions_are_compared_as_numbers(version, than, newer):
    assert updates.is_newer(version, than) is newer


@pytest.mark.parametrize(
    "body",
    [
        OSError("offline"),
        TimeoutError(),
        b"<html>sign in to this network</html>",
        b"[]",
        {},
        {"info": None},
        release(None),
        release("9.9.9\x1b[31m"),
        release("9.9.9; rm -rf"),
        release("99.0.0", yanked=True),
        release("99.0.0", requires_python=">=9.1"),
    ],
)
def test_unclear_answers_are_ignored(monkeypatch, body):
    answer(monkeypatch, body)
    assert updates.fetch_latest() is None and updates.available() is None


def test_a_new_version_is_asked_about_once_a_day_and_pypi_learns_nothing(monkeypatch):
    asked = answer(monkeypatch, release("99.0.0"))
    now = 1_800_000_000.0
    monkeypatch.setattr(updates, "time", lambda: now)
    assert updates.available() == "99.0.0" and updates.available() == "99.0.0"
    assert len(asked) == 1
    assert asked[0] == ("https://pypi.org/pypi/awsherlock/json", {"User-Agent": "awsherlock"})
    monkeypatch.setattr(updates, "time", lambda: now + 25 * 3600)
    updates.available()
    monkeypatch.setattr(updates, "time", lambda: now - 3600)  # The clock was set back.
    updates.available()
    assert len(asked) == 3


def test_an_old_answer_is_asked_again_after_four_hours(monkeypatch):
    asked = answer(monkeypatch, release(__version__))
    now = 1_800_000_000.0
    monkeypatch.setattr(updates, "time", lambda: now)
    assert updates.available() is None
    asked = answer(monkeypatch, release("99.0.0"))  # The release comes out a minute later.
    monkeypatch.setattr(updates, "time", lambda: now + 4 * 3600 - 1)
    assert updates.available() is None and asked == []
    monkeypatch.setattr(updates, "time", lambda: now + 4 * 3600)
    assert updates.available() == "99.0.0" and len(asked) == 1
    monkeypatch.setattr(updates, "time", lambda: now + 27 * 3600)
    assert updates.available() == "99.0.0" and len(asked) == 1  # Known: once a day is enough.


def test_notice_ends_after_the_update_and_survives_a_broken_file(monkeypatch):
    asked = answer(monkeypatch, release(__version__))
    assert updates.available() is None and len(asked) == 1
    updates.STATE.write_text("{broken")
    assert updates.available() is None and len(asked) == 2


@pytest.mark.parametrize("name", [updates.OFF, "CI"])
def test_automation_and_people_who_said_no_never_ask(monkeypatch, name):
    asked = answer(monkeypatch, release("99.0.0"))
    monkeypatch.setenv(name, "1")
    assert updates.available() is None and asked == []


def programs(monkeypatch, *found):
    monkeypatch.setattr(updates.shutil, "which", lambda name: name if name in found else None)


@pytest.mark.parametrize(
    "marker,found,release,install",
    [
        ("pipx_metadata.json", ["pipx", "uv"], "pipx upgrade", "pipx runpip awsherlock install"),
        (
            "pipx_metadata.json",
            ["py"],
            "py -m pipx upgrade",
            "py -m pipx runpip awsherlock install",
        ),
        (
            "uv-receipt.toml",
            ["uv"],
            "uv pip install --python PYTHON --upgrade",
            "uv pip install --python PYTHON",
        ),
    ],
)
def test_update_follows_the_way_it_was_installed(
    monkeypatch, place, marker, found, release, install
):
    (place / marker).write_text("{}")
    programs(monkeypatch, *found)
    monkeypatch.setattr(updates.importlib.util, "find_spec", lambda name: None)
    release = [sys.executable if part == "PYTHON" else part for part in release.split()]
    assert updates.update_commands() == [[*release, "awsherlock"]]
    assert updates.by_hand().startswith("uv tool" if marker.startswith("uv") else "pipx")
    start = [sys.executable if part == "PYTHON" else part for part in install.split()]
    assert updates.update_commands(main=True) == [
        [*start, "--force-reinstall", "--no-deps", updates.MAIN],
        [*start, "awsherlock"],  # New dependencies of main are never left out.
    ]


def test_plain_environments_use_pip_or_uv(monkeypatch):
    programs(monkeypatch, "uv", "pipx")
    monkeypatch.setattr(updates.importlib.util, "find_spec", lambda name: object())
    pip = [sys.executable, "-m", "pip", "install"]
    assert updates.update_commands() == [[*pip, "--upgrade", "awsherlock"]]
    monkeypatch.setattr(updates.importlib.util, "find_spec", lambda name: None)
    uv = ["uv", "pip", "install", "--python", sys.executable]
    assert updates.update_commands() == [[*uv, "--upgrade", "awsherlock"]]
    programs(monkeypatch)
    with pytest.raises(updates.UpdateError, match="No installer"):
        updates.update_commands()


def test_working_copy_is_left_alone(monkeypatch):
    monkeypatch.setattr(updates, "is_working_copy", lambda: True)
    with pytest.raises(updates.UpdateError, match="git pull"):
        updates.update_commands()


@pytest.mark.parametrize(
    "option,installer,after,latest,code,said",
    [
        ("--update", None, "99.0.0", None, 0, f"from {__version__} to 99.0.0"),
        ("--update", None, __version__, __version__, 0, "no newer release"),
        ("--update", None, __version__, None, 0, "could not be asked"),
        ("--update", None, __version__, "99.0.0", 1, "is still installed"),
        ("--update-main", None, __version__, None, 0, "from GitHub main"),
        ("--update", subprocess.CalledProcessError(1, "pip"), "", None, 1, "did not finish"),
        ("--update", OSError(), "", None, 1, "did not finish"),
        ("--update", KeyboardInterrupt(), "", None, 130, "cancelled"),
    ],
)
def test_update_says_what_really_happened(
    monkeypatch, option, installer, after, latest, code, said
):
    monkeypatch.setenv("PYTHONHOME", "another Python")
    ran = []

    def run(command, **options):
        assert "PYTHONHOME" not in options.pop("env")
        ran.append((command, options))
        if installer is not None:
            raise installer
        return SimpleNamespace(stdout=f"{after}\n")

    monkeypatch.setattr(updates.subprocess, "run", run)
    monkeypatch.setattr(updates, "update_commands", lambda main: [["install", str(main)]])
    monkeypatch.setattr(updates, "fetch_latest", lambda: latest)
    result = CliRunner().invoke(app, [option], env={"COLUMNS": "200"})
    assert result.exit_code == code and said in " ".join(result.output.split())
    # The installer writes to the terminal itself, so nothing it says is hidden.
    assert ran[0] == (["install", str(option == "--update-main")], {"check": True})


@pytest.mark.parametrize("locked", [False, True])
def test_nothing_changes_when_windows_holds_the_launcher(monkeypatch, place, locked):
    launcher = place / "Scripts" / "awsherlock.exe"
    launcher.parent.mkdir()
    launcher.write_text("program")
    ran = []

    def run(command, **options):
        ran.append(command)
        return SimpleNamespace(stdout="99.0.0")

    def refuse(self, new):
        raise PermissionError

    monkeypatch.setattr(updates.subprocess, "run", run)
    monkeypatch.setattr(updates, "update_commands", lambda main: [["install"]])
    if locked:
        monkeypatch.setattr(updates.Path, "rename", refuse)
        with pytest.raises(updates.UpdateError, match="Run: .*pip install --upgrade awsherlock"):
            updates.update()
        with pytest.raises(updates.UpdateError, match="--force-reinstall .*@main"):
            updates.update(main=True)
        assert ran == []
    else:
        assert "99.0.0" in updates.update() and ran[0] == ["install"]
    assert [file.name for file in launcher.parent.iterdir()] == ["awsherlock.exe"]


def test_leaving_the_screen_to_update_runs_the_update(monkeypatch):
    done = []
    monkeypatch.setattr("awsherlock.cli.opens_screen", lambda: True)
    monkeypatch.setattr("awsherlock.cli.update_installation", lambda: done.append(True))
    for value, expected in ((None, []), ("update", [True])):
        monkeypatch.setattr("awsherlock.screen.app.run_screen", lambda start, value=value: value)
        assert CliRunner().invoke(app, []).exit_code == 0
        assert done == expected


def remember(version, seconds_ago=0):
    updates.STATE.parent.mkdir(exist_ok=True)
    text = json.dumps({"checked": updates.time() - seconds_ago, "latest": version})
    updates.STATE.write_text(text, encoding="utf-8")


def test_update_never_knows_less_than_the_notice(monkeypatch):
    """After a release some servers of PyPI still answer with the version before."""
    remember("99.0.0")
    assert updates.available() == "99.0.0"
    answer(monkeypatch, release(__version__))
    assert updates.newest() == "99.0.0"
    answer(monkeypatch, release("99.1.0"))
    assert updates.newest() == "99.1.0"
    monkeypatch.setattr(updates, "fetch_latest", lambda: None)  # No connection now.
    assert updates.newest() == "99.1.0"


def test_a_release_that_was_taken_back_is_forgotten(monkeypatch):
    remember("99.0.0", seconds_ago=2 * 3600)
    answer(monkeypatch, release(__version__))
    assert updates.newest() == __version__
    assert updates.available() is None  # The notice is gone too.


def test_a_release_that_is_still_on_its_way_is_no_failure(monkeypatch):
    monkeypatch.setattr(updates, "update_commands", lambda main: [["installer"]])
    monkeypatch.setattr(updates, "_check_launcher", lambda main: None)
    monkeypatch.setattr(updates.subprocess, "run", lambda command, **options: None)
    monkeypatch.setattr(updates, "installed_version", lambda: __version__)
    remember("99.0.0")
    answer(monkeypatch, release(__version__))
    with pytest.raises(updates.NotThereYet, match="PyPI is still handing out 99.0.0"):
        updates.update()
    result = CliRunner().invoke(app, ["--update"])
    assert result.exit_code == 1
    assert "failed" not in result.output.lower() and "few minutes" in result.output
