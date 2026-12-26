"""What is left without the screen: one help page, hints, and commands for other programs."""

from io import StringIO
import json
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from awsherlock.branding import terminal_text
from awsherlock.cli import app
from awsherlock.screen.commands import COMMANDS
from awsherlock import help as pages
from awsherlock.screen import theme
from awsherlock.terminal import Console, note, problem

ROOT = Path(__file__).resolve().parents[1]
DEMO = str(ROOT / "examples/demo-investigation-snapshot.json")
WIDE = {"COLUMNS": "160"}
ON_THE_SCREEN = {command for command, _ in COMMANDS}


def run(*arguments, **options):
    return CliRunner().invoke(app, list(arguments), env=WIDE, **options)


@pytest.fixture
def person(monkeypatch):
    monkeypatch.setattr("awsherlock.cli.opens_screen", lambda: True)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(
        "awsherlock.cli.create_scan_context", lambda **options: pytest.fail("AWS was asked")
    )


def test_help_names_the_screen_and_no_hidden_command():
    text = run("--help").output
    for command, _ in pages._ON_THE_SCREEN:
        assert command in text and command.split()[0] in ON_THE_SCREEN
    for word in ("mcp", "awsherlock scan", "awsherlock cicd", "--update-main"):
        assert word not in text
    assert not any(line.endswith(" ") for line in text.splitlines())


@pytest.mark.parametrize("command", ["scan", "cicd", "mcp"])
def test_commands_for_programs_explain_every_option(command):
    text = " ".join(run(command, "--help").output.split())
    info = typer.main.get_command(app).commands[command]
    assert info.hidden and info.help in text
    for option in info.params:
        if not getattr(option, "hidden", False) and option.opts[0].startswith("--"):
            assert max(option.opts, key=len) in text
    assert " VALUE" not in text  # Every option says what to write.


@pytest.mark.parametrize("command", [*pages._MOVED, *pages._GONE])
def test_older_commands_say_where_they_are(command):
    result = run(command, "facts.json", "--output", "json")
    assert result.exit_code == 2 and result.stdout == ""
    place = pages._MOVED.get(command)
    assert place is None or place in result.stderr
    assert place is None or place in ON_THE_SCREEN | {"a question"}


@pytest.mark.parametrize("command", [["scan"], ["scan", DEMO], ["cicd", str(ROOT)]])
def test_a_person_gets_the_screen_and_not_json(person, command):
    result = run(*command)
    assert result.exit_code == 2 and result.stdout == ""
    assert f"Then type /{command[0]}" in result.stderr


def test_ci_and_files_get_json(person, monkeypatch, tmp_path):
    path = tmp_path / "findings.json"
    assert run("scan", DEMO, "--report-file", str(path)).exit_code == 1
    saved = json.loads(path.read_text(encoding="utf-8"))
    monkeypatch.setenv("CI", "true")
    result = run("scan", DEMO)
    assert result.exit_code == 1 and json.loads(result.stdout) == saved


@pytest.mark.parametrize(
    "arguments",
    [
        ["scan", "organization"],
        ["scan", "--output", "html"],
        ["scan", "--output", "console"],
        ["scan", DEMO, "--profile", "x"],
        ["scan", DEMO, "--save-snapshot", "new.json"],
        ["scan", "--save-snapshot", "same.json", "--report-file", "same.json"],
        ["cicd", ".", "--output", "console"],
        ["--doctor", "--update"],
        ["--doctor", "scan"],
    ],
)
def test_unclear_wishes_stop_before_aws(monkeypatch, arguments):
    monkeypatch.setattr(
        "awsherlock.cli.create_scan_context", lambda **options: pytest.fail("AWS was asked")
    )
    result = run(*arguments)
    assert result.exit_code == 2 and "Problem" in result.stderr and "--help" in result.stderr


def test_older_switches_of_scripts_still_work():
    result = run("scan", DEMO, "--no-progress", "--no-banner", "--color", "never")
    assert result.exit_code == 1 and json.loads(result.stdout)["summary"]["findings"] == 8


@pytest.mark.parametrize(
    "arguments,problem_text",
    [
        (["scan", DEMO, "--services", "rds"], "does not have all of these services"),
        (["scan", DEMO, "--expect-account", "111122223333"], "account"),
        (["scan", "missing.json"], "read or write a file: missing.json"),
    ],
)
def test_a_saved_scan_that_does_not_fit(arguments, problem_text):
    result = run(*arguments)
    assert result.exit_code == 1 and result.stdout == "" and problem_text in result.stderr


def printed(call, monkeypatch, **options):
    file = StringIO()
    if "encoding" in options:
        monkeypatch.setattr(Console, "encoding", options.pop("encoding"))
    options = {"width": 60, "force_terminal": True, "color_system": "truecolor", **options}
    monkeypatch.setattr("awsherlock.terminal.Console", lambda **_: Console(file=file, **options))
    call()
    return file.getvalue()


def test_lines_are_safe_and_in_line_where_they_wrap(monkeypatch):
    text = printed(
        lambda: problem("bad \x1b[2J [red]name[/red] " + "word " * 20, ("awsherlock", "opens it")),
        monkeypatch,
        color_system=None,
    )
    assert "\x1b" not in text and "\\x1b[2J [red]name[/red]" in text
    lines = text.splitlines()
    assert len(lines) > 2 and all(line.startswith("  ") and line == line.rstrip() for line in lines)
    assert terminal_text("a\nb") == "a\\nb"


def test_colors_are_the_readable_ones_and_signs_fit_the_encoding(monkeypatch):
    text = printed(lambda: note("quiet"), monkeypatch)
    assert "38;2;133;123;146" in text  # The muted color for any background.
    red, green, blue = (int(theme.MUTED[i : i + 2], 16) for i in (1, 3, 5))
    assert f"38;2;{red};{green};{blue}" not in text
    plain = printed(lambda: note("● – … ▁█ ü"), monkeypatch, encoding="ascii", color_system=None)
    assert plain == "  * - . 18 ?\n"


@pytest.mark.parametrize("option", ["--report-file", "--save-snapshot"])
def test_a_wrong_folder_is_said_before_the_scan(option, monkeypatch, tmp_path):
    def scanned(**_):
        raise AssertionError("AWS was asked")

    monkeypatch.setattr("awsherlock.cli.create_scan_context", scanned)
    result = run("scan", "--report-file", str(tmp_path / "ok.json"), option, "no-folder/x.json")
    assert result.exit_code == 2 and "There is no folder no-folder" in " ".join(
        result.stderr.replace("│", " ").split()
    )
