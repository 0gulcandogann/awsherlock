"""What the screen and the tool server share, without any SDK of a model."""

import subprocess
import sys

from typer.testing import CliRunner

from awsherlock.cli import app


def test_missing_package_shows_the_repair_command(monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    result = CliRunner().invoke(app, ["mcp"])
    assert result.exit_code == 1 and "pipx install --force awsherlock" in result.stderr


def test_other_commands_never_import_the_optional_sdks():
    code = (
        "import sys; from awsherlock.cli import app; import awsherlock.agent.command; "
        "sys.exit(any(name.split('.')[0] in {'anthropic', 'mcp'} for name in sys.modules))"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
