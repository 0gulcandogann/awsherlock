"""Find out about new releases and install them, but only when a person asks for it.

The check reads the public release list of PyPI at most every four hours, and once a day while it
knows of a newer release. It sends nothing about the computer, the AWS account or the installed
version.
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from time import time
from typing import Any

from awsherlock import __version__

RELEASES = "https://pypi.org/pypi/awsherlock/json"
MAIN = "git+https://github.com/0gulcandogann/awsherlock.git@main"
STATE = Path.home() / ".awsherlock" / "update.json"
OFF = "AWSHERLOCK_NO_UPDATE_CHECK"
_DAY = 24 * 60 * 60
_AGAIN = 4 * 60 * 60  # A release may have come out just after the last answer.
_SPREADING = 60 * 60  # Until all servers of PyPI know a release. It is minutes, usually.
_VERSION = re.compile(r"\d{1,5}(\.\d{1,5}){1,3}")


class UpdateError(Exception):
    """The update could not be done; the text says what to do instead."""


class NotThereYet(UpdateError):
    """The release exists, but the installer cannot get it for a few more minutes."""


def _number(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(".")))


def is_newer(version: str, than: str = __version__) -> bool:
    """Compare final releases. Anything that is not one is never newer."""
    if not (_VERSION.fullmatch(version) and _VERSION.fullmatch(than)):
        return False
    return _number(version) > _number(than)


def wanted() -> bool:
    """Automation and people who said no are left alone."""
    return not (os.environ.get(OFF) or os.environ.get("CI"))


def urlopen(url: str, headers: dict[str, str], timeout: float) -> Any:
    from urllib.request import Request, urlopen  # Loaded in the background, not at the start.

    return urlopen(Request(url, headers=headers), timeout=timeout)


def fetch_latest(timeout: float = 3) -> str | None:
    """The newest release this Python can run, or None when PyPI gives no clear answer."""
    try:
        with urlopen(RELEASES, {"User-Agent": "awsherlock"}, timeout) as response:
            info = json.loads(response.read(5_000_000))["info"]
        version, python = info["version"], info.get("requires_python") or ""
        needed = re.search(r">=\s*(\d+)\.(\d+)", python)
        if info.get("yanked") or not _VERSION.fullmatch(version):
            return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if needed and tuple(map(int, needed.groups())) > sys.version_info[:2]:
        return None
    return version


def _remembered() -> tuple[float, str]:
    try:
        saved = json.loads(STATE.read_text(encoding="utf-8"))
        return float(saved["checked"]), str(saved["latest"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0.0, ""


def _remember(latest: str) -> None:
    try:
        STATE.parent.mkdir(exist_ok=True)
        STATE.write_text(json.dumps({"checked": time(), "latest": latest}), "utf-8")
    except OSError:
        pass  # It asks again next time.


def newest() -> str | None:
    """The newest release for somebody who wants it now.

    Some servers of PyPI answer with the version before for a while. What another one said just
    now counts too, so that this never contradicts the notice.
    """
    found = fetch_latest()
    checked, known = _remembered()
    fresh = 0 <= time() - checked < _SPREADING
    if is_newer(known) and (found is None or (fresh and is_newer(known, found))):
        return known
    if found is not None:
        _remember(found)
    return found


def available() -> str | None:
    """A newer release to tell the person about. Uses the last answer of PyPI while it is fresh."""
    if not wanted():
        return None
    checked, latest = _remembered()
    if not 0 <= time() - checked < (_DAY if is_newer(latest) else _AGAIN):
        found = fetch_latest()
        if found is not None:
            latest = found
            _remember(found)
    return latest if is_newer(latest) else None


def is_working_copy() -> bool:
    """Whether this runs from a clone that is being worked on."""
    from importlib.metadata import PackageNotFoundError, distribution

    try:
        source = distribution("awsherlock").read_text("direct_url.json")
        return bool(source and json.loads(source).get("dir_info", {}).get("editable"))
    except (PackageNotFoundError, ValueError, AttributeError):
        return False


def by_hand(*, main: bool = False) -> str:
    """What a person can type after closing AWSherlock."""
    what = f'"{MAIN}"' if main else "awsherlock"
    if (Path(sys.prefix) / "uv-receipt.toml").is_file():
        return f"uv tool install --force {what}" if main else "uv tool upgrade awsherlock"
    if (Path(sys.prefix) / "pipx_metadata.json").is_file():
        return f"pipx install --force {what}"
    pip = "python -m pip" if importlib.util.find_spec("pip") is not None else "uv pip"
    return f"{pip} install {'--force-reinstall' if main else '--upgrade'} {what}"


def update_commands(*, main: bool = False) -> list[list[str]]:
    """What updates this installation in place, the way it was made.

    In place matters: Windows does not let a running program be deleted or replaced, which
    `pipx install --force` and `uv tool upgrade` would do.
    """
    if is_working_copy():
        raise UpdateError("This is a working copy of the source. Update it with git pull.")
    home = Path(sys.prefix)
    uv = shutil.which("uv")
    if (home / "pipx_metadata.json").is_file():
        pipx = shutil.which("pipx")
        launcher = shutil.which("py") or shutil.which("python3") or shutil.which("python")
        if not pipx and not launcher:
            raise UpdateError("pipx was not found.")
        start = [pipx] if pipx else [launcher, "-m", "pipx"]
        release = [*start, "upgrade", home.name]
        install = [*start, "runpip", home.name, "install"]
    elif importlib.util.find_spec("pip") is not None:
        install = [sys.executable, "-m", "pip", "install"]
        release = [*install, "--upgrade", "awsherlock"]
    elif uv:
        install = [uv, "pip", "install", "--python", sys.executable]
        release = [*install, "--upgrade", "awsherlock"]
    else:
        raise UpdateError(f"No installer was found. Run: {by_hand()}")
    if not main:
        return [release]
    # The second step adds dependencies that are new on main and keeps the others.
    return [[*install, "--force-reinstall", "--no-deps", MAIN], [*install, "awsherlock"]]


def _environment() -> dict[str, str]:
    """Without what some launchers set for this Python: pipx may run on another one."""
    private = {"PYTHONHOME", "__PYVENV_LAUNCHER__"}
    return {name: value for name, value in os.environ.items() if name not in private}


def _check_launcher(*, main: bool) -> None:
    """Stop before anything changes if Windows holds awsherlock.exe because it is running.

    pip removes the old version first, so it would leave a broken installation. pipx and uv tool
    start a copy of the launcher from another folder, so there the original is free.
    """
    launcher = Path(sys.prefix) / "Scripts" / "awsherlock.exe"
    if not launcher.is_file():
        return
    probe = launcher.with_name("awsherlock-update-check.exe")
    try:
        launcher.rename(probe)
        probe.rename(launcher)
    except OSError as error:
        raise UpdateError(
            f"Windows does not let a running program replace itself here. Run: {by_hand(main=main)}"
        ) from error


def installed_version() -> str:
    """The version on disk now, read by a new process."""
    code = "from importlib.metadata import version; print(version('awsherlock'))"
    command = [sys.executable, "-c", code]
    done = subprocess.run(command, env=_environment(), capture_output=True, text=True, check=True)
    return done.stdout.strip()


def update(*, main: bool = False) -> str:
    """Run the installer in the open, with its own output, and say what came of it."""
    commands = update_commands(main=main)
    _check_launcher(main=main)
    try:
        for command in commands:
            subprocess.run(command, env=_environment(), check=True)
        version = installed_version()
    except (OSError, subprocess.CalledProcessError) as error:
        raise UpdateError(
            f"The installer did not finish. Close every AWSherlock window and run: {by_hand(main=main)}"
        ) from error
    if main:
        return f"AWSherlock {version} from GitHub main is installed."
    if version != __version__:
        return f"Updated AWSherlock from {__version__} to {version}. Start it again to use it."
    latest = newest()
    if latest and is_newer(latest, version):
        raise NotThereYet(
            f"PyPI is still handing out {latest} to its servers, so {version} is still installed. "
            f"Try again in a few minutes, or run: {by_hand()}"
        )
    ending = "There is no newer release." if latest else "PyPI could not be asked for a newer one."
    return f"AWSherlock {version} is installed. {ending}"
