"""Update a real installation the way a person does: open the screen, read the notice, /update.

    python scripts/try_update.py pipx

Installs the release before the newest one from PyPI into a new folder and changes nothing else on
this computer. The way is pipx, uv or venv. Needs pyte and ptyprocess, or pywinpty on Windows.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from threading import Thread
from time import monotonic, sleep
from urllib.request import urlopen

import pyte

WINDOWS = sys.platform == "win32"
if WINDOWS:
    from winpty import PtyProcess
else:
    from ptyprocess import PtyProcessUnicode as PtyProcess

COLUMNS, ROWS = 110, 34
BIN = "Scripts" if WINDOWS else "bin"
END = ".exe" if WINDOWS else ""


def releases() -> tuple[str, str]:
    """The release before the newest one, and the newest."""
    with urlopen("https://pypi.org/pypi/awsherlock/json", timeout=30) as response:
        known = json.load(response)["releases"]
    final = [name for name, files in known.items() if re.fullmatch(r"[\d.]+", name) and files]
    final.sort(key=lambda name: tuple(map(int, name.split("."))))
    return final[-2], final[-1]


def run(name: str, *arguments: str, env: dict[str, str]) -> None:
    program = shutil.which(name, path=env["PATH"]) or name  # Windows would look in our own path.
    subprocess.run([program, *arguments], env=env, check=True, stdout=subprocess.DEVNULL)


def install(way: str, version: str, home: Path, env: dict[str, str]) -> Path:
    wanted = f"awsherlock=={version}"
    if way == "venv":
        run(sys.executable, "-m", "venv", str(home / "venv"), env=env)
        run(
            str(home / "venv" / BIN / f"python{END}"), "-m", "pip", "install", "-q", wanted, env=env
        )
        env["PATH"] = str(home / "venv" / BIN) + os.pathsep + env["PATH"]  # Activated.
        return home / "venv" / BIN / f"awsherlock{END}"
    if way == "uv":
        env |= {"UV_TOOL_DIR": str(home / "tools"), "UV_TOOL_BIN_DIR": str(home / "bin")}
        run("uv", "tool", "install", "-q", wanted, env=env)
    else:
        env |= {"PIPX_HOME": str(home / "pipx"), "PIPX_BIN_DIR": str(home / "bin")}
        run("pipx", "install", wanted, env=env)
        # Nobody pins a version. pipx would keep the pin that was only needed to get an old one.
        path = home / "pipx/venvs/awsherlock/pipx_metadata.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["main_package"]["package_or_url"] = "awsherlock"
        path.write_text(json.dumps(data), encoding="utf-8")
    return home / "bin" / f"awsherlock{END}"


def shown_version(program: Path, env: dict[str, str]) -> str:
    done = subprocess.run([str(program), "--version"], env=env, capture_output=True, text=True)
    found = re.search(r"\d+\.\d+\.\d+", done.stdout)
    return found.group() if found else "nothing"


def update(program: Path, env: dict[str, str]) -> tuple[str, int | None, str]:
    """The notice on the first page, the exit code, and what the installer left on the terminal."""
    screen = pyte.Screen(COLUMNS, ROWS)
    stream, written = pyte.Stream(screen), []
    process = PtyProcess.spawn([str(program)], env=env, dimensions=(ROWS, COLUMNS))

    def read() -> None:
        try:
            while True:
                text = process.read(65536)
                written.append(text)
                stream.feed(text)
        except (EOFError, OSError):
            pass

    reader = Thread(target=read, daemon=True)
    reader.start()
    notice, began = "", monotonic()
    while not notice and monotonic() - began < 25:
        sleep(0.3)
        found = [re.search(r"[\d.]+ is available", line) for line in list(screen.display)]
        notice = next((match.group() for match in found if match), "")
    before, began = len(written), monotonic()
    process.write("/update\r")
    while process.isalive() and monotonic() - began < 150:
        sleep(0.2)
    if process.isalive():
        process.terminate(force=True)
    reader.join(2)
    text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|[\u2800-\u28ff]", "", "".join(written[before:]))
    return notice, process.exitstatus, text[text.rfind("Updating AWSherlock") :][-1500:]


def main(way: str) -> int:
    old, new = releases()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        home = Path(folder).resolve()
        (home / "user").mkdir()
        # A build machine is automation, and automation gets no notice. Here a person is played.
        env = {name: value for name, value in os.environ.items() if name != "CI"}
        env["PIP_CACHE_DIR"] = str(home / "cache")  # Otherwise pip may write next to this script.
        program = install(way, old, home, env)
        env |= {"HOME": str(home / "user"), "USERPROFILE": str(home / "user")}
        env |= {"TERM": "xterm-256color", "AWS_DEFAULT_REGION": "eu-west-1"}
        started = shown_version(program, env)
        notice, code, said = update(program, env)
        ended = shown_version(program, env)
        by_hand = ""
        told = re.search(r"does not let .*? here\. Run: (.+)", " ".join(said.split()))
        if WINDOWS and told and ended == old:
            # Nothing is broken, and the command it names has to work now that the program is closed.
            by_hand = told.group(1).replace('"', "")
            run(*by_hand.split(), env=env)
            code, ended = 0, shown_version(program, env)
    print(f"{way} on {sys.platform}: {started} -> {ended}, notice: {notice or 'none'}, exit {code}")
    if by_hand:
        print(f"By hand, as it said: {by_hand}")
    if (started, ended, code) == (old, new, 0) and notice.startswith(new):
        return 0
    print(said)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
