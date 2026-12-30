"""Sign in with Cervus, which keeps AWS keys encrypted. No secret comes through here.

Names, ARNs and settings are read from its configuration, which holds no secrets. A role is opened
by its own program in the terminal, so a passphrase is typed there. It makes MFA codes itself. The AWS SDK then
asks that program for credentials through the profile `cervus`, as every AWS tool does.
See https://github.com/0gulcandogann/cervus.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

from awsherlock.aws.sdk import botocore_session

SITE = "https://github.com/0gulcandogann/cervus"
PREFIX = "cervus:"  # The name of a profile here that stands for a role in Cervus.
SDK_PROFILE = "cervus"
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_ARN = re.compile(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/[\x21-\x7e]+")
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+")
_STATIC = ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")


class CervusError(RuntimeError):
    """Something about Cervus that the person can correct."""


@dataclass(frozen=True)
class Entry:
    """A role of Cervus, or a user that is used directly."""

    name: str  # As `cervus use` takes it: "audit", or "user:work".
    arn: str | None
    region: str | None
    mfa: str  # none, once or always
    confirm: bool
    identity: str
    company: bool = False  # Signs in through IAM Identity Center, which asks for MFA itself.
    has_mfa: bool = False  # Its user has an MFA device in Cervus.

    @property
    def profile(self) -> str:
        return PREFIX + self.name

    @property
    def without_mfa(self) -> bool:
        return self.mfa == "none" and not self.company

    @property
    def how(self) -> str:
        """How somebody gets into it, in words."""
        if self.company:
            steps = ["the sign-in of your company"]
        else:
            steps = [
                {
                    "none": "without MFA",
                    "once": "with MFA, once for a while",
                    "always": "with MFA each time",
                }[self.mfa]
            ]
        return ", ".join([*steps, *(["asks before switching"] if self.confirm else [])])


def runs_here() -> bool:
    return sys.platform != "win32"


def recommended() -> bool:
    """Only where Cervus itself was really run. That is Linux, also inside WSL."""
    return sys.platform.startswith("linux")


def command() -> list[str] | None:
    """How to start Cervus, or None if it is not installed."""
    if not runs_here():
        return None
    found = shutil.which("cervus")
    usual = Path.home() / ".local" / "bin" / "cervus"  # Not on every PATH.
    if found is None and os.access(usual, os.X_OK):
        found = str(usual)
    return [found] if found else None


def settings_file() -> Path:
    if named := os.environ.get("CERVUS_CONFIG"):
        return Path(named)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "cervus" / "config.json"
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "cervus" / "config.json"


def _text(value: object, form: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and form.fullmatch(value) else None


def entries() -> list[Entry]:
    """The roles and users of Cervus. What cannot be read is left out."""
    if command() is None:
        return []
    try:
        document = json.loads(settings_file().read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    if not isinstance(document, dict):
        return []
    identities, roles = document.get("identities"), document.get("roles")
    identities = identities if isinstance(identities, dict) else {}
    found = []
    for name, role in sorted(roles.items()) if isinstance(roles, dict) else ():
        if not _text(name, _NAME) or not isinstance(role, dict):
            continue
        user = identities.get(role.get("identity"))
        user = user if isinstance(user, dict) else {}
        found.append(
            Entry(
                name=name,
                arn=_text(role.get("arn"), _ARN),
                region=_text(role.get("region"), _REGION) or _text(user.get("region"), _REGION),
                mfa=role.get("mfa") if role.get("mfa") in ("once", "always") else "none",
                confirm=role.get("confirm") is True,
                identity=str(role.get("identity")),
                company=isinstance(user.get("sso"), dict),
                has_mfa=bool(user.get("mfa_serial")),
            )
        )
    for name, user in sorted(identities.items()):
        if _text(name, _NAME) and isinstance(user, dict):
            found.append(
                Entry(
                    name=f"user:{name}",
                    arn=None,
                    region=_text(user.get("region"), _REGION),
                    mfa="none",
                    confirm=False,
                    identity=name,
                    company=isinstance(user.get("sso"), dict),
                    has_mfa=bool(user.get("mfa_serial")),
                )
            )
    return found


def others(names: list) -> list:
    """AWS profiles without the one that stands for Cervus, whose roles are listed by name."""
    return [profile for profile in names if profile.name != SDK_PROFILE or not entries()]


def is_ours(profile: str | None) -> bool:
    return profile is not None and profile.startswith(PREFIX)


def sdk_profile(profile: str | None) -> str | None:
    """What the AWS SDK knows the profile as."""
    return SDK_PROFILE if is_ours(profile) else profile


def entry(profile: str) -> Entry:
    """The role behind a profile such as cervus:audit."""
    if not runs_here():
        raise CervusError("Cervus does not run on Windows. It works in WSL.")
    if command() is None:
        raise CervusError(f"Cervus is not installed. See {SITE}")
    for found in entries():
        if found.profile == profile:
            return found
    raise CervusError(f"Cervus has no role {profile.removeprefix(PREFIX)}. Type /profile.")


def _check_profile() -> None:
    """The SDK must ask Cervus and nothing else, or a scan runs as somebody else."""
    values = botocore_session.Session().full_config.get("profiles", {}).get(SDK_PROFILE)
    if not values or not str(values.get("credential_process", "")).endswith(" credential-process"):
        raise CervusError(
            "The AWS profile of Cervus is missing. In another terminal: cervus aws-profile --install"
        )
    if any(values.get(key) for key in (*_STATIC, "role_arn", "sso_session", "sso_start_url")):
        raise CervusError(
            "The AWS profile cervus has other credentials too, and these would win. Remove them "
            "from your AWS files, or run cervus doctor."
        )


def _let_it_be_read() -> None:
    """Cervus said why not. Our page would cover that at once."""
    terminal = sys.__stdin__
    if terminal is not None and terminal.isatty():
        print("\nPress Enter to go back to AWSherlock.", flush=True)
        terminal.readline()


def open_role(chosen: Entry) -> None:
    """Switch to a role in a session of our own. The caller gives the terminal away for this.

    The role of the person's shell stays as it is, and Cervus forgets the session when we end.
    """
    program = command()
    if program is None:
        raise CervusError(f"Cervus is not installed. See {SITE}")
    _check_profile()
    try:
        made = subprocess.run(
            [*program, "session", "new"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CervusError("Cervus could not be started.") from None
    session = made.stdout.strip()
    if made.returncode != 0 or re.fullmatch(r"[A-Za-z0-9_-]{8,128}", session) is None:
        raise CervusError("Cervus did not open a session. Try cervus doctor in another terminal.")
    ours = {"CERVUS_SESSION": session, "CERVUS_SESSION_OWNER": str(os.getpid())}
    # Ctrl+C belongs to Cervus while it has the terminal.
    previous = signal.signal(signal.SIGINT, lambda number, frame: None)
    try:
        ended = subprocess.run(
            [*program, "use", chosen.name], env={**os.environ, **ours}
        ).returncode
        if ended != 0:
            _let_it_be_read()
    except OSError:
        raise CervusError("Cervus could not be started.") from None
    finally:
        signal.signal(signal.SIGINT, previous)
    if ended != 0:
        raise CervusError(f"Cervus did not switch to {chosen.name}. Nothing was changed.")
    os.environ.update(ours)  # The SDK starts Cervus as a program, which reads these.
