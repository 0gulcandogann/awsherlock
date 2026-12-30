"""Write docs/services.md from the services that are described in one file, and every count.

python scripts/update_service_docs.py          writes the files
python scripts/update_service_docs.py --check  says what would change, for the tests
"""

from pathlib import Path
import re
import sys

from awsherlock.registry import SERVICE_SPECS, check_specs
from awsherlock.services import SERVICES
from awsherlock.services.spec import Service

ROOT = Path(__file__).resolve().parents[1]
HEAD = """# More services

[README](../README.md) · [Checks and permissions](reference.md#checks-and-permissions)

These services are read on request: name them, as in `/scan ssm,cognito`, or type `/scan all`. The managed policy
`SecurityAudit` allows every read below. This page is written by `scripts/update_service_docs.py`.
"""


def chapter(service: Service) -> str:
    actions = sorted({action for read in service.reads.values() for action in read.actions})
    rows = [
        f"| {check.identifier} | {check.title}. {check.description} | {check.severity.value} |"
        for check in service.checks
    ]
    scope = service.scope.removeprefix("Opt-in ")
    return "\n".join(
        [
            f"## `{service.identifier}`",
            "",
            scope[0].upper() + scope[1:],
            "",
            f"Permissions: {', '.join(f'`{action}`' for action in actions)}.",
            "",
            "| Check | What it finds | Severity |",
            "| --- | --- | --- |",
            *rows,
        ]
    )


def documents() -> dict[Path, str]:
    services, checks = len(SERVICE_SPECS), len(check_specs())
    default = sum(len(spec.checks) for spec in SERVICE_SPECS if spec.default_enabled)
    counts = {
        "README.md": [(r"has \d+ checks for AWS", f"has {checks} checks for AWS")],
        "docs/architecture.md": [
            (r"describes \d+ services", f"describes {services} services"),
            (r"\d+ checks and", f"{checks} checks and"),
        ],
        "docs/validation-matrix.md": [
            (r"are \d+ registered checks: \d+ default", None),
        ],
        "docs/reference.md": [
            (r"`/scan all` reads all \d+\.", f"`/scan all` reads all {services}."),
            (r"default services, all \d+, or", f"default services, all {services}, or"),
        ],
    }
    # Six checks of IAM run only when somebody asks for the governance of identities.
    counts["docs/validation-matrix.md"][0] = (
        r"are \d+ registered checks: \d+ default",
        f"are {checks} registered checks: {default - 6} default",
    )
    pages = {
        ROOT / "docs/services.md": "\n\n".join([HEAD.rstrip(), *map(chapter, SERVICES)]) + "\n"
    }
    for name, replacements in counts.items():
        text = (ROOT / name).read_text(encoding="utf-8")
        for pattern, new in replacements:
            text, found = re.subn(pattern, new, text)
            if found != 1:
                raise SystemExit(f"{name}: {pattern} was found {found} times")
        pages[ROOT / name] = text
    return pages


def main() -> int:
    old = [
        (path, text)
        for path, text in documents().items()
        if not path.exists() or path.read_text(encoding="utf-8") != text
    ]
    for path, text in old:
        print(path.relative_to(ROOT).as_posix())
        if "--check" not in sys.argv:
            path.write_text(text, encoding="utf-8", newline="\n")
    return int("--check" in sys.argv and bool(old))


if __name__ == "__main__":
    sys.exit(main())
