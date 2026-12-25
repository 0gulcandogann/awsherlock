"""Run AWSherlock on a real account and let only reading requests leave this computer.

    python scripts/read_only.py LOG [awsherlock-arguments...]

AWSherlock has no writing request. This makes sure of it even for credentials that may do
anything, and LOG gets one line for each request: service, operation, region and result.
Nothing about the account is written there. See docs/live-testing.md.
"""

from collections.abc import Callable
import json
from pathlib import Path
import re
import sys
from threading import Lock
from typing import Any

from botocore.client import BaseClient

# Get also covers sts:GetCallerIdentity. AssumeRole is left out on purpose.
_READS = re.compile(r"(Get|List|Describe|BatchGet|Lookup|Head)[A-Z]\w*")
_NEVER = {"GetSecretValue", "BatchGetSecretValue", "GetObject"}  # They read what is inside.


class NotReading(Exception):
    """This request was stopped before it was sent."""


def may_leave(operation: str) -> bool:
    return bool(_READS.fullmatch(operation)) and operation not in _NEVER


def lock(log: Callable[[str], None]) -> None:
    """From now on every AWS client of this process refuses to send anything else."""
    send = BaseClient._make_api_call

    def only_read(client: BaseClient, operation: str, parameters: dict) -> Any:
        result = "ok"
        try:
            if not may_leave(operation):
                raise NotReading(f"{operation} is not a reading request. It was not sent.")
            return send(client, operation, parameters)
        except Exception as error:
            answer = getattr(error, "response", None) or {}
            result = answer.get("Error", {}).get("Code") or type(error).__name__
            raise
        finally:
            service = client.meta.service_model.service_name
            log(json.dumps([service, operation, client.meta.region_name, result]))

    BaseClient._make_api_call = only_read


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path, one = Path(sys.argv[1]), Lock()

    def log(line: str) -> None:
        with one, path.open("a", encoding="utf-8") as output:
            output.write(line + "\n")

    lock(log)
    from awsherlock.cli import app

    sys.argv = ["awsherlock", *sys.argv[2:]]
    app()


if __name__ == "__main__":
    main()
