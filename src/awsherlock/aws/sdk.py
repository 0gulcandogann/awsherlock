"""The AWS SDK, loaded when it is first used.

Loading it takes longer than everything else at the start together, and opening the screen,
reading a saved scan or printing the version do not need it.
"""

from importlib import import_module
from typing import Any


class _Later:
    def __init__(self, name: str) -> None:
        self._name = name

    def __getattr__(self, attribute: str) -> Any:
        return getattr(import_module(self._name), attribute)


boto3: Any = _Later("boto3")
botocore_config: Any = _Later("botocore.config")
botocore_session: Any = _Later("botocore.session")
