"""Small shared collection results and safe AWS response helpers."""

from collections.abc import Callable, Iterable, Sized
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from threading import Event, Lock
from typing import Any

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    ReadTimeoutError,
    EndpointConnectionError,
)

from awsherlock.aws.context import ScanContext
from awsherlock.models import JSONValue, Resource, Relationship


@dataclass(frozen=True)
class CollectionIssue:
    resource_id: str | None
    operation: str
    message: str


@dataclass
class CollectionResult:
    resources: list[Resource] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)
    completed_operations: list[str] = field(default_factory=list)
    # Worker-owned positive observations, projected after collection assembly.
    # Never serialized as a service field in a snapshot.
    relationship_observations: list[Relationship] = field(default_factory=list)

    def add(self, part: "CollectionResult") -> None:
        self.resources += part.resources
        self.issues += part.issues
        self.completed_operations += part.completed_operations
        self.relationship_observations += part.relationship_observations


_AT_ONCE = 8  # Below the ten connections a client keeps open.


def side_by_side(
    read: Callable[[Any], CollectionResult], things: Iterable[Any], *, at_once: int = _AT_ONCE
) -> CollectionResult:
    """Read each listed thing on its own. The result is in the order of the list.

    The first ones are read while the list itself is still coming in.
    """
    result = CollectionResult()
    if isinstance(things, Sized) and len(things) < 2:
        for thing in things:
            result.add(read(thing))
        return result
    ended = Event()  # Once one read ends everything, the ones that wait do not begin.

    def read_on(thing: Any) -> CollectionResult:
        if ended.is_set():
            return CollectionResult()
        try:
            return read(thing)
        except BaseException:
            ended.set()
            raise

    with ThreadPoolExecutor(at_once, "awsherlock-read") as pool:
        try:
            for part in [pool.submit(read_on, thing) for thing in things]:
                result.add(part.result())
        except BaseException:
            ended.set()
            raise
    return result


def read_region(
    context: ScanContext,
    service: str,
    name: str,
    operation: str,
    listed: Callable[[Any], Iterable[Any]],
    read: Callable[[Any, Any], CollectionResult],
    *,
    at_once: int = _AT_ONCE,
    region: str | None = None,
) -> CollectionResult:
    """List what a service has in the scanned region, or in the one it answers in, and read it."""
    region = region or context.region
    if region is None:
        issue = CollectionIssue(None, "Region", f"Configure an AWS region for {name}")
        return CollectionResult(issues=[issue])
    client, things, failed = None, [], []
    try:
        client = context.client(service, region_name=region)
        for thing in listed(client):
            things.append(thing)
    except AWS_ERRORS as error:
        failed.append(CollectionIssue(None, operation, error_message(error)))
    result = side_by_side(lambda thing: read(client, thing), things, at_once=at_once)
    result.issues += failed
    return result


class Once:
    """Something several threads need, such as one role of many functions, but read only once."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._known: dict[str, Future] = {}

    def get(self, key: str, read: Callable[[], Any]) -> Any:
        with self._lock:
            known = self._known.get(key)
            mine = known is None
            if known is None:
                known = self._known[key] = Future()
        if mine:
            try:
                known.set_result(read())
            except BaseException as error:
                known.set_exception(error)
        return known.result()


class InvalidResponse(ValueError):
    """Response lacks facts needed for a reliable evaluation."""


def error_message(error: Exception) -> str:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code")
        if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
            return "AccessDenied"
        if code in {
            "Throttling",
            "ThrottlingException",
            "TooManyRequestsException",
            "RequestLimitExceeded",
            "SlowDown",
            "RequestThrottled",
            "RequestThrottledException",
        }:
            return "AWS request throttled"
        if code in {"RequestTimeout", "RequestTimeoutException"}:
            return "AWS request timed out"
        if code in {
            "ExpiredToken",
            "ExpiredTokenException",
            "InvalidClientTokenId",
            "SignatureDoesNotMatch",
        }:
            return "AWS credentials expired or invalid"
        return "AWS request failed"
    if isinstance(error, (ConnectTimeoutError, ReadTimeoutError)):
        return "AWS request timed out"
    if isinstance(error, EndpointConnectionError):
        return "AWS endpoint connection failed"
    return (
        "Invalid AWS response" if isinstance(error, InvalidResponse) else "AWS SDK request failed"
    )


AWS_ERRORS = (BotoCoreError, ClientError, InvalidResponse)


def is_gone(error: ClientError) -> bool:
    """Whether AWS says that the IAM entity does not exist, as opposed to refusing to tell."""
    return error.response.get("Error", {}).get("Code") == "NoSuchEntity"


def items(response: object, key: str) -> list:
    if not isinstance(response, dict) or not isinstance(response.get(key), list):
        raise InvalidResponse()
    return response[key]


def text_field(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise InvalidResponse()
    return value


def age_days(value: object, now: datetime) -> int:
    if not isinstance(value, datetime) or value.utcoffset() is None or value > now:
        raise InvalidResponse()
    return (now - value).days


def collect_fact(
    result: CollectionResult,
    resource: Resource,
    key: str,
    operation: str,
    read: Callable[[], JSONValue],
) -> None:
    try:
        resource.data[key] = read()
    except AWS_ERRORS as error:
        result.issues.append(CollectionIssue(resource.resource_id, operation, error_message(error)))
