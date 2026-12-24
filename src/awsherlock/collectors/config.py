"""Whether AWS Config records what happens in one region."""

from collections.abc import Iterator
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    CollectionResult,
    InvalidResponse,
    collect_fact,
    items,
    read_region,
)
from awsherlock.models import Resource


def recorder_state(client: Any) -> str:
    """none, stopped, failing, partial or all."""
    recorders = items(client.describe_configuration_recorders(), "ConfigurationRecorders")
    if not recorders:
        return "none"
    status = items(client.describe_configuration_recorder_status(), "ConfigurationRecordersStatus")
    if len(recorders) != 1 or len(status) != 1:  # AWS allows one of your own in a region.
        raise InvalidResponse()
    recorder, status = recorders[0], status[0]
    if not isinstance(recorder, dict) or not isinstance(status, dict):
        raise InvalidResponse()
    group = recorder.get("recordingGroup")
    if type(status.get("recording")) is not bool or not isinstance(group, dict):
        raise InvalidResponse()
    if not status["recording"]:
        return "stopped"
    if status.get("lastStatus") == "Failure":
        return "failing"
    return "all" if group.get("allSupported") is True else "partial"


def collect_config(context: ScanContext) -> CollectionResult:
    def region(client: Any) -> Iterator[str]:
        yield f"config:{context.region}"

    def read(client: Any, name: str) -> CollectionResult:
        summary = Resource(
            service="config",
            resource_type="regional-summary",
            account_id=context.account_id,
            region=context.region,
            resource_id=name,
            resource_arn=None,
        )
        result = CollectionResult([summary])
        collect_fact(
            result, summary, "recorder", "ConfigurationRecorder", lambda: recorder_state(client)
        )
        return result

    return read_region(context, "config", "AWS Config", "ConfigurationRecorder", region, read)
