"""Read 14 days of load for one region. Every call is a read, and none of them is charged
while the account stays inside CloudWatch's monthly free requests."""

from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import math
from threading import Lock

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import (
    AWS_ERRORS,
    InvalidResponse,
    error_message,
    items,
    text_field,
)
from awsherlock.load.models import DAYS, LoadIssue, Measurement, Subject

DEFAULT_LIMIT = 200  # Of each kind, with about four requests for each.
_WORKERS = 8
_HOUR = 3600
_QUARTER = 900  # The shortest period that fits 14 days in one CloudWatch answer.

# Series name: (metric, statistic, period, how a day is made from its periods).
_LAMBDA = {
    "invocations": ("Invocations", "Sum", _HOUR, "sum"),
    "throttles": ("Throttles", "Sum", _HOUR, "sum"),
    "duration_ms": ("Duration", "Maximum", _HOUR, "max"),
    "concurrency": ("ConcurrentExecutions", "Maximum", _HOUR, "max"),
}
_DYNAMODB = {
    "read_units": ("ConsumedReadCapacityUnits", "Sum", _QUARTER, "rate"),
    "write_units": ("ConsumedWriteCapacityUnits", "Sum", _QUARTER, "rate"),
    "read_throttles": ("ReadThrottleEvents", "Sum", _HOUR, "sum"),
    "write_throttles": ("WriteThrottleEvents", "Sum", _HOUR, "sum"),
}
_RDS = {
    "cpu": ("CPUUtilization", "Average", _HOUR, "max"),
    "connections": ("DatabaseConnections", "Maximum", _HOUR, "max"),
}
_RDS_STORAGE = {"free_storage_bytes": ("FreeStorageSpace", "Minimum", _HOUR, "min")}
_GROUP = {"cpu": ("CPUUtilization", "Average", _HOUR, "max")}
_CODEBUILD = {
    "builds": ("Builds", "Sum", _HOUR, "sum"),
    "queued_seconds": ("QueuedDuration", "Average", _HOUR, "max"),
}


def _number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidResponse()
    if not math.isfinite(value) or value < 0:
        raise InvalidResponse()
    return float(value)


def _whole(value: object) -> int:
    if type(value) is not int or value < 0:
        raise InvalidResponse()
    return value


class _Region:
    """The clients, request count and problems of one measurement."""

    def __init__(self, context: ScanContext, limit: int, now: datetime) -> None:
        self.context = context
        self.limit = limit
        self.end = now.replace(minute=0, second=0, microsecond=0)
        self.start = self.end - timedelta(days=DAYS)
        self.requests = 0
        self.denied = False
        self.problems: Counter[tuple[str, str]] = Counter()
        self.lock = Lock()

    def client(self, service: str):
        return self.context.client(service, region_name=self.context.region)

    def problem(self, service: str, message: str) -> None:
        with self.lock:
            self.problems[service, message] += 1

    def attempt(self, service: str, operation: str, read: Callable[[], object], default=None):
        """Run one read; a failure becomes a visible gap."""
        try:
            return read()
        except AWS_ERRORS as error:
            self.problem(service, f"{operation}: {error_message(error)}")
            return default

    def bounded(self, service: str, noun: str, found: Iterator) -> list:
        """Keep the first resources and say how many were left out."""
        rows = []
        try:
            rows.extend(found)
        except AWS_ERRORS as error:
            self.problem(service, f"Listing {noun}: {error_message(error)}")
        if len(rows) > self.limit:
            self.problem(
                service,
                f"Measured {self.limit} of {len(rows)} {noun}. /load all measures every one",
            )
        return rows[: self.limit]

    def days(self, namespace: str, dimensions: dict[str, str], spec: tuple) -> list[float | None]:
        metric, statistic, period, how = spec
        with self.lock:
            self.requests += 1
        response = self.client("cloudwatch").get_metric_statistics(
            Namespace=namespace,
            MetricName=metric,
            Dimensions=[{"Name": name, "Value": value} for name, value in dimensions.items()],
            StartTime=self.start,
            EndTime=self.end,
            Period=period,
            Statistics=[statistic],
        )
        buckets: list[list[float]] = [[] for _ in range(DAYS)]
        for point in items(response, "Datapoints"):
            stamp = point.get("Timestamp") if isinstance(point, dict) else None
            if not isinstance(stamp, datetime) or stamp.utcoffset() is None:
                raise InvalidResponse()
            day = (stamp - self.start) // timedelta(days=1)
            if 0 <= day < DAYS:
                buckets[day].append(_number(point.get(statistic)))
        if how == "sum":
            return [round(sum(bucket), 3) for bucket in buckets]
        if how == "rate":
            return [round(max(bucket, default=0.0) / period, 3) for bucket in buckets]
        choose = max if how == "max" else min
        return [round(choose(bucket), 3) if bucket else None for bucket in buckets]

    def fill(self, subject: Subject, name: str, namespace: str, dimensions: dict, spec: tuple):
        if self.denied:
            return
        try:
            subject.series[name] = self.days(namespace, dimensions, spec)
        except AWS_ERRORS as error:
            message = error_message(error)
            if message == "AccessDenied":
                with self.lock:
                    first, self.denied = not self.denied, True
                if first:
                    self.problem(
                        "cloudwatch",
                        "AccessDenied for cloudwatch:GetMetricStatistics. SecurityAudit does "
                        "not include it; CloudWatchReadOnlyAccess does",
                    )
                return
            self.problem(subject.service, f"GetMetricStatistics: {message}")


Work = Iterator[tuple[Subject, str, dict[str, str], dict[str, tuple]]]


def _lambda(region: _Region) -> Work:
    client = region.client("lambda")
    limit = region.attempt(
        "lambda",
        "GetAccountSettings",
        lambda: _whole(
            (client.get_account_settings().get("AccountLimit") or {}).get("ConcurrentExecutions")
        ),
    )
    whole = Subject("lambda", "region", "all functions", settings={"concurrency_limit": limit})
    yield whole, "AWS/Lambda", {}, {"concurrency": _LAMBDA["concurrency"]}

    def functions() -> Iterator[tuple[str, str, int]]:
        for page in client.get_paginator("list_functions").paginate():
            for entry in items(page, "Functions"):
                yield (
                    text_field(entry.get("FunctionName")),
                    text_field(entry.get("FunctionArn")),
                    _whole(entry.get("Timeout")),
                )

    for name, arn, timeout in region.bounded("lambda", "functions", functions()):
        subject = Subject("lambda", "function", name, arn, {"timeout_seconds": timeout})

        def reserved(name: str = name) -> int | None:
            value = client.get_function_concurrency(FunctionName=name).get(
                "ReservedConcurrentExecutions"
            )
            return None if value is None else _whole(value)

        subject.settings["reserved"] = region.attempt("lambda", "GetFunctionConcurrency", reserved)
        yield subject, "AWS/Lambda", {"FunctionName": name}, _LAMBDA


def _dynamodb(region: _Region) -> Work:
    client = region.client("dynamodb")

    def tables() -> Iterator[str]:
        for page in client.get_paginator("list_tables").paginate():
            yield from map(text_field, items(page, "TableNames"))

    names = region.bounded("dynamodb", "tables", tables())
    if not names:
        return

    def targets() -> dict[tuple[str, str], int]:
        pages = region.client("application-autoscaling").get_paginator("describe_scalable_targets")
        return {
            (target.get("ResourceId"), target.get("ScalableDimension")): _whole(
                target.get("MaxCapacity")
            )
            for page in pages.paginate(ServiceNamespace="dynamodb")
            for target in items(page, "ScalableTargets")
        }

    scaling = region.attempt("dynamodb", "DescribeScalableTargets", targets)
    for name in names:

        def describe(name: str = name) -> Subject:
            table = client.describe_table(TableName=name).get("Table")
            if not isinstance(table, dict):
                raise InvalidResponse()
            subject = Subject("dynamodb", "table", name, text_field(table.get("TableArn")))
            billing = (table.get("BillingModeSummary") or {}).get("BillingMode")
            subject.settings["provisioned"] = billing != "PAY_PER_REQUEST"
            if billing != "PAY_PER_REQUEST":
                capacity = table.get("ProvisionedThroughput") or {}
                subject.settings["scaling_known"] = scaling is not None
                for short, long in (("read", "Read"), ("write", "Write")):
                    subject.settings[f"{short}_capacity"] = _whole(
                        capacity.get(f"{long}CapacityUnits")
                    )
                    subject.settings[f"{short}_max"] = (scaling or {}).get(
                        (f"table/{name}", f"dynamodb:table:{long}CapacityUnits")
                    )
            return subject

        subject = region.attempt("dynamodb", "DescribeTable", describe)
        if subject is not None:
            yield subject, "AWS/DynamoDB", {"TableName": name}, _DYNAMODB


def _rds(region: _Region) -> Work:
    def instances() -> Iterator[Subject]:
        for page in region.client("rds").get_paginator("describe_db_instances").paginate():
            for entry in items(page, "DBInstances"):
                engine = text_field(entry.get("Engine"))
                if engine in {"docdb", "neptune"}:  # Other services that share this API.
                    continue
                subject = Subject(
                    "rds",
                    "instance",
                    text_field(entry.get("DBInstanceIdentifier")),
                    text_field(entry.get("DBInstanceArn")),
                )
                if not engine.startswith("aurora"):  # Aurora storage grows on its own.
                    ceiling = entry.get("MaxAllocatedStorage")
                    subject.settings["storage_gib"] = _whole(entry.get("AllocatedStorage"))
                    subject.settings["storage_max_gib"] = (
                        None if ceiling is None else _whole(ceiling)
                    )
                yield subject

    for subject in region.bounded("rds", "database instances", instances()):
        metrics = _RDS | (_RDS_STORAGE if "storage_gib" in subject.settings else {})
        yield subject, "AWS/RDS", {"DBInstanceIdentifier": subject.name}, metrics


def _autoscaling(region: _Region) -> Work:
    client = region.client("autoscaling")

    def groups() -> Iterator[Subject]:
        for page in client.get_paginator("describe_auto_scaling_groups").paginate():
            for entry in items(page, "AutoScalingGroups"):
                yield Subject(
                    "autoscaling",
                    "group",
                    text_field(entry.get("AutoScalingGroupName")),
                    text_field(entry.get("AutoScalingGroupARN")),
                    {
                        "min": _whole(entry.get("MinSize")),
                        "max": _whole(entry.get("MaxSize")),
                        "desired": _whole(entry.get("DesiredCapacity")),
                    },
                )

    found = region.bounded("autoscaling", "groups", groups())
    if not found:
        return
    policies = region.attempt(
        "autoscaling",
        "DescribePolicies",
        lambda: Counter(
            policy.get("AutoScalingGroupName")
            for page in client.get_paginator("describe_policies").paginate()
            for policy in items(page, "ScalingPolicies")
        ),
    )
    for subject in found:
        subject.settings["policies"] = None if policies is None else policies[subject.name]
        yield subject, "AWS/EC2", {"AutoScalingGroupName": subject.name}, _GROUP


def _codebuild(region: _Region) -> Work:
    def projects() -> Iterator[str]:
        for page in region.client("codebuild").get_paginator("list_projects").paginate():
            yield from map(text_field, items(page, "projects"))

    context = region.context
    prefix = f"arn:{context.partition}:codebuild:{context.region}:{context.account_id}:project/"
    for name in region.bounded("codebuild", "projects", projects()):
        subject = Subject("codebuild", "project", name, prefix + name)
        yield subject, "AWS/CodeBuild", {"ProjectName": name}, _CODEBUILD


SERVICES = {
    "lambda": _lambda,
    "dynamodb": _dynamodb,
    "rds": _rds,
    "autoscaling": _autoscaling,
    "codebuild": _codebuild,
}


def measure(
    context: ScanContext,
    *,
    limit: int = DEFAULT_LIMIT,
    progress: Callable[[str, int, int], None] | None = None,
    now: datetime | None = None,
) -> Measurement:
    """Measure one region. The context's region is the one that is read."""
    now = now or datetime.now(UTC)
    region = _Region(context, limit, now)
    subjects: list[Subject] = []
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        for done, (service, find) in enumerate(SERVICES.items()):
            if progress is not None:
                progress(f"Measuring {service}", done, len(SERVICES))
            jobs = []
            try:
                for subject, namespace, dimensions, metrics in find(region):
                    subjects.append(subject)
                    jobs += [
                        pool.submit(region.fill, subject, name, namespace, dimensions, spec)
                        for name, spec in metrics.items()
                    ]
            except AWS_ERRORS as error:
                region.problem(service, error_message(error))
            for job in jobs:
                job.result()
    return Measurement(
        account_id=context.account_id,
        region=context.region,
        collected_at=now.isoformat(timespec="seconds"),
        requests=region.requests,
        subjects=subjects,
        issues=[
            LoadIssue(service, message, count)
            for (service, message), count in sorted(region.problems.items())
        ],
    )
