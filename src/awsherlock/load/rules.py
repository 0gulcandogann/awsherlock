"""Turn measured days into trends and findings. No AWS access and no model."""

from collections.abc import Iterable
from dataclasses import dataclass

from awsherlock.agent.session import Scan
from awsherlock.load.models import DAYS, WEEK, LoadCheck, LoadFinding, Measurement, Subject
from awsherlock.models import Severity

THROTTLED = LoadCheck(
    "AWSH-LOAD-001",
    "Requests are being refused",
    "Callers see errors or wait for retries while the resource is over its capacity.",
    "Raise the capacity or concurrency that refused the requests, or slow the callers down.",
    "https://docs.aws.amazon.com/lambda/latest/dg/lambda-concurrency.html",
)
NEAR_LIMIT = LoadCheck(
    "AWSH-LOAD-002",
    "Peak load is close to the limit",
    "A further increase may be refused or may slow everything that shares the limit.",
    "Raise the limit before the next peak, or reduce what each request uses.",
    "https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/manage-service-quotas-and-constraints.html",
)
FORECAST = LoadCheck(
    "AWSH-LOAD-003",
    "Load may reach the limit within 30 days",
    "This is a straight line through 14 daily peaks, not a promise. Seasons and launches bend it.",
    "Plan the increase now and look at the trend again next week.",
    "https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/manage-service-quotas-and-constraints.html",
)
FIXED = LoadCheck(
    "AWSH-LOAD-004",
    "Busy resource cannot scale by itself",
    "Somebody has to notice and react before more load can be served.",
    "Turn on automatic scaling with a maximum you accept the cost of.",
    "https://docs.aws.amazon.com/autoscaling/application/userguide/what-is-application-auto-scaling.html",
)
GROWTH = LoadCheck(
    "AWSH-LOAD-005",
    "Load grew by half or more in a week",
    "Growth that nobody expected can be a launch, a loop, a retry storm or abuse.",
    "Confirm that the growth is expected, then check limits and cost.",
    "https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Anomaly_Detection.html",
)
TIMEOUT = LoadCheck(
    "AWSH-LOAD-006",
    "Function runs almost as long as its timeout",
    "Under more load the slowest runs may be cut off before they finish.",
    "Find what the slow runs wait for. Raise the timeout only if the work really needs it.",
    "https://docs.aws.amazon.com/lambda/latest/dg/configuration-timeout.html",
)
QUEUE = LoadCheck(
    "AWSH-LOAD-007",
    "Builds wait in a queue",
    "Deployments take longer, including urgent fixes.",
    "Raise the project's or account's concurrent build limit, or make builds shorter.",
    "https://docs.aws.amazon.com/codebuild/latest/userguide/limits.html",
)
CHECKS = (THROTTLED, NEAR_LIMIT, FORECAST, FIXED, GROWTH, TIMEOUT, QUEUE)
NOT_EVALUATED = (
    "causes and cost",
    "spikes shorter than the measured interval",
    "service quotas other than Lambda concurrency",
    "DynamoDB indexes, scheduled scaling, ECS and EKS",
)

# Series: (label, unit, week total instead of weekly peak, smallest week worth a growth finding).
_METRICS: dict[str, tuple[str, str, bool, float | None]] = {
    "invocations": ("Invocations", "", True, 1000),
    "concurrency": ("Running at once", "", False, None),
    "duration_ms": ("Longest run", " ms", False, None),
    "throttles": ("Refused", "", True, None),
    "read_units": ("Reads", " units/s", False, 5),
    "write_units": ("Writes", " units/s", False, 5),
    "read_throttles": ("Refused reads", "", True, None),
    "write_throttles": ("Refused writes", "", True, None),
    "cpu": ("CPU", "%", False, None),
    "connections": ("Connections", "", False, 20),
    "storage_gib": ("Storage used", " GiB", False, None),
    "builds": ("Builds", "", True, 20),
    "queued_seconds": ("Wait in queue", " s", False, None),
}
_FORECAST = ("concurrency", "read_units", "write_units", "storage_gib")


@dataclass(frozen=True)
class Trend:
    metric: str
    label: str
    unit: str
    days: tuple[float | None, ...]
    recent: float  # The last 7 days: a total, or the highest day.
    previous: float
    change: float | None  # 0.5 means half as much again; None when it cannot be compared.
    limit: float | None
    used: float | None  # The highest recent day as a share of the limit.
    days_left: int | None  # Estimate; None without a clear trend.
    total: bool  # Whether recent and previous are totals.

    def to_dict(self) -> dict:
        return {
            "metric": self.metric,
            "label": self.label,
            "unit": self.unit.strip() or None,
            "daily": list(self.days),
            "last_7_days": round(self.recent, 2),
            "previous_7_days": round(self.previous, 2),
            "change_percent": None if self.change is None else round(self.change * 100),
            "limit": self.limit,
            "used_percent": None if self.used is None else round(self.used * 100),
            "estimated_days_to_limit": self.days_left,
        }


def _limit(subject: Subject, metric: str) -> float | None:
    settings = subject.settings
    if metric == "cpu":
        return 100
    if metric == "concurrency":
        return settings.get("reserved") or settings.get("concurrency_limit")
    if metric == "duration_ms" and settings.get("timeout_seconds"):
        return settings["timeout_seconds"] * 1000
    if metric in ("read_units", "write_units") and settings.get("provisioned"):
        side = metric.split("_")[0]
        return max(settings.get(f"{side}_max") or 0, settings.get(f"{side}_capacity") or 0) or None
    if metric == "storage_gib":
        return max(settings.get("storage_max_gib") or 0, settings.get("storage_gib") or 0) or None
    return None


def _days_left(days: tuple[float | None, ...], limit: float | None) -> int | None:
    """Fit a line through the daily values; answer only for a clear rise."""
    points = [(day, value) for day, value in enumerate(days) if value is not None]
    if limit is None or len(points) < 10:
        return None
    mean_x = sum(x for x, _ in points) / len(points)
    mean_y = sum(y for _, y in points) / len(points)
    spread_x = sum((x - mean_x) ** 2 for x, _ in points)
    spread_y = sum((y - mean_y) ** 2 for _, y in points)
    shared = sum((x - mean_x) * (y - mean_y) for x, y in points)
    if shared <= 0 or shared**2 < 0.6 * spread_x * spread_y:  # r squared under 0.6
        return None
    slope = shared / spread_x
    today = mean_y + slope * (DAYS - 1 - mean_x)
    return max(0, round((limit - today) / slope))


def _series(subject: Subject) -> dict[str, list[float | None]]:
    series = dict(subject.series)
    free = series.pop("free_storage_bytes", None)
    allocated = subject.settings.get("storage_gib")
    if free is not None and allocated:
        series["storage_gib"] = [
            None if value is None else round(max(0.0, allocated - value / 2**30), 2)
            for value in free
        ]
    return series


def trends(subject: Subject) -> dict[str, Trend]:
    found = {}
    series = _series(subject)
    for metric, (label, unit, total, _) in _METRICS.items():
        days = series.get(metric)
        if days is None:
            continue
        weeks = [[value for value in week if value is not None] for week in (days[:7], days[7:])]
        if not weeks[1]:
            continue
        previous, recent = (sum(week) if total else max(week, default=0.0) for week in weeks)
        comparable = len(weeks[0]) >= 5 and len(weeks[1]) >= 5 and previous > 0
        limit = _limit(subject, metric)
        found[metric] = Trend(
            metric,
            label,
            unit,
            tuple(days),
            recent,
            previous,
            recent / previous - 1 if comparable else None,
            limit,
            max(weeks[1]) / limit if limit else None,
            _days_left(tuple(days), limit) if metric in _FORECAST else None,
            total,
        )
    return found


def shown_trend(finding: LoadFinding) -> Trend | None:
    return trends(finding.subject).get(finding.metric)


def number(value: float) -> str:
    """Short and readable: 1,234 or 12.5 or 3.4 million."""
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f} million"
    return f"{value:,.0f}" if value >= 100 or value == int(value) else f"{value:.1f}"


def _grown(trend: Trend) -> bool:
    floor = _METRICS[trend.metric][3]
    return (
        floor is not None
        and trend.recent >= floor
        and trend.change is not None
        and trend.change >= 0.5
    )


def _of_limit(trend: Trend) -> str:
    peak = max(value for value in trend.days[WEEK:] if value is not None)
    return (
        f"{trend.label}: peak {number(peak)}{trend.unit}, {trend.used:.0%} of the "
        f"{number(trend.limit)}{trend.unit} limit"
    )


def _subject_findings(subject: Subject) -> Iterable[tuple[LoadCheck, Severity, str, str]]:
    measured, settings = trends(subject), subject.settings
    disabled = settings.get("reserved") == 0  # Zero means switched off on purpose.

    refusals = {
        name: measured[name].recent
        for name in ("throttles", "read_throttles", "write_throttles")
        if name in measured
    }
    refused = sum(refusals.values())
    if refused and not disabled:
        served = measured["invocations"].recent if "invocations" in measured else 0
        serious = refused / (refused + served) >= 0.01 if served else refused >= 100
        yield (
            THROTTLED,
            Severity.HIGH if serious else Severity.MEDIUM,
            f"{number(refused)} requests were refused in the last 7 days",
            max(refusals, key=refusals.get),
        )

    near = set()
    for name in ("concurrency", "read_units", "write_units", "storage_gib", "cpu"):
        trend = measured.get(name)
        if trend is None or trend.used is None:
            continue
        soon = trend.days_left is not None and trend.days_left <= 30
        detail = _of_limit(trend)
        if soon:
            days = f"about {trend.days_left} day{'' if trend.days_left == 1 else 's'}"
            days = days if trend.days_left else "less than a day"
            detail += f". At this pace the limit is {days} away (estimate)"
        in_a_week = soon and trend.days_left <= 7
        if trend.used >= 0.8:
            near.add(name)
            hard = in_a_week or (name != "cpu" and trend.used >= 0.95)
            yield NEAR_LIMIT, Severity.HIGH if hard else Severity.MEDIUM, detail, name
        elif soon:
            yield FORECAST, Severity.HIGH if in_a_week else Severity.MEDIUM, detail, name
    if subject.kind == "group" and settings["desired"] >= settings["max"] > settings["min"]:
        yield (
            NEAR_LIMIT,
            Severity.MEDIUM,
            f"The group already runs its maximum of {settings['max']} instances",
            "cpu",
        )

    busy = {name for name, trend in measured.items() if trend.used and trend.used >= 0.5}
    growing = {name for name, trend in measured.items() if _grown(trend)}
    if settings.get("provisioned") and settings.get("scaling_known"):
        sides = [
            side
            for side in ("read", "write")
            if settings.get(f"{side}_max") is None and f"{side}_units" in busy | growing
        ]
        if sides:
            yield (
                FIXED,
                Severity.MEDIUM,
                f"Provisioned {' and '.join(sides)} capacity has no automatic scaling",
                f"{sides[0]}_units",
            )
    if subject.kind == "group" and "cpu" in busy:
        if settings["min"] == settings["max"]:
            yield FIXED, Severity.MEDIUM, f"The group is fixed at {settings['max']} instances", "cpu"
        elif settings.get("policies") == 0:
            yield FIXED, Severity.MEDIUM, "The group has no scaling policy", "cpu"
    if "storage_gib" in busy and settings.get("storage_max_gib") is None:
        yield FIXED, Severity.MEDIUM, "Storage autoscaling is off", "storage_gib"

    for name in sorted(growing):
        trend = measured[name]
        yield (
            GROWTH,
            Severity.LOW,
            f"{trend.label} grew {trend.change:.0%}, from {number(trend.previous)} to "
            f"{number(trend.recent)}{trend.unit} in a week",
            name,
        )
    slow = measured.get("duration_ms")
    if slow is not None and slow.used is not None and slow.used >= 0.9:
        yield (
            TIMEOUT,
            Severity.MEDIUM,
            f"The longest run took {number(slow.recent / 1000)} s of a "
            f"{settings['timeout_seconds']} s timeout",
            "duration_ms",
        )
    queue = measured.get("queued_seconds")
    if queue is not None and queue.recent >= 60:
        yield (
            QUEUE,
            Severity.LOW,
            f"In the busiest hour builds waited {number(queue.recent)} s on average",
            "queued_seconds",
        )


def evaluate(measurement: Measurement) -> list[LoadFinding]:
    findings = [
        LoadFinding(check, severity, measurement.region, subject, detail, metric)
        for subject in measurement.subjects
        for check, severity, detail, metric in _subject_findings(subject)
    ]
    order = list(Severity)
    return sorted(findings, key=lambda finding: order.index(finding.severity))


def security_links(finding: LoadFinding, scans: Iterable[Scan]) -> list[tuple[str, str, str]]:
    """Security findings on the same resource as (check, severity, title). ARNs must match."""
    if finding.subject.arn is None:
        return []
    found = {
        (other.id, other.severity.value, other.title)
        for scan in scans
        for other in scan.report.findings
        if other.resource_arn == finding.subject.arn
    }
    order = [severity.value for severity in Severity]
    return sorted(found, key=lambda link: (order.index(link[1]), link[0]))


def report_to_dict(measurements: Iterable[Measurement], scans: Iterable[Scan] = ()) -> dict:
    measurements, scans = list(measurements), list(scans)
    return {
        "schema_version": 1,
        "kind": "load-report",
        "days": DAYS,
        "scopes": [
            {
                "account_id": entry.account_id,
                "region": entry.region,
                "collected_at": entry.collected_at,
                "cloudwatch_requests": entry.requests,
                "resources": len(entry.subjects),
                "issues": [issue.describe() for issue in entry.issues],
                "incomplete": entry.incomplete,
            }
            for entry in measurements
        ],
        "findings": [
            {
                **finding.to_dict(),
                "trends": [trend.to_dict() for trend in trends(finding.subject).values()],
                "security_findings": [
                    {"check_id": check, "severity": severity, "title": title}
                    for check, severity, title in security_links(finding, scans)
                ],
            }
            for entry in measurements
            for finding in evaluate(entry)
        ],
        "not_evaluated": list(NOT_EVALUATED),
    }


_BARS = "▁▂▃▄▅▆▇"  # Without the full block, charts on neighboring lines do not touch.


def sparkline(days: Iterable[float | None]) -> str:
    """One bar per day, scaled to the highest day. A day without data is a dot."""
    days = list(days)
    top = max((value for value in days if value is not None), default=0) or 1
    return "".join("·" if value is None else _BARS[round(value / top * 6)] for value in days)
