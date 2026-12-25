"""JSON and HTML reports; reporters never collect or evaluate AWS data."""

import json
from pathlib import Path
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from collections.abc import Iterable
from awsherlock.evaluation import Report
from awsherlock.html_report import HtmlScope, build_html_view


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def write_report(content: str, path: Path) -> None:
    with path.open("x", encoding="utf-8") as output:
        output.write(content)


def render_html(report: Report, *, scopes: Iterable[HtmlScope] = ()) -> str:
    environment = Environment(
        loader=PackageLoader("awsherlock", "templates"),
        autoescape=select_autoescape(default=True),
        undefined=StrictUndefined,
    )
    investigation = build_html_view(report, scopes)
    data = investigation["report"]
    accounts = sorted(
        {
            data["metadata"]["account_id"],
            *(entry["account_id"] for entry in data["metadata"].get("accounts", [])),
            *(finding["account_id"] for finding in data["findings"]),
        }
    )
    services = sorted({entry["service"] for entry in data["coverage"]})
    return environment.get_template("report.html").render(
        report=data,
        accounts=accounts,
        services=services,
        investigation=investigation,
    )


def render_contextual_html(result) -> str:
    """Render only derived references, with all conditions accessible as text."""
    from awsherlock.investigation_graph import build_investigation_graph

    environment = Environment(
        loader=PackageLoader("awsherlock", "templates"),
        autoescape=select_autoescape(default=True),
        undefined=StrictUndefined,
    )
    document = result.to_dict()
    return (
        environment.get_template("contextual_report.html").render(
            result=document,
            investigation={
                "contextual": document["investigations"],
                "graph": build_investigation_graph(document["investigations"]),
            },
        )
        + "\n"
    )
