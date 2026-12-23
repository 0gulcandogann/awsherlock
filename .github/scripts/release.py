"""Package release checks; AWS credentials are never needed."""

import argparse
from datetime import datetime, timedelta, timezone
from email.parser import Parser
import hashlib
from html.parser import HTMLParser
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile

PROJECT_LOGO_URL = (
    "https://raw.githubusercontent.com/0gulcandogann/awsherlock/"
    "51dbff99fed93c7c16f82a632547acb9b9afeab6/awsherlock.png"
)


def validate_project_description(markdown: str) -> None:
    logo = re.search(r"^!\[AWSherlock\]\(([^)]+)\)$", markdown, re.MULTILINE)
    if logo is None or logo.group(1) != PROJECT_LOGO_URL:
        raise ValueError("README project logo must use the canonical public HTTPS image")
    for reference in re.findall(r"!\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)", markdown):
        parsed = urlsplit(reference)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("README project images must use public absolute HTTPS URLs")


def stable_version(value: str) -> str:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("Release version must be X.Y.Z")
    return value


def check_tag(source: Path, tag: str | None) -> str:
    match = re.search(r'^__version__ = "([^"]+)"$', source.read_text(encoding="utf-8"), re.M)
    if not match:
        raise ValueError("Source version missing")
    version = stable_version(match[1])
    if tag is not None and tag != f"v{version}":
        raise ValueError("Tag must match the source version exactly")
    return version


def artifacts(dist: Path) -> tuple[str, dict[str, str]]:
    wheels = list(dist.glob("*.whl"))
    sources = list(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sources) != 1:
        raise ValueError("Expected exactly one wheel and one source archive")
    with zipfile.ZipFile(wheels[0]) as archive:
        names = archive.namelist()
        metadata = Parser().parsestr(
            archive.read(next(n for n in names if n.endswith("/METADATA"))).decode()
        )
        entrypoint = archive.read(
            next(n for n in names if n.endswith("/entry_points.txt"))
        ).decode()
    version = stable_version(metadata["Version"])
    if metadata["Name"] != "awsherlock" or metadata["License-Expression"] != "MIT":
        raise ValueError("Unexpected package name/license")
    if (
        metadata["Requires-Python"] != ">=3.11"
        or metadata["Description-Content-Type"] != "text/markdown"
    ):
        raise ValueError("Unexpected Python/README metadata")
    validate_project_description(metadata.get_payload())
    if "awsherlock = awsherlock.cli:app" not in entrypoint:
        raise ValueError("Missing CLI entrypoint")
    if (
        wheels[0].name != f"awsherlock-{version}-py3-none-any.whl"
        or sources[0].name != f"awsherlock-{version}.tar.gz"
    ):
        raise ValueError("Artifact filenames do not match metadata")
    with tarfile.open(sources[0]) as archive:
        source_names = archive.getnames()
        pkg_info = archive.extractfile(f"awsherlock-{version}/PKG-INFO")
        source_metadata = None if pkg_info is None else Parser().parsestr(pkg_info.read().decode())
        if source_metadata is None or source_metadata["Version"] != version:
            raise ValueError("Source/wheel versions differ")
        validate_project_description(source_metadata.get_payload())
    required_members = {
        "/templates/report.html",
        "/templates/investigation.html",
        "/lead_delta.py",
        "/investigation.py",
        "/coverage_intelligence.py",
        "/investigation_models.py",
        "/investigation_engine.py",
        "/investigation_graph.py",
        "/templates/contextual.html",
        "/templates/contextual_report.html",
        "/agent/command.py",
        "/agent/loop.py",
        "/agent/server.py",
        "/screen/app.py",
        "/screen/hero.py",
        "/workflows/rules.py",
        "/collectors/codebuild.py",
        "/LICENSE",
    }
    for members in (names, source_names):
        if any(not any(n.endswith(required) for n in members) for required in required_members):
            raise ValueError("Missing required runtime module/template/license")
        for name in members:
            path = Path(name)
            if set(path.parts) & {
                "tests",
                "reports",
                ".aws",
                ".git",
                ".github",
                ".venv",
                "__pycache__",
            } or path.name in {".env", ".pypirc", "credentials"}:
                raise ValueError("Unexpected local/private file in distribution")
    return version, {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (wheels[0], sources[0])
    }


def verify_index(dist: Path, index: str, destination: Path) -> None:
    version, hashes = artifacts(dist)
    host = {"testpypi": "test.pypi.org", "pypi": "pypi.org"}[index]
    data = None
    for attempt in range(6):
        try:
            with urllib.request.urlopen(
                f"https://{host}/pypi/awsherlock/{version}/json", timeout=15
            ) as response:
                data = json.load(response)
            break
        except urllib.error.HTTPError as error:
            if error.code != 404 or attempt == 5:
                raise
            time.sleep(5)
    if data is None or data["info"]["version"] != version:
        raise ValueError("Published version missing")
    files = data["urls"]
    if {file["filename"] for file in files} != set(hashes):
        raise ValueError("Published artifacts differ from build")
    destination.mkdir(parents=True, exist_ok=True)
    for file in files:
        name = file["filename"]
        if file["digests"]["sha256"] != hashes[name]:
            raise ValueError("Published hash differs from build; never replace existing version")
        with urllib.request.urlopen(file["url"], timeout=30) as response:
            content = response.read()
        if hashlib.sha256(content).hexdigest() != hashes[name]:
            raise ValueError("Downloaded hash differs from build")
        (destination / name).write_bytes(content)
    print(f"PASS: {index} published/downloaded wheel and sdist match build {version}")


class OfflineAssets(HTMLParser):
    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        # The only <link> a report may carry is its inline data: favicon; nothing may load remotely.
        inline_icon = attributes.get("rel") == "icon" and str(
            attributes.get("href", "")
        ).startswith("data:image/svg+xml,")
        if (tag in {"script", "img", "iframe"} and "src" in attributes) or (
            tag == "link" and "href" in attributes and not inline_icon
        ):
            raise ValueError("Report depends on an external asset")


def smoke(dist: Path) -> None:
    import awsherlock
    import boto3
    from awsherlock.cli import app
    from awsherlock.collectors.common import CollectionIssue, CollectionResult
    from awsherlock.models import Resource, ScanMetadata
    from awsherlock.snapshot import Snapshot, write_snapshot
    from typer.testing import CliRunner

    version, _ = artifacts(dist)
    if not Path(awsherlock.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise ValueError("Smoke check must use an installed distribution in a virtual environment")
    if awsherlock.__version__ != version:
        raise ValueError("Installed version differs from build")
    with zipfile.ZipFile(next(dist.glob("*.whl"))) as archive:
        for name in archive.namelist():
            if name.startswith("awsherlock/") and Path(name).suffix in {".py", ".html"}:
                installed = Path(awsherlock.__file__).parent.parent / name
                if installed.read_bytes() != archive.read(name):
                    raise ValueError("Installed code/template differs from wheel")
    executable = Path(sys.executable).with_name(
        "awsherlock.exe" if sys.platform == "win32" else "awsherlock"
    )
    result = subprocess.run(
        [str(executable), "--version"], check=True, capture_output=True, text=True
    )
    if version not in result.stdout:
        raise ValueError("Installed CLI entrypoint failed")
    result = subprocess.run([str(executable), "-h"], capture_output=True, text=True)
    if result.returncode != 0 or "Quick start" not in result.stdout or result.stderr:
        raise ValueError("Installed CLI short-help entrypoint failed")

    def forbidden(*args, **kwargs):
        raise AssertionError("Offline smoke attempted network/AWS authentication")

    socket.socket = forbidden
    boto3.Session = forbidden
    runner = CliRunner()
    for args, marker in [
        (["--version"], version),
        (["--help"], "Quick start"),
        (["scan", "--help"], "--identity-governance"),
        (["--list-checks"], "AWSH-IAM-012"),
    ]:
        result = runner.invoke(
            app, args, terminal_width=160, env={"COLUMNS": "160", "NO_COLOR": "1", "TERM": "dumb"}
        )
        if result.exit_code != 0 or marker not in result.output:
            raise ValueError(
                f"CLI smoke failed: {args}; exit={result.exit_code}; output={result.output!r}"
            )
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        planned = work / "preview.html"
        result = runner.invoke(
            app,
            [
                "scan",
                "--preview",
                "--profile",
                "synthetic-profile",
                "--output",
                "html",
                "--report-file",
                str(planned),
            ],
        )
        if (
            result.exit_code != 0
            or "Identity and credential availability: unverified" not in result.output
            or planned.exists()
        ):
            raise ValueError("Local preview smoke failed or created an output file")
        metadata = ScanMetadata(
            scan_id="release-smoke",
            started_at=datetime(2026, 9, 17, tzinfo=timezone.utc),
            account_id="123456789012",
            region="us-east-1",
            version=version,
        )
        bucket = Resource(
            service="s3",
            resource_type="bucket",
            account_id=metadata.account_id,
            region=metadata.region,
            resource_id="synthetic-test-bucket",
            resource_arn=None,
            data={"public_access_block": None, "account_public_access_block": None},
        )
        snapshot = Snapshot(
            metadata,
            {
                "s3": CollectionResult(
                    [bucket],
                    [CollectionIssue(bucket.resource_id, "GetBucketLogging", "AccessDenied")],
                )
            },
        )
        path = work / "snapshot.json"
        write_snapshot(snapshot, path)
        result = runner.invoke(app, ["scan", str(path), "--output", "json"])
        if (
            result.exit_code != 1
            or not json.loads(result.stdout)["findings"]
            or "AccessDenied" not in result.stdout
        ):
            raise ValueError("Offline JSON/denial smoke failed")
        output = work / "report.html"
        result = runner.invoke(
            app, ["scan", str(path), "--output", "html", "--report-file", str(output)]
        )
        html = output.read_text(encoding="utf-8")
        if (
            result.exit_code != 1
            or "Incomplete scan coverage" not in html
            or "AccessDenied" not in html
        ):
            raise ValueError("Offline HTML/denial smoke failed")
        OfflineAssets().feed(html)
        trail = Resource(
            service="cloudtrail",
            resource_type="trail",
            account_id=metadata.account_id,
            region=metadata.region,
            resource_id="synthetic-trail",
            resource_arn=None,
            data={"management_events": True},
        )
        trail_snapshot = Snapshot(metadata, {"cloudtrail": CollectionResult([trail], [])})
        trail_path = work / "cloudtrail.json"
        write_snapshot(trail_snapshot, trail_path)
        result = runner.invoke(app, ["scan", str(trail_path), "--output", "json"])
        if result.exit_code != 1 or not any(
            issue["operation"] == "RequiredFact"
            and "AWSH-CT-004 requires management_excluded_sources" in issue["message"]
            for entry in json.loads(result.stdout)["coverage"]
            for issue in entry["issues"]
        ):
            raise ValueError("Offline CloudTrail missing-fact smoke failed")
        before_meta = ScanMetadata(
            scan_id="release-before",
            started_at=metadata.started_at,
            account_id=metadata.account_id,
            region=metadata.region,
            version=version,
        )
        after_meta = ScanMetadata(
            scan_id="release-after",
            started_at=metadata.started_at + timedelta(days=1),
            account_id=metadata.account_id,
            region=metadata.region,
            version=version,
        )
        safe_volume = Resource(
            service="ec2",
            resource_type="volume",
            account_id=metadata.account_id,
            region=metadata.region,
            resource_id="vol-smoke",
            resource_arn=None,
            data={"encrypted": True},
        )
        unsafe_volume = Resource(
            service="ec2",
            resource_type="volume",
            account_id=metadata.account_id,
            region=metadata.region,
            resource_id="vol-smoke",
            resource_arn=None,
            data={"encrypted": False},
        )
        before_path, after_path = work / "before.json", work / "after.json"
        write_snapshot(
            Snapshot(before_meta, {"ec2": CollectionResult([safe_volume], [])}), before_path
        )
        write_snapshot(
            Snapshot(after_meta, {"ec2": CollectionResult([unsafe_volume], [])}), after_path
        )
        result = runner.invoke(
            app, ["diff", str(before_path), str(after_path), "--output", "json", "--fail-on", "new"]
        )
        if result.exit_code != 3 or json.loads(result.stdout)["summary"]["NEW"] != 1:
            raise ValueError("Installed diff/new-threshold smoke failed")
        result = runner.invoke(
            app, ["history", str(before_path), str(after_path), "--output", "json"]
        )
        if (
            result.exit_code != 0
            or json.loads(result.stdout)["findings"][0]["first_scan_id"] != "release-after"
        ):
            raise ValueError("Installed finding-history smoke failed")
        result = runner.invoke(
            app, ["scan", str(after_path), "--output", "json", "--fail-on", "high"]
        )
        if result.exit_code != 3 or json.loads(result.stdout)["summary"]["findings"] != 1:
            raise ValueError("Installed scan threshold smoke failed")
        suppressions = work / "suppressions.json"
        suppressions.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "suppressions": [
                        {
                            "check_id": "AWSH-EC2-006",
                            "account_id": metadata.account_id,
                            "region": metadata.region,
                            "resource_id": "vol-smoke",
                            "owner": "release-smoke",
                            "reason": "Synthetic exception",
                            "expires_on": "2099-12-31",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        result = runner.invoke(
            app,
            [
                "scan",
                str(after_path),
                "--output",
                "json",
                "--fail-on",
                "high",
                "--suppressions-file",
                str(suppressions),
            ],
        )
        if result.exit_code != 0 or json.loads(result.stdout)["summary"]["suppressed"] != 1:
            raise ValueError("Installed suppression smoke failed")
        function_arn = (
            f"arn:aws:lambda:{metadata.region}:{metadata.account_id}:function:release-smoke"
        )
        function = Resource(
            service="lambda",
            resource_type="function",
            account_id=metadata.account_id,
            region=metadata.region,
            resource_id="release-smoke",
            resource_arn=function_arn,
            data={
                "urls": [{"arn": function_arn, "auth": "NONE"}],
                "role_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                "runtime": {
                    "name": "python3.13",
                    "deprecated": False,
                    "catalog_date": "2026-09-15",
                    "evaluated_on": "2026-09-17",
                },
            },
        )
        function_path = work / "function.json"
        write_snapshot(
            Snapshot(after_meta, {"lambda": CollectionResult([function], [])}), function_path
        )
        result = runner.invoke(app, ["leads", str(function_path), "--output", "json"])
        leads_document = json.loads(result.stdout)
        if result.exit_code != 0 or leads_document["summary"]["leads"] != 1:
            raise ValueError("Installed investigation-leads smoke failed")
        result = runner.invoke(
            app,
            ["diff", str(before_path), str(function_path), "--include-leads", "--output", "json"],
        )
        lead_delta = json.loads(result.stdout)
        if (
            result.exit_code != 0
            or lead_delta.get("schema_version") != 2
            or "lead_delta" not in lead_delta
        ):
            raise ValueError("Installed Lead Delta smoke failed")
        lead_id = leads_document["leads"][0]["lead_id"]
        result = runner.invoke(
            app, ["investigate", str(function_path), "--lead-id", lead_id, "--output", "json"]
        )
        evidence_pack = json.loads(result.stdout)
        if (
            result.exit_code not in {0, 1}
            or evidence_pack.get("kind") != "investigation-evidence-pack"
        ):
            raise ValueError("Installed Investigation Evidence Pack JSON smoke failed")
        pack_path = work / "evidence-pack.html"
        result = runner.invoke(
            app,
            [
                "investigate",
                str(function_path),
                "--lead-id",
                lead_id,
                "--output",
                "html",
                "--report-file",
                str(pack_path),
            ],
        )
        if result.exit_code not in {
            0,
            1,
        } or "Investigation Evidence Pack" not in pack_path.read_text(encoding="utf-8"):
            raise ValueError("Installed Investigation Evidence Pack HTML smoke failed")
        result = runner.invoke(
            app, ["investigate", str(function_path), "--contextual", "--output", "json"]
        )
        contextual = json.loads(result.stdout)
        if (
            result.exit_code != 1
            or contextual.get("kind") != "contextual-investigations"
            or contextual.get("schema_version") != 1
            or len(contextual["investigations"]) != 1
            or contextual["investigations"][0]["priority_status"] != "PROVISIONAL"
            or contextual["investigations"][0]["priority_score"] != 4
        ):
            raise ValueError("Installed contextual JSON/historical-v1 coverage smoke failed")
        context_path = work / "contextual.html"
        result = runner.invoke(
            app,
            [
                "investigate",
                str(function_path),
                "--contextual",
                "--output",
                "html",
                "--report-file",
                str(context_path),
            ],
        )
        contextual_html = context_path.read_text(encoding="utf-8")
        if (
            result.exit_code != 1
            or "Investigation Graph" not in contextual_html
            or "Unknown" not in contextual_html
        ):
            raise ValueError("Installed contextual HTML smoke failed")
        OfflineAssets().feed(contextual_html)
        if importlib.util.find_spec("anthropic") is None:
            result = runner.invoke(app, ["agent", "Synthetic?", "--snapshot", str(function_path)])
            if result.exit_code != 1 or "awsherlock[agent]" not in result.output:
                raise ValueError("Installed agent without its extra did not explain the install")
        result = runner.invoke(app, ["coverage", str(function_path), "--output", "json"])
        coverage = json.loads(result.stdout)
        if result.exit_code not in {0, 1} or coverage.get("kind") != "coverage-diagnostics":
            raise ValueError("Installed Coverage Intelligence JSON smoke failed")
        result = runner.invoke(app, ["coverage", str(function_path)])
        if result.exit_code not in {0, 1} or "Coverage Intelligence" not in result.stdout:
            raise ValueError("Installed Coverage Intelligence console smoke failed")
    print(
        f"PASS: installed {version} CLI, offline reports, evidence/contextual artifacts and thresholds"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["tag", "artifacts", "smoke", "index"])
    parser.add_argument("--source", type=Path, default=Path("src/awsherlock/__init__.py"))
    parser.add_argument("--tag")
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--index", choices=["testpypi", "pypi"])
    parser.add_argument("--download", type=Path, default=Path("downloaded"))
    args = parser.parse_args()
    if args.command == "tag":
        print(check_tag(args.source, args.tag))
    elif args.command == "artifacts":
        version, hashes = artifacts(args.dist)
        if version != check_tag(args.source, args.tag):
            raise ValueError("Build/source/tag versions differ")
        print(json.dumps(hashes, indent=2))
    elif args.command == "smoke":
        smoke(args.dist)
    elif args.command == "index":
        if not args.index:
            parser.error("index command requires --index")
        verify_index(args.dist, args.index, args.download)


if __name__ == "__main__":
    main()
