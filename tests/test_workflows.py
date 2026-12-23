"""GitHub Actions workflow files are read as untrusted text, offline."""

import json
from pathlib import Path

import pytest

from awsherlock.agent.session import AgentSession
from awsherlock.catalog import describe_check
from awsherlock.models import Severity
from awsherlock.snapshot import read_snapshot
from awsherlock.workflows.links import link_roles, report_to_dict
from awsherlock.workflows.reader import MAX_BYTES, WorkflowError, parse
from awsherlock.workflows.rules import CHECKS, scan_repository, scan_workflow

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/demo-investigation-snapshot.json"
ROLE = "arn:aws:iam::000000000000:role/example-webhook-role"
PLANTED = "AKIAPLANTEDPLANTED12"
SHA = "a" * 40


def write(folder, text, name="ci.yml"):
    path = folder / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def found(text):
    findings, _ = scan_workflow("ci.yml", parse(text))
    return [(item.check.identifier, item.line, item.severity.value) for item in findings]


def steps(trigger, *lines, extra=""):
    body = "\n".join(f"      {line}" for line in lines)
    return f"on: {trigger}\n{extra}jobs:\n  build:\n    runs-on: x\n    steps:\n{body}\n"


@pytest.mark.parametrize(
    "trigger",
    ["pull_request_target", "[push, pull_request_target]", "{pull_request_target: {types: [x]}}"],
)
def test_privileged_checkout_of_pull_request_code(trigger):
    text = steps(
        trigger,
        "- uses: actions/checkout@v4",
        "  with:",
        "    ref: ${{ github.event.pull_request.head.sha }}",
    )
    assert found(text) == [("AWSH-GHA-002", 8, "HIGH")]


@pytest.mark.parametrize(
    ("trigger", "ref"),
    [
        ("pull_request", "${{ github.event.pull_request.head.sha }}"),
        ("pull_request_target", "${{ github.event.pull_request.base.sha }}"),
        ("pull_request_target", "main"),
        ("push", "${{ github.head_ref }}"),
    ],
)
def test_safe_checkouts_are_not_reported(trigger, ref):
    text = steps(trigger, "- uses: actions/checkout@v4", "  with:", f"    ref: {ref}")
    assert found(text) == []


def test_fetching_a_pull_request_in_a_script():
    assert found(steps("pull_request_target", "- run: gh pr checkout 12")) == [
        ("AWSH-GHA-002", 6, "HIGH")
    ]
    text = steps("workflow_run", "- run: git fetch origin refs/pull/1/head")
    assert found(text)[0][0] == "AWSH-GHA-002"


@pytest.mark.parametrize(
    "value",
    [
        "github.event.issue.title",
        "github.event.comment.body",
        "github.head_ref",
        "github.event.pull_request.head.ref",
        "github.event.commits[0].message",
        "github.event.head_commit.author.name",
        "format('{0}', github.event.pull_request.title)",
    ],
)
def test_outside_text_in_a_script(value):
    risky = steps("issue_comment", f'- run: echo "${{{{ {value} }}}}"')
    assert found(risky) == [("AWSH-GHA-003", 6, "HIGH")]
    assert found(risky.replace("issue_comment", "pull_request"))[0][2] == "MEDIUM"


def test_outside_text_through_an_environment_variable_is_safe():
    text = steps(
        "issues",
        '- run: echo "$TITLE"',
        "  env:",
        "    TITLE: ${{ github.event.issue.title }}",
        "- run: echo ${{ github.sha }} ${{ github.event.issue.number }}",
    )
    assert found(text) == []


def test_github_script_is_a_script_too():
    text = steps(
        "issues",
        f"- uses: actions/github-script@{SHA}",
        "  with:",
        "    script: console.log('${{ github.event.issue.body }}')",
    )
    assert found(text) == [("AWSH-GHA-003", 8, "HIGH")]


def test_stored_access_keys_are_reported_without_their_value():
    for lines in (
        [
            "- uses: aws-actions/configure-aws-credentials@v4",
            "  with:",
            "    aws-access-key-id: %s",
        ],
        ["- run: deploy", "  env:", "    AWS_SECRET_ACCESS_KEY: %s"],
    ):
        for value in ("${{ secrets.AWS_KEY }}", PLANTED):
            text = steps("push", *(line.replace("%s", value) for line in lines))
            findings, _ = scan_workflow("ci.yml", parse(text))
            assert [item.check.identifier for item in findings] == ["AWSH-GHA-001"]
            assert PLANTED not in json.dumps(findings[0].to_dict())
        passed_on = "${{ steps.login.outputs.key }}"
        assert found(steps("push", *(line.replace("%s", passed_on) for line in lines))) == []
    top = steps("push", "- run: x", extra="env:\n  AWS_ACCESS_KEY_ID: ${{ secrets.K }}\n")
    assert found(top) == [("AWSH-GHA-001", 3, "HIGH")]


def test_action_pinning():
    text = steps(
        "push",
        "- uses: someone/deploy@v2",
        "- uses: someone/deploy@v2",
        f"- uses: someone/safe@{SHA}",
        "- uses: actions/checkout@v4",
        "- uses: aws-actions/configure-aws-credentials@v4",
        "- uses: ./local",
        "- uses: docker://alpine:3",
    )
    text += "  shared:\n    uses: other/repo/.github/workflows/x.yml@main\n"
    assert found(text) == [("AWSH-GHA-004", 6, "MEDIUM"), ("AWSH-GHA-004", 14, "MEDIUM")]


def test_write_all_permissions():
    text = steps("push", "- run: x", extra="permissions: write-all\n")
    assert found(text) == [("AWSH-GHA-005", 2, "MEDIUM")]
    limited = steps("push", "- run: x", extra="permissions:\n  contents: write\n")
    assert found(limited) == []


ENTRY = steps(
    "pull_request_target",
    "- uses: actions/checkout@v4",
    "  with:",
    "    ref: ${{ github.event.pull_request.head.sha }}",
    "- uses: aws-actions/configure-aws-credentials@v4",
    "  with:",
    "    role-to-assume: ROLE",
)


@pytest.fixture
def scans():
    return AgentSession(snapshot=read_snapshot(DEMO)).scans.values()


@pytest.mark.parametrize(
    ("role", "state", "lead"),
    [
        (ROLE, "broad", True),
        (ROLE.replace("webhook", "other"), "not scanned", False),
        ("${{ secrets.DEPLOY_ROLE }}", "unknown", False),
        ("${{ vars.ROLE }}", "unknown", False),
    ],
)
def test_entry_joins_only_an_exact_role(tmp_path, scans, role, state, lead):
    write(tmp_path, ENTRY.replace("ROLE", role))
    report = scan_repository(tmp_path)
    assert [link.state for link in link_roles(report, scans)] == [state]
    entry = report_to_dict(report, scans)["findings"][0]
    assert entry["outsider_entry"] and entry["reaches"]
    assert (entry["lead"] == "PIPELINE-ENTRY-BROAD-ROLE") is lead
    if lead:
        assert "example-webhook-role, which has AdministratorAccess" in entry["reaches"][0]


def test_role_of_another_job_is_not_joined(tmp_path, scans):
    text = ENTRY[: ENTRY.index("      - uses: aws-actions")]
    text += (
        "  deploy:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n"
        f"        with:\n          role-to-assume: {ROLE}\n"
    )
    write(tmp_path, text)
    entry = report_to_dict(scan_repository(tmp_path), scans)["findings"][0]
    assert entry["reaches"] == [] and entry["lead"] is None


def test_unreadable_files_are_issues_and_the_rest_is_scanned(tmp_path):
    write(tmp_path, steps("push", "- uses: someone/x@v1"), "good.yaml")
    write(tmp_path, "on: [push\njobs: {", "broken.yml")
    write(tmp_path, "- just\n- a list\n", "list.yml")
    write(tmp_path, "a: " + "x" * MAX_BYTES, "large.yml")
    (tmp_path / ".github/workflows/binary.yml").write_bytes(b"\xff\xfe\x00")
    write(tmp_path, "ignored", "notes.txt")
    report = scan_repository(tmp_path)
    assert report.files == [".github/workflows/good.yaml"] and report.incomplete
    assert [issue.path.rsplit("/", 1)[1] for issue in report.issues] == [
        "binary.yml",
        "broken.yml",
        "large.yml",
        "list.yml",
    ]
    assert str(tmp_path) not in json.dumps(report_to_dict(report))


def test_hostile_yaml_is_bounded_and_creates_no_objects(tmp_path):
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n"
    for before, after in zip("abcdefg", "bcdefgh"):
        bomb += f"{after}: &{after} [{', '.join([f'*{before}'] * 9)}]\n"
    with pytest.raises(WorkflowError, match="Too large"):
        parse(bomb)
    with pytest.raises(WorkflowError):
        parse("a: " + "[" * 5000)
    with pytest.raises(WorkflowError):
        parse("a: &a [*a]")
    marker = tmp_path / "ran"
    parse(f"a: !!python/object/apply:os.mkdir ['{marker.as_posix()}']")
    assert not marker.exists()


def test_odd_but_valid_shapes_do_not_crash():
    for text in (
        "on: push",
        "jobs: text",
        "on:\njobs:\n  a:\n",
        "on: push\njobs:\n  a:\n    steps: text\n",
        "on: push\njobs:\n  a:\n    steps:\n      - text\n      - run: [1]\n        with: x\n",
        "on: push\nenv: ${{ fromJSON('{}') }}\njobs: {a: {uses: 5}}\n",
    ):
        scan_workflow("x.yml", parse(text))


def test_links_outside_the_repository_are_refused(tmp_path):
    outside = tmp_path / "outside.yml"
    outside.write_text("on: push")
    repository = tmp_path / "repo"
    write(repository, "on: push")
    try:
        (repository / ".github/workflows/link.yml").symlink_to(outside)
    except OSError:
        pytest.skip("Symbolic links need extra rights on this system")
    report = scan_repository(repository)
    assert [issue.path for issue in report.issues] == [".github/workflows/link.yml"]


def test_folder_choices(tmp_path):
    with pytest.raises(WorkflowError, match="No .github/workflows"):
        scan_repository(tmp_path)
    with pytest.raises(WorkflowError, match="does not exist"):
        scan_repository(tmp_path / "missing")
    write(tmp_path, "on: push")
    assert scan_repository(tmp_path / ".github/workflows").files == ["ci.yml"]


def test_own_workflows_scan_cleanly():
    report = scan_repository(ROOT)
    assert not report.incomplete and len(report.files) == 2
    assert not [item for item in report.findings if item.severity is Severity.HIGH]


def test_checks_are_unique_and_explained():
    identifiers = [check.identifier for check in CHECKS]
    assert identifiers == [f"AWSH-GHA-{number:03}" for number in range(1, 6)]
    for identifier in identifiers:
        assert describe_check(identifier.lower())["Check"] == identifier
