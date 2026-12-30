"""One role with everything that meets in it, and what workflows say about its rights."""

from dataclasses import replace
import json

import pytest

from awsherlock import demo
from awsherlock.agent.session import AgentError, AgentSession, Scan
from awsherlock.agent.tools import build_tools
from awsherlock.evaluation import evaluate_snapshot
from awsherlock.load.models import read_measurements
from awsherlock.roles import named, role_stories
from awsherlock.snapshot import read_snapshot
from awsherlock.workflows.links import link_roles, report_to_dict
from awsherlock.workflows.rules import scan_repository
from test_leads_v2 import ACCOUNT, function, instance, role, runs_as, service, snapshot
from test_powerful_leads import AWS, EVERYTHING, POWER_USER, policy, statement, with_policies
from test_screen import screen
from test_workflows import ENTRY, write

HUB = "token.actions.githubusercontent.com"


def scan(*resources, links=()):
    value = snapshot(list(resources), relationships=tuple(links), version=2)
    return Scan("scan-1", value, evaluate_snapshot(value))


def entrance(kind, who, limit="none", *names):
    return {"kind": kind, "who": who, "limit": limit, "names": list(names)}


def entered_by(its_role, *entrances):
    return replace(its_role, data={**its_role.data, "trust": list(entrances)})


def texts(ways):
    return [way.text for way in ways]


@pytest.fixture
def example():
    value = read_snapshot(demo.snapshot())
    return (
        [Scan("scan-1", value, evaluate_snapshot(value))],
        scan_repository(demo.pipeline()),
        read_measurements(demo.load()),
    )


def test_the_scan_the_workflow_and_the_load_meet_in_one_role(example):
    story = role_stories(*example)[0]
    assert story.name == "example-webhook-role" and story.strong and story.open_ways == 2
    assert "Workflow deploy.yml, job deploy, which outsiders can start" in texts(story.entrances)
    assert "has a web address without a sign-in" in story.workloads[0].text
    assert "16,060 requests were refused" in story.load[0]
    assert story.advice.startswith("2 ways from outside lead to these rights. Narrow")
    assert not any(entry.startswith(("/cicd", "/load")) for entry in story.missing)


def test_what_was_not_looked_at_is_said(example):
    story = role_stories(example[0])[0]
    assert story.open_ways == 1 and story.load == ()
    assert {entry.split()[0] for entry in story.missing} == {"/scan", "/cicd", "/load"}


@pytest.mark.parametrize(
    ("entry", "text", "is_open"),
    [
        (entrance("anyone", "*"), "Anybody with an AWS account", True),
        (entrance("anyone", "*", "organization"), "from an AWS organization it names", False),
        (entrance("github", HUB), "Any GitHub repository, also of other people", True),
        (
            entrance("github", HUB, "organization", "repo:acme/*"),
            "Every GitHub repository of acme",
            False,
        ),
        (entrance("github", HUB, "named", "repo:acme/shop:*"), "GitHub Actions: repo:acme", False),
        (entrance("account", "444455556666"), "444455556666, without an external ID", False),
        (entrance("account", "444455556666", "external_id"), "with an external ID", False),
        (
            entrance("account", "arn:aws:iam::444455556666:role/scanner"),
            "scanner of account 444455556666",
            False,
        ),
        (entrance("own_account", ACCOUNT), "Whoever may assume roles in this account", False),
        (
            entrance("own_account", f"arn:aws:iam::{ACCOUNT}:role/tools"),
            "tools in this account",
            False,
        ),
        (service("ecs-tasks.amazonaws.com"), "AWS service ecs-tasks", False),
        (entrance("provider", "login.example"), "sign in with login.example", False),
        (entrance("unknown", "an identity that no longer exists"), "An identity that no", False),
    ],
)
def test_every_entrance_has_words(entry, text, is_open):
    (story,) = role_stories([scan(entered_by(role(), entry))])
    (way,) = story.entrances
    assert text in way.text and way.open is is_open


def test_a_scan_without_trust_policies_says_so():
    old = role()
    del old.data["trust"]
    (story,) = role_stories([scan(old)])
    assert story.entrances is None and story.open_ways == 0
    assert story.to_dict()["who_can_enter"] is None


def test_open_ways_to_strong_rights_come_first():
    weak, strong = role("a-weak", broad_check="none"), role("strong")
    quiet = role("b-quiet")
    shop, batch = function("shop"), instance(public=False, imdsv1=False)
    links = (runs_as(shop, strong), runs_as(batch, quiet))
    stories = role_stories([scan(weak, quiet, strong, shop, batch, links=links)])
    assert [story.name for story in stories] == ["strong", "b-quiet", "a-weak"]
    assert "No way from outside" in stories[1].advice and "Nothing stands out" in stories[2].advice


def test_roles_only_aws_can_change_are_left_out():
    own = role("AWSServiceRoleForSupport")
    arn = f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/support.amazonaws.com/{own.resource_id}"
    assert role_stories([scan(replace(own, resource_arn=arn))]) == []


def test_names_are_found_exactly_before_in_part():
    stories = role_stories([scan(role("web"), role("web-admin"), role("other"))])
    assert [story.name for story in named(stories, "WEB")] == ["web"]
    assert {story.name for story in named(stories, "we")} == {"web", "web-admin"}
    assert named(stories, f"arn:aws:iam::{ACCOUNT}:role/other")[0].name == "other"
    assert named(stories, "nobody") == []


COMPANY = f"arn:aws:iam::{ACCOUNT}:policy/company-admin"


@pytest.mark.parametrize(
    ("its_role", "others", "text", "lead"),
    [
        (
            with_policies(attached=[COMPANY]),
            (policy("company-admin", EVERYTHING),),
            "may do everything in the account",
            True,
        ),
        (
            with_policies(attached=[f"{AWS}PowerUserAccess"]),
            (policy("PowerUserAccess", POWER_USER, owner="aws"),),
            "may do nearly everything",
            True,
        ),
        (
            with_policies(statement(["iam:AttachRolePolicy"])),
            (),
            "could make itself an administrator",
            True,
        ),
        (
            with_policies(attached=[COMPANY]),
            (policy("company-admin", statement(["s3:*"], ["arn:aws:s3:::one"])),),
            "has wildcard permissions",
            True,
        ),
        (
            with_policies(statement(["s3:GetObject"], ["arn:aws:s3:::one/key"])),
            (),
            "no broad policy was found on it",
            False,
        ),
    ],
)
def test_workflows_know_a_role_by_all_its_policies(tmp_path, its_role, others, text, lead):
    """A company's own administrator policy once counted as "no broad policy"."""
    write(tmp_path, ENTRY.replace("ROLE", its_role.resource_arn))
    report, scans = scan_repository(tmp_path), [scan(its_role, *others)]
    (link,) = link_roles(report, scans)
    assert text in link.describe()
    entry = report_to_dict(report, scans)["findings"][0]
    assert (entry["lead"] is not None) is lead


def test_the_model_gets_the_same_story(example):
    session = AgentSession(snapshot=example[0][0].snapshot)
    session.workflow_root = demo.pipeline()
    session.loads = {entry.region: entry for entry in example[2]}
    tool = {tool.__name__: tool for tool in build_tools(session)}["get_role"]
    listed = json.loads(tool())
    assert listed["roles"][0]["role"] == "example-webhook-role" and listed["total"] == 2
    story = json.loads(tool("example-webhook-role"))
    assert story["open_ways"] == 2 and story["who_can_enter"][0]["open"] is False
    index = story["findings"][0]["index"]
    finding = session.get("scan-1").report.findings[index]
    assert finding.id == story["findings"][0]["check_id"]
    with pytest.raises(AgentError, match="No role has that name"):
        tool("nobody")


@screen(size=(150, 60))
async def test_the_page_of_a_role(screen):
    await screen.enter("/role")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter("/demo")
    await screen.enter("/role")
    assert isinstance(screen.app.items[0].story.name, str)
    await screen.enter("1")
    page = " ".join(screen.page().split())
    for text in (
        "2 ways from outside lead to these rights",
        "Who can enter ● Workflow deploy.yml",
        "It may do everything in the account",
        "16,060 requests were refused",
        "not tried",
    ):
        assert text in page
    assert "/scan iam" not in page  # The example cannot be scanned.
    await screen.enter("/fix 1")  # What the advice says: its rights first.
    assert "detach-role-policy" in screen.page()
    await screen.enter("/role batch")
    assert "example-batch-role" in screen.page()
    await screen.enter("/role nobody")
    assert "No role of this scan is named nobody" in " ".join(screen.page().split())


@screen()
async def test_a_lead_names_the_page_of_its_role(screen):
    await screen.enter("/demo")
    await screen.enter("/leads")
    await screen.enter("1")
    assert "/role example-webhook-role shows who can enter" in " ".join(screen.page().split())
