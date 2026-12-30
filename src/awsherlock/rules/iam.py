"""IAM risk indicators, not an effective-permission simulation."""

from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
import re

from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.fact_rule import FactRule
from awsherlock.rules.identity import IDENTITY_RULES
from awsherlock.rules.settings import PASSWORD_RULES
from awsherlock.rules.trust import TRUST_RULES

# AWS requires a wildcard below these resources, so it does not widen the policy: the objects
# of one bucket, the streams of one log group, the indexes of one table, and the random
# suffix of one secret. The resource itself must be named in full.
_ONE = r"arn:[^:*?]+:{service}:[^:*?]+:[0-9]{{12}}:"
_INSIDE_ONE_RESOURCE = re.compile(
    "|".join(
        (
            r"arn:[^:*?]+:s3:::[^/:*?]+/.+",
            _ONE.format(service="logs") + r"log-group:[^:*?]+:(\*|log-stream:.+)",
            _ONE.format(service="dynamodb") + r"table/[^/*?]+/(index|stream)/.+",
            _ONE.format(service="secretsmanager") + r"secret:[^:*?]+-\?{6}",
        )
    )
)


# Policies of service-linked roles. Only AWS can change them or attach them elsewhere.
_AWS_ONLY = re.compile(r"arn:[^:]+:iam::aws:policy/aws-service-role/.+")
# Nobody can narrow the other policies of AWS either, but one can choose a different one.
_BY_AWS = re.compile(r"arn:[^:]+:iam::aws:policy/.+")
_ONLY_READS = re.compile(r"[^:*?]+:(batchget|describe|get|head|list|lookup|search|view)[^:]*", re.I)
_REPORTED_ON_THE_ROLE = "policy/AdministratorAccess"  # AWSH-IAM-001 names who has it.


def _choice_of_aws(arn: str, number: int, statement: dict) -> bool:
    """What a policy of AWS cannot do otherwise. It cannot name resources of your account."""
    if _BY_AWS.fullmatch(arn) is None:
        return False
    wild = [action for action in statement["actions"] if "*" in action or "?" in action]
    return (
        number == 3
        or arn.endswith(_REPORTED_ON_THE_ROLE)
        or not (statement["not_actions"] or any(not _ONLY_READS.fullmatch(a) for a in wild))
    )


# What a workload needs to write its own logs. Every Lambda function gets it, and on "*" it
# still reads nothing and changes nothing else.
_WRITE_LOGS = {"logs:createloggroup", "logs:createlogstream", "logs:putlogevents"}


def _only_writes_logs(statement: dict) -> bool:
    named = {action.lower() for action in statement["actions"]}
    return named <= _WRITE_LOGS and not (statement["not_actions"] or statement["not_resources"])


@lru_cache(maxsize=1)
def _star_only() -> frozenset[str]:
    """Actions for which AWS accepts no resource, from scripts/update_star_only.py."""
    text = files("awsherlock").joinpath("star_only.txt").read_text(encoding="utf-8")
    return frozenset(
        f"{service}:{action}".lower()
        for service, *actions in map(str.split, text.splitlines())
        for action in actions
    )


def _needs_the_star(statement: dict) -> bool:
    """Whether none of its actions can be limited to a resource. One name AWS added later can."""
    return not (statement["not_actions"] or statement["not_resources"]) and all(
        action.lower() in _star_only() for action in statement["actions"]
    )


def allows_everything(statement: dict) -> bool:
    """The rights of AdministratorAccess, written by somebody else."""
    return (
        statement["effect"] == "Allow"
        and not (statement["conditional"] or statement["not_actions"] or statement["not_resources"])
        and any(action in {"*", "*:*"} for action in statement["actions"])
        and "*" in statement["resources"]
    )


def _too_wide(item: str, key: str) -> bool:
    if "*" not in item and "?" not in item:
        return False
    return key == "actions" or _INSIDE_ONE_RESOURCE.fullmatch(item) is None


@dataclass(frozen=True)
class IAMRule:
    number: int
    required_fact: str
    title: str
    remediation: str
    risk: str

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "iam":
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required IAM facts were not collected")
        value = resource.data[self.required_fact]
        if self.number == 1:
            matches = [
                arn
                for arn in value
                if arn.split(":", 5)[-1] == "policy/AdministratorAccess"
                and len(arn.split(":")) == 6
                and arn.split(":")[4] == "aws"
            ]
        elif self.number in (2, 3) and _AWS_ONLY.fullmatch(resource.resource_arn or ""):
            matches = []
        elif self.number in (2, 3):
            key = "actions" if self.number == 2 else "resources"
            matches = [
                statement
                for statement in value
                if statement["effect"] == "Allow"
                and not allows_everything(statement)  # AWSH-IAM-021 says it.
                and not _only_writes_logs(statement)
                and not _choice_of_aws(resource.resource_arn or "", self.number, statement)
                and not (self.number == 3 and _needs_the_star(statement))
                and (
                    statement[f"not_{key}"] or any(_too_wide(item, key) for item in statement[key])
                )
            ]
        elif self.number == 4:
            matches = value if value["console"] and not value["mfa"] else []
        elif self.number == 5:
            matches = value if value["active"] and value["days"] > 90 else []
        else:
            matches = value if value["days"] > 90 else []
        if not matches:
            return []
        return [
            Finding(
                id=f"AWSH-IAM-{self.number:03}",
                title=self.title,
                description=(
                    "IAM configuration risk indicator. Conditions, explicit denies, permission boundaries, "
                    "and organization controls may restrict effective access."
                    if self.number <= 3
                    else self.title + (". Threshold: 90 days." if self.number > 4 else ".")
                ),
                severity=Severity.HIGH if self.number in (1, 4) else Severity.MEDIUM,
                service="iam",
                account_id=resource.account_id,
                region=None,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: matches},
                risk=self.risk,
                remediation=self.remediation,
                references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"],
            )
        ]


IAM_RULES = (
    IAMRule(
        1,
        "attached",
        "AdministratorAccess is directly attached",
        "Replace broad administrative access with task-specific permissions.",
        "Whoever gets hold of this identity can do anything in the account.",
    ),
    IAMRule(
        2,
        "statements",
        "Policy allows wildcard actions or NotAction",
        "Review wildcard/complement actions and narrow permissions where possible.",
        "It allows more actions than named here, also ones that AWS adds later.",
    ),
    IAMRule(
        3,
        "statements",
        "Policy allows wildcard resources or NotResource",
        "Scope resources where the actions support resource-level permissions.",
        "The actions work on every resource that fits, also on ones created later.",
    ),
    IAMRule(
        4,
        "console_mfa",
        "Console user has no registered MFA device",
        "Register and enforce MFA for console access.",
        "The password alone is enough to sign in, so a stolen one opens the account.",
    ),
    IAMRule(
        5,
        "key_age",
        "Active access key is older than 90 days",
        "Prefer temporary credentials; rotate required long-lived keys.",
        "The longer a key exists, the more places may hold a copy of it.",
    ),
    IAMRule(
        6,
        "key_stale",
        "Active access key is potentially stale",
        "Review keys unused for over 90 days and disable unnecessary credentials.",
        "A key that nobody uses is not missed when somebody else uses it.",
    ),
)


@dataclass(frozen=True)
class RootRule:
    """The root user can do everything, and no policy limits it."""

    number: int
    required_fact: str
    title: str
    remediation: str

    def evaluate(self, resource: Resource) -> list[Finding]:
        if self.required_fact not in resource.data:
            raise ValueError("Required root user facts were not collected")
        value = resource.data[self.required_fact]
        if self.required_fact == "root_keys":
            wrong = value["present"]
        else:  # Without a password nobody can sign in, so there is nothing to protect.
            wrong = value["sign_in"] and not value["mfa"]
        if not wrong:
            return []
        return [
            Finding(
                id=f"AWSH-IAM-{self.number:03}",
                title=self.title,
                description=(
                    "The root user has every permission in the account, and no policy can limit it."
                ),
                severity=Severity.CRITICAL,
                service="iam",
                account_id=resource.account_id,
                region=None,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: value},
                risk="Whoever gets hold of these credentials controls the whole account.",
                remediation=self.remediation,
                references=[
                    "https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html"
                ],
            )
        ]


ROOT_RULES = (
    RootRule(
        13,
        "root_keys",
        "Root user has access keys",
        "Use a role or an IAM Identity Center user instead, then delete the root user's keys.",
    ),
    RootRule(
        14,
        "root_mfa",
        "Root user has no second factor",
        "Register a passkey, a security key or an authenticator app for the root user.",
    ),
)


@dataclass(frozen=True)
class DirectPolicyRule:
    """Both kinds of policies of a user. The statements are kept only after the list was read."""

    number: int = 17
    resource_type: str = "user"
    kinds: tuple[str, ...] = ("user",)
    required_fact: str = "statements"
    title: str = "Policies are attached to a user"
    remediation: str = "Give the permissions to a group or a role and let the user join it."

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != "iam" or resource.resource_type != self.resource_type:
            return []
        attached, inline = resource.data["attached"], len(resource.data["statements"])
        if not attached and not inline:
            return []
        return [
            Finding(
                id="AWSH-IAM-017",
                title=self.title,
                description="The user has permissions of its own and not only through groups.",
                severity=Severity.LOW,
                service="iam",
                account_id=resource.account_id,
                region=None,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={"attached": attached, "inline_statements": inline},
                risk="Permissions of single users are easily forgotten when somebody changes jobs.",
                remediation=self.remediation,
                references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_groups.html"],
            )
        ]


@dataclass(frozen=True)
class OwnAdministratorRule(FactRule):
    """Inline policies, and managed ones that somebody has. AWSH-IAM-001 is about the one of AWS."""

    def evaluate(self, resource: Resource) -> list[Finding]:
        nobody = resource.data.get("attachments") == 0
        if nobody or _BY_AWS.fullmatch(resource.resource_arn or ""):
            return []
        return super().evaluate(resource)


DIRECT_RULES = (DirectPolicyRule(),)
OWN_RULES = (
    OwnAdministratorRule(
        "iam",
        "policy",
        "IAM",
        21,
        Severity.HIGH,
        "statements",
        "Policy of your own allows everything",
        "One statement allows every action on every resource, as AdministratorAccess does. "
        "Permission boundaries and organization policies may still limit who has it.",
        "Whoever gets hold of an identity with it can do anything in the account.",
        "Write down what the identity really does and allow only that.",
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
        lambda statements: [entry for entry in statements if allows_everything(entry)],
        also=("role", "user", "group"),
    ),
)
IAM_RULES += IDENTITY_RULES + ROOT_RULES + PASSWORD_RULES + DIRECT_RULES + TRUST_RULES + OWN_RULES
