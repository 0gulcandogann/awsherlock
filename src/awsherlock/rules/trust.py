"""Who may enter a role. The trust policy decides that, not the permissions of the role."""

from awsherlock.models import JSONValue, Severity
from awsherlock.rules.fact_rule import FactRule
from awsherlock.trust_facts import ACCOUNT, ANYONE, GITHUB, NONE, ORGANIZATION

_OIDC = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html"
_THIRD_PARTY = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html"
)


def _entrances(*wanted: tuple[str, str]):
    def match(value: list[dict]) -> JSONValue:
        return [entry for entry in value if (entry["kind"], entry["limit"]) in wanted]

    return match


def _rule(number, severity, title, description, risk, remediation, reference, match) -> FactRule:
    return FactRule(
        "iam",
        "role",
        "IAM",
        number,
        severity,
        "trust",
        title,
        description,
        risk,
        remediation,
        reference,
        match,
    )


TRUST_RULES = (
    _rule(
        18,
        Severity.HIGH,
        "Role can be entered by anybody",
        "The trust policy names everybody, or GitHub without the owner of the repository.",
        "Somebody outside can enter the role from their own AWS account or their own GitHub "
        "repository, if they know its name.",
        "Name who may enter. For GitHub, set the sub condition to your repository and branch or "
        "environment.",
        _OIDC,
        _entrances((ANYONE, NONE), (GITHUB, NONE)),
    ),
    _rule(
        19,
        Severity.MEDIUM,
        "Every repository of a GitHub organization can enter a role",
        "The sub condition names the owner, but a wildcard stands for the repository.",
        "Whoever can change a workflow in any repository of the organization, also in a small or "
        "forgotten one, gets the rights of this role.",
        "Name the repository in the sub condition, and the branch or environment where possible.",
        _OIDC,
        _entrances((GITHUB, ORGANIZATION)),
    ),
    _rule(
        20,
        Severity.MEDIUM,
        "Another account can enter a role without an external ID",
        "The trust policy names another AWS account and has no condition.",
        "If that account belongs to a vendor, another customer of theirs could make them use this "
        "role. For an account of your own this is fine.",
        "Ask the vendor for an external ID and require it in the trust policy. For accounts of "
        "your organization, require aws:PrincipalOrgID instead.",
        _THIRD_PARTY,
        _entrances((ACCOUNT, NONE)),
    ),
)
