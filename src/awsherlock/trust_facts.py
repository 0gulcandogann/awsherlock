"""Who may enter a role: what a trust policy says, without its text and without external IDs."""

import json
import re
from urllib.parse import unquote

from awsherlock.collectors.common import InvalidResponse, text_field

# How much a trust policy limits an entrance.
NONE, CONDITION, EXTERNAL_ID, ORGANIZATION, NAMED = (
    "none",
    "condition",
    "external_id",
    "organization",
    "named",
)
LIMITS = frozenset({NONE, CONDITION, EXTERNAL_ID, ORGANIZATION, NAMED})
# Who stands at it.
ANYONE, OWN, ACCOUNT, SERVICE, GITHUB, PROVIDER, UNKNOWN = (
    "anyone",
    "own_account",
    "account",
    "service",
    "github",
    "provider",
    "unknown",
)
KINDS = frozenset({ANYONE, OWN, ACCOUNT, SERVICE, GITHUB, PROVIDER, UNKNOWN})

_GITHUB = "token.actions.githubusercontent.com"
_PRINCIPAL = re.compile(r"(?:arn:[a-z0-9-]+:(?:iam|sts)::)?([0-9]{12})(?::(.+))?")
_ORGANIZATION_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
}
# "repo:" and the owner, which is named in full, then the repository.
_REPOSITORY = re.compile(r"repo:([^/:*?]+)/([^:]*)")


def _listed(value: object) -> list:
    return value if isinstance(value, list) else [value]


def _conditions(statement: dict) -> list[tuple[str, str, list[str]]]:
    """Operator, key and values, with names in small letters."""
    condition = statement.get("Condition", {})
    if not isinstance(condition, dict):
        raise InvalidResponse()
    found = []
    for operator, keys in condition.items():
        if not isinstance(keys, dict):
            raise InvalidResponse()
        for key, values in keys.items():
            name = str(operator).lower().rpartition(":")[2].removesuffix("ifexists")
            found.append((name, str(key).lower(), [str(value) for value in _listed(values)]))
    return found


def _wild(value: str) -> bool:
    return not value.strip("*?")


def _limit(conditions: list[tuple[str, str, list[str]]]) -> str:
    for operator, key, values in conditions:
        if not operator.startswith("string") or "not" in operator or any(map(_wild, values)):
            continue
        if key == "sts:externalid":
            return EXTERNAL_ID
        if key in _ORGANIZATION_KEYS:
            return ORGANIZATION
    return CONDITION if conditions else NONE


def _reach(subject: str) -> str:
    """How many repositories a pattern for the subject of a GitHub token lets in."""
    if _wild(subject):
        return NONE
    if not subject.lower().startswith("repo:"):
        # A subject made of other claims, such as repository_owner:acme.
        return NONE if _wild(subject.partition(":")[2]) else NAMED
    found = _REPOSITORY.match(subject)
    if found is None:  # The owner has a wildcard, so somebody else can register one that fits.
        return NONE
    return ORGANIZATION if _wild(found.group(2)) else NAMED


def _github(conditions: list[tuple[str, str, list[str]]]) -> tuple[str, list[str]]:
    """The limit and the subjects. Every condition has to fit, so the narrowest one counts."""
    order = (NONE, ORGANIZATION, NAMED)
    limit, subjects = NONE, []
    for operator, key, values in conditions:
        if not key.startswith(f"{_GITHUB}:") or key.endswith(":aud") or "not" in operator:
            continue
        if key != f"{_GITHUB}:sub":
            # Another claim, for example the owner. What it lets in is not judged.
            narrow = NONE if any(map(_wild, values)) else NAMED
        elif operator == "stringlike":
            narrow = min((_reach(value) for value in values), key=order.index, default=NONE)
            subjects = values
        elif operator.startswith("stringequals"):  # There a star is only a letter.
            narrow, subjects = NAMED, values
        else:
            continue
        limit = max(limit, narrow, key=order.index)
    return limit, sorted(set(subjects))


def _principals(statement: dict) -> list[tuple[str, str]]:
    if "NotPrincipal" in statement:
        return [("AWS", "*")]
    principal = statement.get("Principal")
    if isinstance(principal, str):
        principal = {"AWS": principal}
    if not isinstance(principal, dict) or not principal:
        raise InvalidResponse()
    return [
        (str(kind), text_field(value))
        for kind, values in principal.items()
        for value in _listed(values)
    ]


def entrances(document: object, account_id: str) -> list[dict]:
    """One entry for everybody a trust policy lets in. Only statements that allow count."""
    if isinstance(document, str):
        try:
            document = json.loads(unquote(document))
        except (ValueError, RecursionError):
            raise InvalidResponse() from None
    statements = _listed(document.get("Statement")) if isinstance(document, dict) else [None]
    if any(
        not isinstance(statement, dict) or statement.get("Effect") not in {"Allow", "Deny"}
        for statement in statements
    ):
        raise InvalidResponse()
    # A statement that denies can narrow every other one. How far is not judged.
    denied = any(statement["Effect"] == "Deny" for statement in statements)
    found: list[dict] = []
    for statement in statements:
        if statement["Effect"] == "Deny":
            continue
        actions = [str(action).lower() for action in _listed(statement.get("Action", "sts:*"))]
        if not any(
            action == "*" or action.startswith("sts:assume") or action == "sts:*"
            for action in actions
        ):
            continue
        conditions = _conditions(statement)
        for kind, value in _principals(statement):
            names: list[str] = []
            limit = _limit(conditions)
            if kind == "Service":
                who, entry = value, SERVICE
            elif kind == "Federated":
                provider = value.partition("oidc-provider/")[2]
                who, entry = provider or value.rpartition("/")[2], PROVIDER
                if provider == _GITHUB:
                    entry = GITHUB
                    limit, names = _github(conditions)
            elif kind == "AWS" and value == "*":
                who, entry = "*", ANYONE
            elif kind == "AWS" and (known := _PRINCIPAL.fullmatch(value)):
                rest = known.group(2) or "root"
                who = known.group(1) if rest == "root" else value
                entry = OWN if known.group(1) == account_id else ACCOUNT
            else:  # The ID of an identity that was deleted, or something new.
                who, entry = "an identity that no longer exists", UNKNOWN
            if limit == NONE and denied:
                limit = CONDITION
            item = {"kind": entry, "who": who, "limit": limit, "names": names}
            if item not in found:
                found.append(item)
    return found
