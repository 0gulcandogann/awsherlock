"""Normalize resource policy structure; conditions are recorded, not evaluated."""

import json
from awsherlock.collectors.common import InvalidResponse, text_field


def _entries(document: object) -> list[dict]:
    """The statements as they are written."""
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (ValueError, RecursionError):
            raise InvalidResponse() from None
    if not isinstance(document, dict) or "Statement" not in document:
        raise InvalidResponse()
    entries = document["Statement"]
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or any(
        not isinstance(entry, dict) or entry.get("Effect") not in {"Allow", "Deny"}
        for entry in entries
    ):
        raise InvalidResponse()
    return entries


def _listed(value: object) -> list:
    return value if isinstance(value, list) else [value]


def _refuses_plain_requests(statement: dict) -> bool:
    """A Deny for everybody and every S3 action whose only condition is a missing TLS."""
    principal = statement.get("Principal")
    everybody = principal == "*" or (
        isinstance(principal, dict) and "*" in _listed(principal.get("AWS"))
    )
    actions = {str(action).lower() for action in _listed(statement.get("Action"))}
    condition = statement.get("Condition")
    if statement["Effect"] != "Deny" or not everybody or not actions & {"*", "s3:*"}:
        return False
    if not isinstance(condition, dict) or len(condition) != 1:
        return False
    ((operator, keys),) = condition.items()
    if operator not in {"Bool", "BoolIfExists"} or not isinstance(keys, dict) or len(keys) != 1:
        return False
    ((key, wanted),) = keys.items()
    values = [str(value).lower() for value in _listed(wanted)]
    return key.lower() == "aws:securetransport" and values == ["false"]


def requires_tls(document: object, bucket_arn: str) -> bool:
    """Whether a bucket policy refuses every request without TLS, to the bucket and its objects."""
    patterns = [
        str(pattern)
        for statement in _entries(document)
        if _refuses_plain_requests(statement)
        for pattern in _listed(statement.get("Resource"))
    ]
    starts = [pattern[:-1] for pattern in patterns if pattern.endswith("*")]
    bucket = bucket_arn in patterns or any(bucket_arn.startswith(start) for start in starts)
    return bucket and any(f"{bucket_arn}/".startswith(start) for start in starts)


_SOURCE = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner"} | {
    "aws:sourceorgid",
    "aws:sourceorgpaths",
}


def open_services(document: object) -> list[str]:
    """AWS services that may use the resource on behalf of anybody.

    A service acts for all of its customers. Only a condition about the source, or about the
    organization, says for whom it may do so here.
    """
    if document is None:
        return []
    found = set()
    for statement in _entries(document):
        principal, condition = statement.get("Principal"), statement.get("Condition") or {}
        if statement["Effect"] != "Allow" or not isinstance(principal, dict):
            continue
        if not isinstance(condition, dict) or not all(
            isinstance(keys, dict) for keys in condition.values()
        ):
            raise InvalidResponse()
        keys = {str(key).lower() for keys in condition.values() for key in keys}
        if not keys & _SOURCE:
            found.update(text_field(name) for name in _listed(principal.get("Service", [])))
    return sorted(found)


def statements(document: object) -> list[dict]:
    if document is None:
        return []
    output = []
    for statement in _entries(document):
        if ("Principal" in statement) == ("NotPrincipal" in statement):
            raise InvalidResponse()
        principal = statement.get("Principal", statement.get("NotPrincipal"))
        if isinstance(principal, dict):
            values = []
            for value in principal.values():
                values.extend(value if isinstance(value, list) else [value])
        else:
            values = principal if isinstance(principal, list) else [principal]
        values = [text_field(value) for value in values]
        if not values:
            raise InvalidResponse()
        if ("Action" in statement) == ("NotAction" in statement):
            raise InvalidResponse()
        actions = statement.get("Action", statement.get("NotAction"))
        actions = actions if isinstance(actions, list) else [actions]
        actions = [text_field(value) for value in actions]
        if not actions or (
            "Condition" in statement and not isinstance(statement["Condition"], dict)
        ):
            raise InvalidResponse()
        output.append(
            {
                "effect": statement["Effect"],
                "broad_principal": "NotPrincipal" in statement or "*" in values,
                "conditional": bool(statement.get("Condition")),
                "actions": actions,
            }
        )
    return output
