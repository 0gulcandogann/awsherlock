"""Checks written as data: a fact, what is wrong with it, and what to say about it."""

from collections.abc import Callable
from dataclasses import dataclass, field

from awsherlock.models import Finding, JSONValue, Resource, Severity

_BROAD = {"policy/AdministratorAccess", "policy/PowerUserAccess"}


def broad_managed_policies(policies: list[str]) -> list[str]:
    """AWS-managed AdministratorAccess and PowerUserAccess, in any partition."""
    return [
        arn
        for arn in policies
        if len(parts := arn.split(":")) == 6 and parts[4] == "aws" and parts[5] in _BROAD
    ]


@dataclass(frozen=True)
class FactRule:
    """One check that looks at one fact of one kind of resource. What matches is the evidence."""

    service: str
    resource_type: str
    prefix: str
    number: int
    severity: Severity
    required_fact: str
    title: str
    description: str
    risk: str
    remediation: str
    reference: str
    match: Callable[[JSONValue], JSONValue] = field(repr=False)
    also: tuple[str, ...] = ()  # Other kinds of resources with the same fact.

    @property
    def kinds(self) -> tuple[str, ...]:
        return self.resource_type, *self.also

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != self.service or resource.resource_type not in self.kinds:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required facts were not collected")
        evidence = self.match(resource.data[self.required_fact])
        if not evidence:
            return []
        return [
            Finding(
                id=f"AWSH-{self.prefix}-{self.number:03}",
                title=self.title,
                description=self.description,
                severity=self.severity,
                service=self.service,
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: evidence},
                risk=self.risk,
                remediation=self.remediation,
                references=[self.reference],
            )
        ]


def broad_statements(statements: list[dict]) -> list[dict]:
    """Statements that allow everybody, without any condition that could narrow it."""
    return [
        statement
        for statement in statements
        if statement["effect"] == "Allow"
        and statement["broad_principal"]
        and not statement["conditional"]
    ]
