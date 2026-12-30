"""A service in one file: what is read, what is wrong with it, how to correct it.

Everything that names a service elsewhere, such as the registry, the validation of snapshots, the
gaps of a scan and the corrections, takes it from here. A module in this folder describes one
service and is listed in __init__.py.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from awsherlock.aws.context import ScanContext
from awsherlock.collectors.common import CollectionResult
from awsherlock.rules.fact_rule import FactRule


@dataclass(frozen=True)
class Fact:
    """Something that is known about a resource after a scan."""

    shape: Any  # As in fact_validation: a type, a list with one shape, or a map of shapes.
    operation: str = ""  # The read that it comes from.
    unknown: str = ""  # What nobody knows without it. Empty: it only describes the resource.


@dataclass(frozen=True)
class Read:
    """A request to AWS, by the name that an issue of the scan has."""

    actions: tuple[str, ...]  # The IAM actions that allow it.
    subject: str = ""  # What is missing if it fails before a resource is known.


@dataclass(frozen=True, kw_only=True)
class Check(FactRule):
    """A rule with its correction. The steps are for a person, as nothing here is run."""

    steps: tuple[str, ...]
    careful: str = ""
    look: tuple[str, str, str] | None = None  # Service, operation and the parameter for the name.
    cost: tuple[str, str] | None = None  # What AWS charges from then on, and its price page.
    from_outside: bool = False  # Somebody outside the account may get to it.
    entrance: str = ""  # What it says about the way into the role of the resource, after its name.

    @property
    def identifier(self) -> str:
        return f"AWSH-{self.prefix}-{self.number:03}"


@dataclass(frozen=True, kw_only=True)
class Service:
    identifier: str
    scope: str  # What is looked at, and what is not.
    collector: Callable[[ScanContext], CollectionResult]
    facts: Mapping[str, Mapping[str, Fact]]  # By kind of resource.
    reads: Mapping[str, Read]
    checks: tuple[Check, ...]
    whole_account: bool = False  # The same answer in every region.
    kinds: Mapping[str, str] = field(default_factory=dict)  # Words for what runs with a role.
