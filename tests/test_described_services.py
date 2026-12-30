"""What holds for every service that is described in one file."""

from pathlib import Path
import subprocess
import sys

import pytest

from awsherlock.coverage_intelligence import known_operation
from awsherlock.fixes import fix_for
from awsherlock.gaps import _READS, _SETTINGS
from awsherlock.registry import RESOURCE_FACTS, service_spec
from awsherlock.services import SERVICES

ROOT = Path(__file__).resolve().parents[1]
CHECKS = [(service, check) for service in SERVICES for check in service.checks]


@pytest.mark.parametrize("service", SERVICES, ids=lambda service: service.identifier)
def test_a_service_is_complete(service):
    assert service_spec(service.identifier).collector is service.collector
    for kind, facts in service.facts.items():
        assert RESOURCE_FACTS[(service.identifier, kind)] == set(facts)
        for name, fact in facts.items():
            assert bool(fact.unknown) == bool(fact.operation), name  # Both, or it only describes.
            assert not fact.operation or fact.operation in service.reads, name
    for operation, read in service.reads.items():
        assert known_operation(service.identifier, operation) == operation
        assert read.actions and all(":" in action for action in read.actions)
        assert read.subject or _READS[service.identifier][operation].facts, operation


@pytest.mark.parametrize("service, check", CHECKS, ids=lambda item: getattr(item, "identifier", ""))
def test_a_check_is_complete(service, check):
    assert check.service == service.identifier
    for kind in check.kinds:
        assert check.required_fact in service.facts[kind]
    assert _SETTINGS[service.identifier][check.required_fact]
    assert check.steps and check.reference.startswith("https://")
    for text in (check.title, check.description, check.risk, check.remediation, *check.steps):
        assert "—" not in text and text[0].isupper()
    assert not check.title.endswith(".")


@pytest.mark.parametrize("service, check", CHECKS, ids=lambda item: getattr(item, "identifier", ""))
def test_what_to_look_at_is_an_operation_of_aws(service, check):
    import boto3

    if check.look is None:
        return
    name, operation, parameter = check.look
    client = boto3.Session("x", "x", region_name="us-east-1").client(name)
    assert parameter in client.meta.service_model.operation_model(operation).input_shape.members
    assert fix_for.__module__


def test_the_documents_are_up_to_date():
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/update_service_docs.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert done.returncode == 0, f"Run scripts/update_service_docs.py: {done.stdout}{done.stderr}"
