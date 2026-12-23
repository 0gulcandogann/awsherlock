"""Read-only descriptions projected from the canonical check registry."""

from awsherlock.registry import check_specs


def check_catalog() -> list[tuple[str, str, str]]:
    """Return check ID, service and title without collecting or evaluating."""
    return [(spec.identifier, spec.service, spec.title) for spec in check_specs()]


def describe_check(check_id: str) -> dict[str, str] | None:
    """Read registered metadata without constructing sample resources or evaluating."""
    requested = check_id.strip().upper()
    for spec in check_specs():
        if spec.identifier == requested:
            return {
                "Check": spec.identifier,
                "Title": spec.title,
                "Service": spec.service,
                "Required fact": spec.required_fact,
                "Remediation": spec.remediation,
                "Scope": spec.scope_limitations,
            }
    from awsherlock.workflows.rules import CHECKS

    for check in CHECKS:
        if check.identifier == requested:
            return {
                "Check": check.identifier,
                "Title": check.title,
                "Service": "GitHub Actions workflow files",
                "Required fact": "A readable file in .github/workflows",
                "Remediation": check.remediation,
                "Scope": "Local files only; run awsherlock cicd. GitHub settings, job "
                "conditions and approvals are not evaluated.",
            }
    from awsherlock.load.rules import CHECKS as LOAD_CHECKS

    for check in LOAD_CHECKS:
        if check.identifier == requested:
            return {
                "Check": check.identifier,
                "Title": check.title,
                "Service": "Load and scaling",
                "Required fact": "14 days of CloudWatch metrics",
                "Remediation": check.remediation,
                "Scope": "Run awsherlock load. Causes, cost and short spikes are not evaluated.",
            }
    return None
