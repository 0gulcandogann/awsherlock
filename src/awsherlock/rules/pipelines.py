"""CodeBuild and CodePipeline checks over sanitized facts only."""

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
class PipelineRule:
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

    def evaluate(self, resource: Resource) -> list[Finding]:
        if (resource.service, resource.resource_type) != (self.service, self.resource_type):
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required pipeline facts were not collected")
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


_GUIDE = "https://docs.aws.amazon.com/codebuild/latest/userguide/"
_ROLE_RISK = (
    "Anyone who controls what the pipeline runs may act with this role. "
    "Effective permissions are not simulated."
)

CODEBUILD_RULES = (
    PipelineRule(
        "codebuild",
        "project",
        "CB",
        1,
        Severity.HIGH,
        "pull_request_access",
        "Pull requests can start a build without approval",
        "A pull request starts this build with no contributor filter and no comment approval.",
        "If the repository accepts pull requests from outside, their code may run with the "
        "project's role. Repository visibility is not checked.",
        "Require comment approval for pull request builds, or allow only listed contributors "
        "with anchored account IDs.",
        _GUIDE + "pull-request-build-policy.html",
        lambda value: value if value in {"open", "unfiltered"} else None,
    ),
    PipelineRule(
        "codebuild",
        "project",
        "CB",
        2,
        Severity.HIGH,
        "secret_like_names",
        "Plaintext environment variable looks like a secret",
        "Variables stored as plaintext have names that suggest a secret. Values are not kept.",
        "Anyone who can view the project can read plaintext environment variables.",
        "Move the value to Secrets Manager or Parameter Store and rotate it.",
        _GUIDE + "change-project.html",
        lambda value: value,
    ),
    PipelineRule(
        "codebuild",
        "project",
        "CB",
        3,
        Severity.MEDIUM,
        "results_public",
        "Build results are public",
        "Anyone can open this project's build results, logs and artifacts.",
        "Logs and artifacts may reveal internal details or secrets.",
        "Make the project private unless public results are intended.",
        _GUIDE + "public-builds.html",
        lambda value: value,
    ),
    PipelineRule(
        "codebuild",
        "project",
        "CB",
        4,
        Severity.HIGH,
        "role_policies",
        "Build role has a broad AWS managed policy",
        "The project's service role has AdministratorAccess or PowerUserAccess.",
        _ROLE_RISK,
        "Give the build role only the permissions its builds need.",
        _GUIDE + "setting-up-service-role.html",
        broad_managed_policies,
    ),
)
CODEPIPELINE_RULES = (
    PipelineRule(
        "codepipeline",
        "pipeline",
        "CP",
        1,
        Severity.MEDIUM,
        "legacy_github_source",
        "Pipeline uses the older GitHub OAuth connection",
        "The source action signs in to GitHub with a stored OAuth token.",
        "The token is not limited to one repository and does not expire on its own.",
        "Replace the source action with a GitHub App connection.",
        "https://docs.aws.amazon.com/codepipeline/latest/userguide/update-github-action-connections.html",
        lambda value: value,
    ),
    PipelineRule(
        "codepipeline",
        "pipeline",
        "CP",
        2,
        Severity.HIGH,
        "role_policies",
        "Pipeline role has a broad AWS managed policy",
        "The pipeline's service role has AdministratorAccess or PowerUserAccess.",
        _ROLE_RISK,
        "Give the pipeline role only the permissions its stages need.",
        "https://docs.aws.amazon.com/codepipeline/latest/userguide/security-iam.html",
        broad_managed_policies,
    ),
)
