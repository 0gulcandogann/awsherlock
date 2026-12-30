"""Lambda and Secrets Manager rules consume sanitized facts only."""

from dataclasses import dataclass
from awsherlock.models import Finding, Resource, Severity
from awsherlock.rules.fact_rule import FactRule, broad_statements


@dataclass(frozen=True)
class ServerlessRule:
    service: str
    number: int
    required_fact: str
    title: str
    remediation: str

    def evaluate(self, resource: Resource) -> list[Finding]:
        if resource.service != self.service:
            return []
        if self.required_fact not in resource.data:
            raise ValueError("Required serverless facts were not collected")
        value = resource.data[self.required_fact]
        if self.service == "lambda":
            if self.number == 1:
                matches = [url for url in value if url["auth"] == "NONE"]
            elif self.number == 2:
                matches = [
                    arn
                    for arn in value
                    if arn.split(":", 5)[-1]
                    in {"policy/AdministratorAccess", "policy/PowerUserAccess"}
                    and len(arn.split(":")) == 6
                    and arn.split(":")[4] == "aws"
                ]
            else:
                matches = value if value["deprecated"] else []
            prefix = "LAMBDA"
        else:
            prefix = "SECRET"
            if self.number == 1:
                matches = {"rotation": False} if value is False else []
            elif self.number == 2:
                matches = broad_statements(value)
            else:
                matches = value if value["state"] != "Enabled" else []
        if not matches:
            return []
        return [
            Finding(
                id=f"AWSH-{prefix}-{self.number:03}",
                title=self.title,
                description=self.title
                + ". This is a configuration indicator; effective permissions are not simulated.",
                severity=(
                    Severity.HIGH
                    if (prefix, self.number) in {("LAMBDA", 1), ("LAMBDA", 2), ("SECRET", 2)}
                    else Severity.MEDIUM
                ),
                service=self.service,
                account_id=resource.account_id,
                region=resource.region,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                evidence={self.required_fact: matches},
                risk="The configuration may permit unauthorized access or reduce protection and availability.",
                remediation=self.remediation,
                references=[f"https://docs.aws.amazon.com/{self.service}/"],
            )
        ]


LAMBDA_RULES = (
    ServerlessRule(
        "lambda",
        1,
        "urls",
        "Lambda URL does not require IAM authentication",
        "Review URL access policies and use AWS_IAM authentication where appropriate.",
    ),
    ServerlessRule(
        "lambda",
        2,
        "role_policies",
        "Lambda role has a broad AWS managed policy",
        "Replace AdministratorAccess/PowerUserAccess with least-privilege execution permissions.",
    ),
    ServerlessRule(
        "lambda",
        3,
        "runtime",
        "Lambda managed runtime is deprecated",
        "Migrate to a supported runtime; check the AWS runtime schedule before deployment.",
    ),
    FactRule(
        "lambda",
        "function",
        "LAMBDA",
        4,
        Severity.HIGH,
        "secret_like_names",
        "Function variable looks like a secret",
        "Variables of the function have names that suggest a secret. Values are not kept.",
        "Everybody who may read the configuration of the function can read its variables.",
        "Move the value to Secrets Manager or Parameter Store and rotate it.",
        "https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html",
        lambda value: value,
    ),
    FactRule(
        "lambda",
        "function",
        "LAMBDA",
        5,
        Severity.HIGH,
        "policy",
        "Function policy lets everybody call the function",
        "The function's own policy allows every AWS account, without a condition.",
        "Anybody with an AWS account can run the function with its role, and you pay for it.",
        "Name the accounts or services that call it, and remove the public permission.",
        "https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html",
        broad_statements,
    ),
    FactRule(
        "lambda",
        "function",
        "LAMBDA",
        6,
        Severity.MEDIUM,
        "open_services",
        "Function policy lets a service in for anybody",
        "Every customer of AWS can make a service act for them. Without a condition about the "
        "source, this policy does not ask for whom it acts here.",
        "Somebody else could run the function with their own events, for example from their bucket.",
        "Name the source in the statement: aws:SourceArn, or aws:SourceAccount with your account.",
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
        lambda value: value,
    ),
)
SECRET_RULES = (
    ServerlessRule(
        "secretsmanager",
        1,
        "rotation",
        "Secret automatic rotation is disabled",
        "Configure and test rotation appropriate for the secret.",
    ),
    ServerlessRule(
        "secretsmanager",
        2,
        "policy",
        "Secret resource policy allows a broad principal",
        "Review principal scope, conditions and denies; restrict access to intended identities.",
    ),
    ServerlessRule(
        "secretsmanager",
        3,
        "encryption",
        "Secret KMS key is not enabled",
        "Review KMS key state and restore an appropriate usable encryption key.",
    ),
)
