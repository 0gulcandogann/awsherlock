"""Checks for ECR repositories, ECS services and EKS clusters."""

from awsherlock.models import Severity
from awsherlock.rules.fact_rule import FactRule, broad_managed_policies, broad_statements

_ECR = "https://docs.aws.amazon.com/AmazonECR/latest/userguide/"
_ECS = "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/"
_EKS = "https://docs.aws.amazon.com/eks/latest/userguide/"
_EVERYBODY = {"0.0.0.0/0", "::/0"}


def _open_to(value: dict) -> dict | None:
    open_to = [cidr for cidr in value["cidrs"] if cidr in _EVERYBODY]
    return {"public": True, "cidrs": open_to} if value["public"] and open_to else None


ECR_RULES = (
    FactRule(
        "ecr",
        "repository",
        "ECR",
        1,
        Severity.HIGH,
        "policy",
        "Repository policy allows everybody",
        "A statement without a condition allows any AWS account to use this repository.",
        "Other people may pull your images, or replace them if the policy allows a push.",
        "Name the accounts or roles that need the repository.",
        _ECR + "repository-policies.html",
        broad_statements,
    ),
    FactRule(
        "ecr",
        "repository",
        "ECR",
        2,
        Severity.MEDIUM,
        "scanned",
        "New images are not scanned",
        "Neither the repository nor a rule of the registry scans images when they are pushed.",
        "Known vulnerabilities in an image stay unnoticed.",
        "Turn on scan on push for the registry with a filter that matches this repository.",
        _ECR + "image-scanning.html",
        lambda value: {"scanned": False} if value is False else None,
    ),
    FactRule(
        "ecr",
        "repository",
        "ECR",
        3,
        Severity.LOW,
        "mutable_tags",
        "Image tags can be overwritten",
        "Somebody who may push can point an existing tag at another image.",
        "What runs under a tag can change without a change in the deployment.",
        "Make tags immutable, or deploy images by digest.",
        _ECR + "image-tag-mutability.html",
        lambda value: {"mutable": True} if value else None,
    ),
)

ECS_RULES = (
    FactRule(
        "ecs",
        "task-definition",
        "ECS",
        1,
        Severity.HIGH,
        "privileged",
        "Container runs with the privileges of its host",
        "A container of a task definition that a service uses is privileged.",
        "Whoever takes over the container has nearly the rights of root on the instance.",
        "Remove privileged, and add only the Linux capabilities the container needs.",
        _ECS + "security-tasks-containers.html",
        lambda value: value,
    ),
    FactRule(
        "ecs",
        "task-definition",
        "ECS",
        2,
        Severity.HIGH,
        "secret_like_names",
        "Plaintext container variable looks like a secret",
        "Environment variables have names that suggest a secret. Values are not kept.",
        "Anyone who can view the task definition can read them, in old revisions too.",
        "Move the value to Secrets Manager or Parameter Store and rotate it.",
        _ECS + "specifying-sensitive-data.html",
        lambda value: value,
    ),
    FactRule(
        "ecs",
        "service",
        "ECS",
        3,
        Severity.MEDIUM,
        "public_ip",
        "Service gives its tasks public addresses",
        "Tasks of this service get a public IP address when they start.",
        "Security groups are then all that keeps the internet away from the tasks.",
        "Use private subnets with a load balancer in front, and NAT or VPC endpoints to go out.",
        _ECS + "task-networking-awsvpc.html",
        lambda value: {"assign_public_ip": True} if value else None,
    ),
    FactRule(
        "ecs",
        "task-definition",
        "ECS",
        4,
        Severity.HIGH,
        "role_policies",
        "Task role has a broad AWS-managed policy",
        "The role of the containers has AdministratorAccess or PowerUserAccess attached.",
        "Whoever takes over a container may act with this role. Effective permissions are not "
        "simulated.",
        "Give the task role only the actions and resources the containers need.",
        _ECS + "task-iam-roles.html",
        broad_managed_policies,
    ),
)

EKS_RULES = (
    FactRule(
        "eks",
        "cluster",
        "EKS",
        1,
        Severity.MEDIUM,
        "public_endpoint",
        "Kubernetes API answers the whole internet",
        "The cluster's public endpoint accepts connections from any address. A sign-in is still "
        "needed.",
        "Stolen credentials work from everywhere, and a flaw in the API is reachable by anybody.",
        "Limit the endpoint to your networks, or make it private.",
        _EKS + "cluster-endpoint.html",
        _open_to,
    ),
    FactRule(
        "eks",
        "cluster",
        "EKS",
        2,
        Severity.MEDIUM,
        "audit_log",
        "Cluster keeps no audit log",
        "The audit log of the control plane is not sent to CloudWatch Logs.",
        "After an incident nobody can see who did what in the cluster.",
        "Turn on the audit log. CloudWatch Logs bills it by volume.",
        _EKS + "control-plane-logs.html",
        lambda value: {"audit": False} if value is False else None,
    ),
)
