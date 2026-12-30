"""Ways in which an IAM identity could make itself an administrator.

This reads the policies in a saved scan, with permission boundaries. It is not a simulation:
conditions, session policies and organization policies can still stop a path. A trust policy counts
where an identity enters a role. Only what is allowed without a condition counts.
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace
import re
from typing import Any

from awsherlock.models import Resource
from awsherlock.snapshot import Snapshot

_ADMINISTRATOR = "AdministratorAccess"
_MOST_TARGETS = 5


@dataclass(frozen=True)
class Method:
    method_id: str
    title: str
    actions: tuple[str, ...]
    how: str
    instead: str
    trusted: str = ""  # The service that has to be let in by a role that is passed on.
    on_target: bool = False  # Every action is about the target, not only the first.
    starts: str = ""  # What a role is passed on to, in words.


@dataclass(frozen=True)
class Path:
    identity: Resource
    method: Method
    targets: tuple[str, ...]  # What the last step works on, by name.
    more: int = 0
    also: tuple[str, ...] = ()  # The same way with other services. One correction closes all.


@dataclass(frozen=True)
class Paths:
    found: tuple[Path, ...]
    administrators: tuple[str, ...]
    unread: tuple[str, ...]  # Attached policies whose content is not in the scan.
    unread_identities: tuple[str, ...] = ()  # Their own policies could not be read.


_NARROW = "Limit the action to named resources that are not administrators, or remove it."
_PASS = "Limit iam:PassRole to the exact roles this identity needs, with iam:PassedToService."


def _method(
    method_id: str, title: str, actions: str, how: str, instead: str = _NARROW, **more: Any
) -> Method:
    return Method(method_id, title, tuple(actions.split()), how, instead, **more)


_OWN_POLICY = _method(
    "OWN-POLICY-VERSION",
    "can rewrite a policy that is attached to it",
    "iam:CreatePolicyVersion",
    "A new default version of its own policy may allow everything.",
)
_ATTACH = {
    kind: _method(
        "ATTACH-TO-ITSELF",
        "can attach AdministratorAccess to itself",
        f"iam:Attach{kind.title()}Policy",
        "One call attaches any managed policy to its own identity.",
    )
    for kind in ("user", "role", "group")
}
_PUT = {
    kind: _method(
        "WRITE-OWN-INLINE-POLICY",
        "can write itself an inline policy",
        f"iam:Put{kind.title()}Policy",
        "An inline policy it writes may allow everything.",
    )
    for kind in ("user", "role", "group")
}
_FREE = _method(
    "REMOVE-OWN-BOUNDARY",
    "can take away the boundary that limits it",
    "",  # Which of two actions depends on the kind of identity.
    "Its own policies already allow everything. Only its permission boundary holds it back.",
    "Deny changes of permission boundaries in the boundary itself.",
)
_JOIN = _method(
    "JOIN-ADMIN-GROUP",
    "can add users to an administrator group",
    "iam:AddUserToGroup",
    "A user in the group is an administrator from then on.",
)
_CREDENTIALS = (
    _method(
        "NEW-KEY-FOR-ADMIN",
        "can create an access key for an administrator",
        "iam:CreateAccessKey",
        "The new key acts as that user.",
    ),
    _method(
        "NEW-PASSWORD-FOR-ADMIN",
        "can set the console password of an administrator",
        "iam:UpdateLoginProfile",
        "It can then sign in as that user, unless a second factor is asked for.",
    ),
)
_FIRST_PASSWORD = _method(
    "FIRST-PASSWORD-FOR-ADMIN",
    "can give an administrator without a console password one",
    "iam:CreateLoginProfile",
    "It chooses the password and signs in as that user.",
)
_TRUST = _method(
    "OPEN-ADMIN-TRUST",
    "can let itself into an administrator role",
    "iam:UpdateAssumeRolePolicy",
    "It writes its own name into the role's trust policy and assumes the role.",
)
_ENTER = _method(
    "ENTER-ADMIN-ROLE",
    "can enter an administrator role",
    "sts:AssumeRole",
    "The role lets it in without a condition, so one call gives it the role's rights.",
    "Ask for MFA in the role's trust policy, or name only those who need the role.",
)
_ENTER_NEXT = _method(
    "ENTER-ROLE-ON-THE-WAY",
    "can enter a role that could make itself an administrator",
    "sts:AssumeRole",
    "It enters the role and then goes the way of that role.",
    "Close the way of that role, or name only those who need it in its trust policy.",
)
_PASS_ROLE = tuple(
    _method(
        method_id,
        f"can start {what} with an administrator role",
        f"iam:PassRole {actions}",
        how,
        _PASS,
        trusted=f"{trusted}.amazonaws.com",
        starts=what,
    )
    for method_id, what, actions, trusted, how in (
        (
            "PASS-ROLE-LAMBDA",
            "a Lambda function",
            "lambda:CreateFunction lambda:InvokeFunction",
            "lambda",
            "Its own code runs with the role.",
        ),
        (
            "PASS-ROLE-LAMBDA-EVENT",
            "a Lambda function through an event source",
            "lambda:CreateFunction lambda:CreateEventSourceMapping",
            "lambda",
            "Its own code runs with the role as soon as a message arrives.",
        ),
        (
            "PASS-ROLE-EC2",
            "an instance",
            "ec2:RunInstances",
            "ec2",
            "A start script on the instance uses the role.",
        ),
        (
            "PASS-ROLE-ECS",
            "a container",
            "ecs:RegisterTaskDefinition ecs:RunTask",
            "ecs-tasks",
            "Its own container runs with the role.",
        ),
        (
            "PASS-ROLE-ECS-SERVICE",
            "a container service",
            "ecs:RegisterTaskDefinition ecs:CreateService",
            "ecs-tasks",
            "Its own container runs with the role.",
        ),
        (
            "PASS-ROLE-BATCH",
            "a Batch job",
            "batch:RegisterJobDefinition batch:SubmitJob",
            "ecs-tasks",
            "Its own container runs with the role.",
        ),
        (
            "PASS-ROLE-APPRUNNER",
            "an App Runner service",
            "apprunner:CreateService",
            "tasks.apprunner",
            "Its own container runs with the role.",
        ),
        (
            "PASS-ROLE-CLOUDFORMATION",
            "a CloudFormation stack",
            "cloudformation:CreateStack",
            "cloudformation",
            "The stack creates whatever its template says.",
        ),
        (
            "PASS-ROLE-CODEBUILD",
            "a build",
            "codebuild:CreateProject codebuild:StartBuild",
            "codebuild",
            "Its own build commands run with the role.",
        ),
        (
            "PASS-ROLE-GLUE",
            "a Glue job",
            "glue:CreateJob glue:StartJobRun",
            "glue",
            "Its own script runs with the role.",
        ),
        (
            "PASS-ROLE-SAGEMAKER",
            "a SageMaker notebook",
            "sagemaker:CreateNotebookInstance sagemaker:CreatePresignedNotebookInstanceUrl",
            "sagemaker",
            "It opens the notebook in a browser and works with the role.",
        ),
        (
            "PASS-ROLE-STATES",
            "a Step Functions workflow",
            "states:CreateStateMachine states:StartExecution",
            "states",
            "A step of the workflow calls any AWS API with the role.",
        ),
        (
            "PASS-ROLE-SCHEDULER",
            "an EventBridge schedule",
            "scheduler:CreateSchedule",
            "scheduler",
            "The schedule calls any AWS API with the role.",
        ),
        (
            "PASS-ROLE-SSM",
            "a Systems Manager automation",
            "ssm:CreateDocument ssm:StartAutomationExecution",
            "ssm",
            "A step of the automation calls any AWS API with the role.",
        ),
        (
            "PASS-ROLE-AGENTCORE",
            "a code interpreter of Bedrock AgentCore",
            "bedrock-agentcore:CreateCodeInterpreter bedrock-agentcore:StartCodeInterpreterSession "
            "bedrock-agentcore:InvokeCodeInterpreter",
            "bedrock-agentcore",
            "Its own code in the interpreter works with the role.",
        ),
    )
)
_CODE = _method(
    "REPLACE-FUNCTION-CODE",
    "can replace the code of a function that runs as administrator",
    "lambda:UpdateFunctionCode",
    "The next call of the function runs the new code with the function's role.",
)
_LAYER = _method(
    "ADD-LAYER-TO-FUNCTION",
    "can add a layer to a function that runs as administrator",
    "lambda:UpdateFunctionConfiguration",
    "Code in the layer runs with the next call, with the function's role.",
)
_BUILD = _method(
    "OWN-COMMANDS-IN-BUILD",
    "can start a build that runs as administrator with its own commands",
    "codebuild:StartBuild",
    "Whoever starts a build may replace the build commands, which use the project's role.",
    "Let only the pipeline start the project, or give the project a narrower role.",
)
_CONTAINER = _method(
    "COMMAND-IN-CONTAINER",
    "can open a shell in a container that runs as administrator",
    "ecs:ExecuteCommand",
    "The shell uses the task's role, if ECS Exec is on for the service.",
)
_START_SCRIPT = _method(
    "REPLACE-START-SCRIPT",
    "can replace the start script of an instance that runs as administrator",
    "ec2:ModifyInstanceAttribute ec2:StopInstances ec2:StartInstances",
    "The new script runs at the next start and uses the instance's role.",
    on_target=True,
)
_SSH_KEY = _method(
    "PUSH-SSH-KEY",
    "can put an SSH key on an instance that runs as administrator",
    "ec2-instance-connect:SendSSHPublicKey",
    "It signs in with the key and uses the instance's role, if the network lets it reach SSH.",
)
_COMMAND = tuple(
    _method(
        method_id,
        "can run commands on an instance that runs as administrator",
        action,
        "Commands on the instance use the instance's role, if Systems Manager reaches it.",
    )
    for method_id, action in (
        ("RUN-COMMAND", "ssm:SendCommand"),
        ("START-SESSION", "ssm:StartSession"),
    )
)


class _Names:
    """The names in a statement. Only those with a wildcard need a pattern."""

    def __init__(self, names: list[str], ignore_case: bool) -> None:
        self._ignore_case = ignore_case
        self._exact = {self._same(n) for n in names if "*" not in n and "?" not in n}
        self._patterns = [self._pattern(self._same(n)) for n in names if "*" in n or "?" in n]

    def _same(self, name: str) -> str:
        return name.lower() if self._ignore_case else name

    @staticmethod
    def _pattern(name: str) -> re.Pattern[str]:
        body = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in name)
        return re.compile(body, re.DOTALL)

    def __contains__(self, name: str) -> bool:
        name = self._same(name)
        return name in self._exact or any(p.fullmatch(name) for p in self._patterns)


class _Statement:
    def __init__(self, data: dict) -> None:
        self.denies = data["effect"] == "Deny"
        self.conditional = data["conditional"]
        self._actions = _Names(data["actions"], ignore_case=True)
        self._resources = _Names(data["resources"], ignore_case=False)
        self._not_actions, self._not_resources = data["not_actions"], data["not_resources"]

    def covers(self, action: str, resource: str) -> bool:
        """Whether it is about this action on this resource."""
        return (action in self._actions) != self._not_actions and (
            resource in self._resources
        ) != self._not_resources


# How the ARN of a new resource goes on, for the services in the methods above.
_KINDS = {
    "lambda": "function:",
    "codebuild": "project/",
    "glue": "job/",
    "states": "stateMachine:",
    "sagemaker": "notebook-instance/",
    "scheduler": "schedule/default/",
    "apprunner": "service/",
    "batch": "job-definition/",
}


class _Policies:
    """Everything one identity's own and attached policies say."""

    def __init__(self, identity: Resource, documents: dict[str, list[_Statement]]) -> None:
        self.attached = identity.data.get("attached", [])
        self.unread = [
            arn
            for arn in self.attached
            if arn not in documents and arn.rpartition("/")[2] != _ADMINISTRATOR  # Known anyway.
        ]
        self.statements = [_Statement(data) for data in identity.data.get("statements", [])]
        for arn in self.attached:
            self.statements += documents.get(arn, [])
        # What the identity may do at most. One that was not read is treated as none, and named.
        self.boundary: list[_Statement] | None = None
        limit = identity.data.get("boundary")
        if limit is not None and limit.rpartition("/")[2] != _ADMINISTRATOR:
            self.boundary = documents.get(limit)
            if self.boundary is None:
                self.unread.append(limit)

    @staticmethod
    def _answer(statements: list[_Statement], action: str, resource: str) -> bool | None:
        """True or False if a statement says so, None if none is about it."""
        allowed = None
        for statement in statements:
            if not statement.covers(action, resource):
                continue
            if statement.denies:
                return False  # A conditional deny counts too, so a path is never overstated.
            allowed = allowed or not statement.conditional or None
        return allowed

    def within_boundary(self, action: str, resource: str) -> bool:
        return self.boundary is None or bool(self._answer(self.boundary, action, resource))

    def allows(self, action: str, resource: str) -> bool:
        return bool(self._answer(self.statements, action, resource)) and self.within_boundary(
            action, resource
        )

    def denies(self, action: str, resource: str) -> bool:
        return self._answer(self.statements, action, resource) is False

    def outgrows_its_boundary(self, arn: str, kind: str) -> bool:
        """Whether new policies of its own would help it. A boundary limits these as well."""
        if self.boundary is None:
            return True
        everything = all(
            self.within_boundary(action, "arn:probe")
            for action in ("iam:AwsherlockProbe", "s3:AwsherlockProbe")
        )
        return everything or any(
            self.allows(f"iam:{verb}{kind.title()}PermissionsBoundary", arn)
            for verb in ("Delete", "Put")
        )

    def allows_some(self, action: str, place: str) -> bool:
        """Whether it is allowed at all: on everything, or on a new resource of that service."""
        service = action.partition(":")[0]
        kind = _KINDS.get(service, "")
        new = f"arn:aws:{service}:{place}:{kind}awsherlock-probe"
        return self.allows(action, "*") or self.allows(action, new)

    def administrator_without_boundary(self) -> bool:
        if any(arn.rpartition("/")[2] == _ADMINISTRATOR for arn in self.attached):
            return True
        return bool(
            self._answer(self.statements, "iam:AwsherlockProbe", "arn:probe")
            and self._answer(self.statements, "s3:AwsherlockProbe", "probe")
        )

    @property
    def administrator(self) -> bool:
        attached = any(arn.rpartition("/")[2] == _ADMINISTRATOR for arn in self.attached)
        if attached and self.boundary is None:
            return True
        if attached:
            return self.within_boundary("iam:AwsherlockProbe", "arn:probe") and (
                self.within_boundary("s3:AwsherlockProbe", "probe")
            )
        # Two unrelated names stand for "every action on everything".
        return self.allows("iam:AwsherlockProbe", "arn:probe") and self.allows(
            "s3:AwsherlockProbe", "probe"
        )

    @property
    def nearly_everything(self) -> bool:
        """Such as PowerUserAccess: anything but managing identities."""
        probes = ("s3:AwsherlockProbe", "ec2:AwsherlockProbe")
        if any(arn.rpartition("/")[2] == _ADMINISTRATOR for arn in self.attached):
            return all(self.within_boundary(action, "probe") for action in probes)
        return all(self.allows(action, "probe") for action in probes)


def _running_as(snapshot: Snapshot, roles: set[str | None]) -> dict[str, list[tuple[str, str]]]:
    """What works with one of these roles, as ARN and name."""
    found: dict[str, list[tuple[str, str]]] = {"lambda": [], "ec2": [], "codebuild": [], "ecs": []}
    for link in snapshot.relationships:
        source = link.source
        if link.target.resource_arn in roles and source.service in found and source.resource_arn:
            found[source.service].append((source.resource_arn, source.resource_id))
    return found


def _identities(resources: list[Resource]) -> tuple[list[Resource], dict[int, _Policies]]:
    documents = {
        item.resource_arn: [_Statement(data) for data in item.data["statements"]]
        for item in resources
        if item.resource_type == "policy" and "statements" in item.data
    }
    identities = [item for item in resources if item.resource_type in ("user", "role", "group")]
    return identities, {id(item): _Policies(item, documents) for item in identities}


def _trusts(role: Resource, service: str) -> bool:
    """Whether a role can be passed on to a service. Older scans do not know, so then it counts."""
    trust = role.data.get("trust")
    return trust is None or any(
        entry["kind"] == "anyone" or entry["kind"] == "service" and entry["who"] == service
        for entry in trust
    )


def _tasks(services: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """A command is for a task. Its ARN has the cluster of the service, and a name nobody knows."""
    return [
        (re.sub(r":service/([^/]+)/.*", r":task/\1/awsherlock-probe", arn), name)
        for arn, name in services
        if re.search(r":service/[^/]+/", arn)
    ]


def _lets_in(role: Resource, identity: Resource, own: _Policies) -> bool:
    """Whether a role of the same account lets this identity enter it, without a condition."""
    if identity is role or not own.within_boundary("sts:AssumeRole", role.resource_arn):
        return False
    for entry in role.data.get("trust", []):
        if entry["limit"] != "none":
            continue
        if entry["kind"] == "own_account" and entry["who"] == identity.resource_arn:
            # Named itself, so it needs no permission of its own.
            if not own.denies("sts:AssumeRole", role.resource_arn):
                return True
        elif entry["kind"] == "anyone" or (
            entry["kind"] == "own_account" and ":" not in entry["who"]
        ):
            if own.allows("sts:AssumeRole", role.resource_arn):
                return True
    return False


def _join_passed_roles(found: list[Path], identity: Resource) -> None:
    """One way for all services a role can be passed on to. A list of ten says no more."""
    passed = [path for path in found if path.identity is identity and path.method.starts]
    if len(passed) > 1:
        first, *others = passed
        found[:] = [path for path in found if path not in passed]
        found.append(replace(first, also=tuple(path.method.starts for path in others)))


def _add_entrances(
    found: list[Path],
    identities: list[Resource],
    policies: dict[int, _Policies],
    admin_arns: set[str | None],
) -> None:
    """Ways that begin by entering another role, over as many roles as it takes."""
    roles = [item for item in identities if item.resource_type == "role" and item.resource_arn]
    others = [
        item for item in identities if item.resource_arn and item.resource_arn not in admin_arns
    ]
    doors = {
        item.resource_arn: [role for role in roles if _lets_in(role, item, policies[id(item)])]
        for item in others
    }
    on_the_way = {path.identity.resource_arn for path in found}

    def add(item: Resource, method: Method, behind: list[Resource]) -> None:
        names = [role.resource_id for role in behind]
        shown = tuple(names[:_MOST_TARGETS])
        found.append(Path(item, method, shown, len(names) - len(shown)))
        on_the_way.add(item.resource_arn)

    for item in others:
        if behind := [role for role in doors[item.resource_arn] if role.resource_arn in admin_arns]:
            add(item, _ENTER, behind)
    # Whoever has a way of its own is told that one. The rest may need several rounds.
    waiting = [item for item in others if item.resource_arn not in on_the_way]
    while True:
        before = set(on_the_way)
        for item in waiting:
            behind = [role for role in doors[item.resource_arn] if role.resource_arn in before]
            if behind and item.resource_arn not in before:
                add(item, _ENTER_NEXT, behind)
        if on_the_way == before:
            return


# How much a role may do, by all its policies together.
ADMINISTRATOR = "administrator"
NEARLY_EVERYTHING = "nearly everything"
POSSIBLE_ADMINISTRATOR = "possible administrator"
WILDCARDS = "wildcards"
NARROW = "narrow"


def role_rights(snapshot: Snapshot) -> dict[str, str]:
    """For the ARN of every role the strongest of the words above that fits."""
    collection = snapshot.services.get("iam")
    if collection is None:
        return {}
    identities, policies = _identities(collection.resources)
    paths = {path.identity.resource_arn for path in escalation_paths(snapshot).found}
    found = {}
    for item in identities:
        if item.resource_type != "role" or item.resource_arn is None:
            continue
        own = policies[id(item)]
        if own.administrator:
            found[item.resource_arn] = ADMINISTRATOR
        elif own.nearly_everything:
            found[item.resource_arn] = NEARLY_EVERYTHING
        elif item.resource_arn in paths:
            found[item.resource_arn] = POSSIBLE_ADMINISTRATOR
        else:
            found[item.resource_arn] = NARROW
    return found


def powerful_roles(snapshot: Snapshot) -> frozenset[str]:
    """ARNs of roles that may do nearly everything, or could make themselves administrator."""
    return frozenset(arn for arn, rights in role_rights(snapshot).items() if rights != NARROW)


def escalation_paths(snapshot: Snapshot) -> Paths:
    collection = snapshot.services.get("iam")
    if collection is None:
        return Paths((), (), ())
    identities, policies = _identities(collection.resources)
    admins = [item for item in identities if policies[id(item)].administrator]
    admin_arns = {item.resource_arn for item in admins}
    workloads = _running_as(snapshot, admin_arns)
    place = f"{snapshot.metadata.region or 'us-east-1'}:{snapshot.metadata.account_id}"
    without_password = [
        (item.resource_arn, item.resource_id)
        for item in admins
        if item.data.get("console_mfa", {}).get("console") is False
    ]
    found: list[Path] = []
    for identity in identities:
        own = policies[id(identity)]
        if identity.resource_arn in admin_arns or identity.resource_arn is None:
            continue

        def add(method: Method, targets: Iterable[tuple[str, str]], own: _Policies = own) -> None:
            """The first action is about the target; the others about anything of that service."""
            first, *others = method.actions
            if method.on_target:
                names = [
                    name
                    for arn, name in targets
                    if all(own.allows(action, arn) for action in method.actions)
                ]
            elif all(own.allows_some(action, place) for action in others):
                names = [name for arn, name in targets if own.allows(first, arn)]
            else:
                return
            if names:
                shown = tuple(names[:_MOST_TARGETS])
                found.append(Path(identity, method, shown, len(names) - len(shown)))

        me = [(identity.resource_arn, identity.resource_id)]
        mine = [
            (arn, arn.rpartition("/")[2])
            for arn in own.attached
            if arn.split(":")[4:5] == [snapshot.metadata.account_id]
        ]

        def named(kind: str, skip: str = identity.resource_arn) -> list[tuple[str, str]]:
            return [
                (item.resource_arn, item.resource_id)
                for item in admins
                if item.resource_type == kind and item.resource_arn != skip
            ]

        if own.outgrows_its_boundary(identity.resource_arn, identity.resource_type):
            add(_ATTACH[identity.resource_type], me)
            add(_PUT[identity.resource_type], me)
            add(_OWN_POLICY, mine)
        kind = identity.resource_type.title()
        if own.boundary is not None and own.administrator_without_boundary():
            verbs = [f"iam:{verb}{kind}PermissionsBoundary" for verb in ("Delete", "Put")]
            if allowed := [verb for verb in verbs if own.allows(verb, identity.resource_arn)]:
                add(replace(_FREE, actions=(allowed[0],)), me)
        add(_JOIN, named("group"))
        for method in _CREDENTIALS:
            add(method, named("user"))
        add(_FIRST_PASSWORD, without_password)
        add(_TRUST, named("role"))
        for method in _PASS_ROLE:
            passable = [
                (item.resource_arn, item.resource_id)
                for item in admins
                if item.resource_type == "role" and _trusts(item, method.trusted)
            ]
            add(method, passable)
        _join_passed_roles(found, identity)
        for method in (_CODE, _LAYER):
            add(method, workloads["lambda"])
        add(_BUILD, workloads["codebuild"])
        add(_CONTAINER, _tasks(workloads["ecs"]))
        for method in (*_COMMAND, _START_SCRIPT, _SSH_KEY):
            add(method, workloads["ec2"])
    _add_entrances(found, identities, policies, admin_arns)
    unread = sorted({arn for item in identities for arn in policies[id(item)].unread})
    order = {"role": 0, "user": 1, "group": 2}
    found.sort(key=lambda path: (order[path.identity.resource_type], path.identity.resource_id))
    return Paths(
        tuple(found),
        tuple(sorted(item.resource_id for item in admins)),
        tuple(unread),
        tuple(sorted(item.resource_id for item in identities if "statements" not in item.data)),
    )


def sentence(path: Path) -> str:
    """One line that says who, how and through what."""
    identity = path.identity
    through = ""
    if path.targets != (identity.resource_id,):
        rest = f" and {path.more} more" if path.more else ""
        through = f": {', '.join(path.targets)}{rest}"
    return f"{identity.resource_type.title()} {identity.resource_id} {path.method.title}{through}"


def conclusion(paths: Paths) -> str:
    """Say it in words. A model once took the administrators for people who could become one."""
    found = len({path.identity.resource_arn for path in paths.found})
    could = (
        f"Identities that could make themselves an administrator: {found}."
        if found
        else "No identity was found that could make itself an administrator."
    )
    has = len(paths.administrators)
    said = f"{could} Already administrators, who need no such way: {has}."
    if paths.unread_identities:
        missing = len(paths.unread_identities)
        said += f" Identities whose policies could not be read: {missing}."
    return said


def to_dict(paths: Paths) -> dict:
    return {
        "conclusion": conclusion(paths),
        "schema_version": 1,
        "kind": "escalation-paths",
        "paths": [
            {
                "identity_type": path.identity.resource_type,
                "identity": path.identity.resource_id,
                "identity_arn": path.identity.resource_arn,
                "method": path.method.method_id,
                "summary": sentence(path),
                "actions": list(path.method.actions),
                "targets": list(path.targets),
                "more_targets": path.more,
                "same_with": list(path.also),
                "how": path.method.how,
                "correct": path.method.instead,
            }
            for path in paths.found
        ],
        "already_administrators": list(paths.administrators),
        "policies_not_in_scan": list(paths.unread),
        "identities_not_read": list(paths.unread_identities),
        "limits": LIMITS,
    }


LIMITS = (
    "Read from policies, not tried. Conditions and organization policies may still stop a path. "
    "Group members are not part of a scan."
)
