"""Ways in which an IAM identity could make itself an administrator.

This reads the policies in a saved scan, with permission boundaries. It is not a simulation:
conditions, session policies and organization policies can still stop a path. A trust policy counts
where an identity enters a role. Only what is allowed without a condition counts.
"""

from collections.abc import Iterable
from dataclasses import dataclass
import re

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


@dataclass(frozen=True)
class Path:
    identity: Resource
    method: Method
    targets: tuple[str, ...]  # What the last step works on, by name.
    more: int = 0


@dataclass(frozen=True)
class Paths:
    found: tuple[Path, ...]
    administrators: tuple[str, ...]
    unread: tuple[str, ...]  # Attached policies whose content is not in the scan.
    unread_identities: tuple[str, ...] = ()  # Their own policies could not be read.


_NARROW = "Limit the action to named resources that are not administrators, or remove it."
_PASS = "Limit iam:PassRole to the exact roles this identity needs, with iam:PassedToService."


def _method(method_id: str, title: str, actions: str, how: str, instead: str = _NARROW) -> Method:
    return Method(method_id, title, tuple(actions.split()), how, instead)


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
    )
    for method_id, what, actions, how in (
        (
            "PASS-ROLE-LAMBDA",
            "a Lambda function",
            "lambda:CreateFunction lambda:InvokeFunction",
            "Its own code runs with the role, if the role trusts Lambda.",
        ),
        (
            "PASS-ROLE-EC2",
            "an instance",
            "ec2:RunInstances",
            "A start script on the instance uses the role, if the role trusts EC2.",
        ),
        (
            "PASS-ROLE-ECS",
            "a container",
            "ecs:RegisterTaskDefinition ecs:RunTask",
            "Its own container runs with the role, if the role trusts ECS tasks.",
        ),
        (
            "PASS-ROLE-CLOUDFORMATION",
            "a CloudFormation stack",
            "cloudformation:CreateStack",
            "The stack creates whatever its template says, if the role trusts CloudFormation.",
        ),
        (
            "PASS-ROLE-CODEBUILD",
            "a build",
            "codebuild:CreateProject codebuild:StartBuild",
            "Its own build commands run with the role, if the role trusts CodeBuild.",
        ),
        (
            "PASS-ROLE-GLUE",
            "a Glue job",
            "glue:CreateJob glue:StartJobRun",
            "Its own script runs with the role, if the role trusts Glue.",
        ),
    )
)
_CODE = _method(
    "REPLACE-FUNCTION-CODE",
    "can replace the code of a function that runs as administrator",
    "lambda:UpdateFunctionCode",
    "The next call of the function runs the new code with the function's role.",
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
        kind = {"lambda": "function:", "codebuild": "project/", "glue": "job/"}.get(service, "")
        new = f"arn:aws:{service}:{place}:{kind}awsherlock-probe"
        return self.allows(action, "*") or self.allows(action, new)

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
    """Functions and instances whose role is one of these, as ARN and name."""
    found: dict[str, list[tuple[str, str]]] = {"lambda": [], "ec2": []}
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
    found: list[Path] = []
    for identity in identities:
        own = policies[id(identity)]
        if identity.resource_arn in admin_arns or identity.resource_arn is None:
            continue

        def add(method: Method, targets: Iterable[tuple[str, str]], own: _Policies = own) -> None:
            """The first action is about the target; the others about anything of that service."""
            first, *others = method.actions
            if not all(own.allows_some(action, place) for action in others):
                return
            names = [name for arn, name in targets if own.allows(first, arn)]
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
        add(_JOIN, named("group"))
        for method in _CREDENTIALS:
            add(method, named("user"))
        add(_TRUST, named("role"))
        for method in _PASS_ROLE:
            add(method, named("role"))
        add(_CODE, workloads["lambda"])
        for method in _COMMAND:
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
    "Read from policies, not tried. Conditions and organization policies may still stop a path, "
    "and a role that is passed on has to trust the service. Group members are not part of a scan."
)
