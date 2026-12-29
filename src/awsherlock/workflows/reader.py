"""Find and parse workflow files as untrusted text, keeping line numbers."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from awsherlock.later import Later

yaml: Any = Later("yaml")

MAX_BYTES = 1_000_000
MAX_FILES = 500
MAX_NODES = 50_000
MAX_DEPTH = 40


class WorkflowError(ValueError):
    """The folder or a file cannot be read safely; the message is safe to show."""


@dataclass(frozen=True)
class Value:
    """One YAML value with the line it starts on. Scalars are always text."""

    line: int
    data: object  # str, list[Value] or dict[str, Value]

    def get(self, key: str) -> "Value | None":
        return self.data.get(key) if isinstance(self.data, dict) else None

    def items(self) -> list[tuple[str, "Value"]]:
        return list(self.data.items()) if isinstance(self.data, dict) else []

    def entries(self) -> list["Value"]:
        return self.data if isinstance(self.data, list) else []

    @property
    def text(self) -> str:
        return self.data if isinstance(self.data, str) else ""

    def scalars(self) -> Iterator["Value"]:
        """Every text value below this one."""
        if isinstance(self.data, str):
            yield self
        children = self.data.values() if isinstance(self.data, dict) else self.entries()
        for child in children:
            yield from child.scalars()


def workflow_files(root: Path) -> list[Path]:
    """List workflow files under a repository, or in a workflows folder given directly."""
    root = root.resolve()
    if not root.is_dir():
        raise WorkflowError("That folder does not exist.")
    folder = root / ".github" / "workflows"
    if not folder.is_dir():
        if root.name == "workflows" and root.parent.name == ".github":
            folder = root
        else:
            raise WorkflowError("No .github/workflows folder here.")
    if not folder.resolve().is_relative_to(root):
        raise WorkflowError("The workflows folder points outside this repository.")
    files = sorted(path for path in folder.iterdir() if path.suffix.lower() in {".yml", ".yaml"})
    if len(files) > MAX_FILES:
        raise WorkflowError(f"More than {MAX_FILES} workflow files.")
    return files


def read_workflow(path: Path, root: Path) -> Value:
    if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
        raise WorkflowError("Not a regular file inside the repository.")
    if path.stat().st_size > MAX_BYTES:
        raise WorkflowError("Larger than 1 MB.")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise WorkflowError("Could not be read as UTF-8 text.") from None
    return parse(text)


def parse(text: str) -> Value:
    """Build plain values. BaseLoader keeps `on` a word and creates no Python objects."""
    try:
        node = yaml.compose(text, Loader=yaml.BaseLoader)
    except (yaml.YAMLError, RecursionError):
        raise WorkflowError("Not valid YAML.") from None
    if not isinstance(node, yaml.MappingNode):
        raise WorkflowError("Not a workflow file.")
    remaining = [MAX_NODES]  # Aliases repeat nodes, so count what they expand to.
    return _convert(node, remaining, 0)


def _convert(node: Any, remaining: list[int], depth: int) -> Value:
    remaining[0] -= 1
    if remaining[0] < 0 or depth > MAX_DEPTH:
        raise WorkflowError("Too large or too deeply nested.")
    line = node.start_mark.line + 1
    if isinstance(node, yaml.MappingNode):
        result = {}
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode):
                raise WorkflowError("Not a workflow file.")
            converted = _convert(value, remaining, depth + 1)
            if key.value == "<<":
                for name, inherited in converted.items():
                    result.setdefault(name, inherited)
            else:
                result[key.value] = converted
        return Value(line, result)
    if isinstance(node, yaml.SequenceNode):
        return Value(line, [_convert(item, remaining, depth + 1) for item in node.value])
    return Value(line, node.value)
