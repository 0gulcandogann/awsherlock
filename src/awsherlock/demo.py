"""The invented account that comes with the program, for a first look without AWS."""

from pathlib import Path

NAME = "example account"


def folder() -> Path:
    """In a checkout the files are in examples/. The build puts them next to this module."""
    installed = Path(__file__).with_name("demo_files")
    return installed if installed.is_dir() else Path(__file__).resolve().parents[2] / "examples"


def snapshot() -> Path:
    return folder() / "demo-investigation-snapshot.json"


def load() -> Path:
    return folder() / "demo-load.json"


def pipeline() -> Path:
    return folder() / "insecure-pipeline"
