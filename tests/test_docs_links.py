"""Links between the project's own pages must lead somewhere, headings included."""

from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]
OWN = "https://github.com/0gulcandogann/awsherlock/blob/main/"
PICTURES = "https://raw.githubusercontent.com/0gulcandogann/awsherlock/main/"
PAGES = [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md"))]


def headings(page):
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.DOTALL)
    titles = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-") for title in titles}


def broken(source, links):
    for link in links:
        path, _, heading = link.partition("#")
        base = source.parent
        for prefix in (OWN, PICTURES):
            if path.startswith(prefix):
                path, base = path.removeprefix(prefix), ROOT
        if re.match(r"[a-z]+:", path):
            continue
        target = base / path if path else source
        if not target.exists() or (heading and heading not in headings(target)):
            yield link


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_between_pages_work(page):
    links = re.findall(r"\]\(([^)\s]+)\)", page.read_text(encoding="utf-8"))
    assert list(broken(page, links)) == []


def test_links_in_the_help_text_work():
    source = ROOT / "src/awsherlock/help.py"
    links = re.findall(re.escape(OWN) + r"[^\s\"\\]+", source.read_text(encoding="utf-8"))
    assert links and list(broken(source, links)) == []
