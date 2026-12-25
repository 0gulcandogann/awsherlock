"""The walkthrough is shown to people, so every line in it has to do what the text says."""

from pathlib import Path
import re
import shutil

from test_screen import aws, screen  # noqa: F401 - aws is a fixture for every test here

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "docs/walkthrough.md").read_text(encoding="utf-8")
SHOWN = {  # What the text promises for the line.
    "/open examples/demo-investigation-snapshot.json": ("● 4 high", "● 4 medium", "● 0 low"),
    "/leads": ("Lambda URL and broad execution-role policy signals are related",),
    "/cicd examples/insecure-pipeline": ("pull request's code", "example-webhook-role"),
    "/load examples/demo-load.json": ("16,060 requests were refused", "AWSH-LAMBDA-001"),
    "/fix 3": ("example-webhook-role", "detach-role-policy", "attach-role-policy"),
    "/copy": ("clipboard",),
    "/cis": ("The root user has no access keys", "2 fails"),
    "/coverage": ("Server access logging",),
    "/report walkthrough.html": ("Report saved",),
    "/keep on": ("Sessions stay on this computer",),
    "/resume 1": ("This session is from just now", "● 4 high"),
}


@screen(size=(150, 44))
async def test_every_line_of_the_demo_shows_what_the_text_says(screen, tmp_path):
    shutil.copytree(ROOT / "examples", tmp_path / "examples")  # The tests run in an empty folder.
    demo = TEXT[: TEXT.index("## With your own account")]
    lines = "\n".join(re.findall(r"```text\n(.*?)```", demo, re.S)).split("\n")
    lines = [line for line in lines if line]
    assert set(SHOWN) <= set(lines)
    for line in lines:
        screen.app.query_one("#log").remove_children()
        await screen.pilot.pause()
        await screen.enter(line)
        page = " ".join(screen.page().split())
        assert "Problem" not in page and "Unknown command" not in page, (line, page)
        for text in SHOWN.get(line, ()):
            assert text in page, (line, page)
    assert (tmp_path / "walkthrough.html").is_file()
