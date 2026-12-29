"""Hand the evidence of one lead on: a new folder, one lead, nothing else."""

import json
from pathlib import Path

from awsherlock.investigation import InvestigationError
from awsherlock.screen.commands import COMMANDS
from test_screen import DEMO, aws, screen

__all__ = ["aws"]


def folders():
    return sorted(path for path in Path().iterdir() if path.name.startswith("awsherlock-"))


@screen()
async def test_a_lead_is_saved_into_its_own_folder(screen):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("/evidence 1")
    [folder] = folders()
    assert folder.name.startswith("awsherlock-lambda-url-broad-role-")
    assert sorted(path.name for path in folder.iterdir()) == [
        "corrections.md",
        "evidence.html",
        "evidence.json",
    ]
    pack = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
    assert pack["lead"]["pattern_id"] == "LAMBDA-URL-BROAD-ROLE" and pack["status"] == "COMPLETE"
    page = (folder / "evidence.html").read_text(encoding="utf-8")
    fixes = (folder / "corrections.md").read_text(encoding="utf-8")
    assert "example-webhook-handler" in page and "example-webhook-handler" in fixes
    for other in ("example-demo-bucket", "i-00000000000000001", "example-batch-role"):
        assert other not in page + fixes + json.dumps(pack)
    said = " ".join(screen.page().split())
    assert "look through it before you share it" in said and "A part is missing" not in said


@screen()
async def test_the_open_lead_needs_no_number(screen):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("2")
    assert "/evidence saves it for somebody else" in " ".join(screen.page().split())
    await screen.enter("/findings")  # Its numbers are other ones now.
    await screen.enter("/evidence")
    assert [folder.name[:33] for folder in folders()] == ["awsherlock-public-ec2-imdsv1-broa"]


@screen()
async def test_only_leads_can_be_saved(screen):
    await screen.enter("/evidence 1")
    assert "Nothing scanned yet" in screen.page()
    await screen.enter(f"/open {DEMO}")
    for line in ("/evidence 1", "/evidence 99", "/evidence all"):
        await screen.enter("/clear")
        await screen.enter(line)
        assert "Name a lead from /leads" in screen.page()
    assert folders() == []


@screen()
async def test_evidence_that_does_not_fit_leaves_no_folder(screen, monkeypatch):
    def refuse(*_):
        raise InvestigationError("SUPPORTING_EVIDENCE_INVALID")

    monkeypatch.setattr("awsherlock.screen.keeping.build_evidence_pack", refuse)
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("/evidence 1")
    assert "nothing was saved" in " ".join(screen.page().split()) and folders() == []


@screen()
async def test_missing_parts_are_said_and_a_folder_is_never_reused(screen, monkeypatch):
    from awsherlock.investigation import build_evidence_pack

    def partly(*arguments):
        return build_evidence_pack(*arguments) | {"status": "PARTIAL"}

    monkeypatch.setattr("awsherlock.screen.keeping.build_evidence_pack", partly)
    monkeypatch.setattr(
        screen.app, "_new_file", lambda name, ending: Path(f"{name}{ending}").resolve()
    )
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    await screen.enter("/evidence 1")
    assert "A part is missing" in " ".join(screen.page().split())
    await screen.enter("/evidence 1")
    assert "already exists" in " ".join(screen.page().split()) and len(folders()) == 1


@screen()
async def test_the_menu_offers_the_leads(screen):
    await screen.enter(f"/open {DEMO}")
    await screen.enter("/leads")
    entries, _ = screen.app.offers("/evidence ")
    assert [entry.line for entry in entries] == ["/evidence 1", "/evidence 2"]
    assert "/evidence" in {name for name, _ in COMMANDS}
