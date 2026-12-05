"""Image forensics in the screenshot path: a citizen gets one careful line, only when confident; analysts get the signal names;
the verdict never moves. The signals themselves are tested in test_forensics.py."""
import base64
import io
import random
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import offline_forensics_eval as gen  # noqa: E402

from checkam import agents, forensics, security  # noqa: E402
from checkam.app import app  # noqa: E402

TEXT = "Hello I sent you 50000 FCFA by mistake, please send it back to 677123456 now"
SHOT = (base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 40).decode(), "image/png")

QUIET = {"signals": [], "score": 0.0, "confident": False, "notes": []}
LOUD = {"signals": [{"name": "noise", "strength": 0.8, "detail": "x"}, {"name": "duplicate", "strength": 0.7, "detail": "y"}], "score": 0.9, "confident": True, "notes": []}
MILD = {"signals": [{"name": "exif_software", "strength": 0.6, "detail": "x"}], "score": 0.5, "confident": False, "notes": []}


def run(monkeypatch, result, language="en"):
    monkeypatch.setattr(agents.nvidia, "read_image", lambda b64, mime, trace=None: TEXT)
    monkeypatch.setattr(agents.forensics, "analyse", lambda raw: result)
    return agents.run_check("", images=[SHOT], language=language, persist=False, echo=False)


def test_a_confident_result_adds_exactly_one_careful_line_in_english(monkeypatch):
    card = run(monkeypatch, LOUD, "en")
    assert card["image_note"] == "This image shows signs of editing, so check the message on the phone itself."
    assert "fake" not in str(card).lower().replace("fake money", "")


def test_and_in_french(monkeypatch):
    card = run(monkeypatch, LOUD, "fr")
    assert card["language"] == "fr" and card["image_note"].startswith("Cette image montre des signes de retouche")
    assert "faux" not in card["image_note"].lower()


@pytest.mark.parametrize("result", [QUIET, MILD])
def test_a_quiet_or_single_signal_result_says_nothing_to_the_citizen(monkeypatch, result):
    assert "image_note" not in run(monkeypatch, result)


def test_the_verdict_and_every_finding_are_the_same_with_or_without_the_signal(monkeypatch):
    a, b = run(monkeypatch, QUIET), run(monkeypatch, LOUD)
    assert (a["verdict"], a["confidence"], a["evidence_level"]) == (b["verdict"], b["confidence"], b["evidence_level"])
    assert [(f["tool"], f["claim"], f["weight"], f["direction"]) for f in a["findings"]] == [(f["tool"], f["claim"], f["weight"], f["direction"]) for f in b["findings"]]
    assert a["headline"] == b["headline"] and a["why"] == b["why"]


def test_the_citizen_card_and_stream_carry_no_signal_names(monkeypatch):
    card = run(monkeypatch, LOUD)
    flat = str(card)
    assert "duplicate" not in flat and "exif_software" not in flat and "strength" not in flat
    assert all("signals" not in line for line in card["trace"])


def test_analysts_get_the_signal_names_in_the_case_record(monkeypatch):
    from checkam import store
    monkeypatch.setattr(agents.nvidia, "read_image", lambda b64, mime, trace=None: TEXT)
    monkeypatch.setattr(agents.forensics, "analyse", lambda raw: LOUD)
    card = agents.run_check("", images=[SHOT], persist=True, echo=False)
    store.add_analyst("forensic.analyst@example.org", "a long enough passphrase", "f", "Desk", role="analyst")
    security._hits.clear()
    client = TestClient(app)
    tok = client.post("/auth/login", json={"email": "forensic.analyst@example.org", "password": "a long enough passphrase"}).json()["token"]
    got = client.get(f"/analyst/checks/{card['check_id']}", headers={"Authorization": "Bearer " + tok}).json()
    assert [s["name"] for s in got["forensics"]["signals"]] == ["noise", "duplicate"] and got["forensics"]["confident"] is True


def test_a_text_check_has_no_image_fields(monkeypatch):
    card = agents.run_check(TEXT, persist=False, echo=False)
    assert "image_note" not in card


def test_a_fault_in_the_analysis_never_stops_the_check(monkeypatch):
    monkeypatch.setattr(agents.nvidia, "read_image", lambda b64, mime, trace=None: TEXT)

    def boom(raw):
        raise RuntimeError("bad image")
    monkeypatch.setattr(agents.forensics, "analyse", boom)
    card = agents.run_check("", images=[SHOT], persist=False, echo=False)
    assert card.get("verdict") and "image_note" not in card


def test_a_real_clean_jpeg_gets_no_note(monkeypatch):
    raw = gen.clean(random.Random(1), 501)
    monkeypatch.setattr(agents.nvidia, "read_image", lambda b64, mime, trace=None: TEXT)
    card = agents.run_check("", images=[(base64.b64encode(raw).decode(), "image/jpeg")], persist=False, echo=False)
    assert "image_note" not in card
