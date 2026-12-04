import csv
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("dataset_curate", Path(__file__).resolve().parents[1] / "scripts" / "dataset_curate.py")
dc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dc)

HEAD = ["date", "who", "source", "link", "text", "language", "label", "organisation_or_scam_type", "notes"]


def row(text, language="en", label="scam", who="a", date="2026-12-01", **kw):
    return {"date": date, "who": who, "source": "own phone", "link": "", "text": text, "language": language, "label": label,
            "organisation_or_scam_type": "", "notes": "", **kw}


def test_phones_in_every_written_form_are_masked_and_amounts_are_kept():
    for raw in ["+237 671 172 400", "671172400", "6 71 17 24 00", "00237-671-172-400", "237671172400", "+44 7700 900123"]:
        out = dc.mask(f"Send 5000 FCFA to {raw} now")
        assert "[PHONE]" in out and "5000 FCFA" in out and "671" not in out and "7700" not in out, raw


def test_names_are_masked_from_cues_and_from_a_names_list_but_operators_stay():
    assert dc.mask("You have received 2000 FCFA from John Mbah (MTN)") == "You have received 2000 FCFA from [NAME] (MTN)"
    assert dc.mask("Bonjour Marie Tchoua, votre compte") == "Bonjour [NAME], votre compte"
    assert dc.mask("Message from Orange: your code") == "Message from Orange: your code"
    assert dc.mask("Dear Customer, your account") == "Dear Customer, your account"
    assert dc.mask("Ask ngwa about it", names=["Ngwa"]) == "Ask [NAME] about it"
    assert "[EMAIL]" in dc.mask("write to boss.cm@gmail.com")


def test_invalid_language_label_and_text_are_rejected_with_a_reason():
    res = dc.curate([row("A fine long message about a prize"), row("Another long message", language="pidgin"), row("Third long message here", label="spam"),
                     row(""), row("short")])
    reasons = [r["reason"] for r in res["report"]["rejected_rows"]]
    assert res["report"]["clean"] == 1
    assert reasons == ["bad_language:pidgin", "bad_label:spam", "empty_text", "text_too_short"]


def test_exact_and_near_duplicates_are_dropped_and_share_a_group():
    base = "Congratulations you won 500000 FCFA in the MTN promo, send 5000 FCFA to claim your prize today before midnight"
    near = "Congratulations you won 750000 FCFA in the MTN promo, send 7000 FCFA to claim your prize today before midnight"
    other = "Your electricity bill for November is ready, pay at any Eneo agency before the 15th"
    res = dc.curate([row(base), row(base), row(near), row(other)])
    rep = res["report"]
    assert rep["clean"] == 2 and rep["exact_dropped"] == 1 and rep["near_dropped"] == 1
    assert len({r["group_id"] for r in res["clean"]}) == 2


def test_near_copies_can_be_kept_up_to_a_limit_in_one_group():
    texts = [f"Dear user your MTN account number {i} will be blocked today, call the agent now to confirm and keep it open" for i in range(4)]
    res = dc.curate([row(t) for t in texts], max_per_group=3)
    assert len(res["clean"]) + len(res["held"]) == 3 and len({r["group_id"] for r in res["clean"] + res["held"]}) == 1


def test_a_group_with_two_labels_is_held_for_a_human():
    t = "Your account will be closed today unless you confirm your code with the agent at the number below"
    res = dc.curate([row(t, label="scam"), row(t, label="genuine", who="b")])
    assert res["report"]["clean"] == 0 and res["report"]["held_for_review"] == 1
    assert "label_conflict" in res["held"][0]["flags"]


def test_a_time_burst_from_one_contributor_is_held_and_others_are_not():
    rows = [row(f"Unique message number {i} about a different topic {'abcdefghij'[i % 10] * 3} {i * 7}", who="spammer", date=f"2026-12-01 10:0{i % 10}:00") for i in range(12)]
    rows += [row("Completely different genuine receipt from the shop for rice and oil", label="genuine", who="calm", date="2026-12-01 10:03:00")]
    res = dc.curate(rows, burst_count=10, burst_minutes=10)
    assert any(s["rule"] == "time_burst" and s["contributor"] != "calm" for s in res["report"]["suspicious"])
    assert all("time_burst" in r["flags"] for r in res["held"]) and any(r["text"].startswith("Completely") for r in res["clean"])


def test_a_contributor_who_only_sends_one_label_is_flagged():
    rows = [row(f"Fake prize message variant {w} for the case {n}", who="one", label="scam", date=f"2026-11-{1 + n % 28:02d}")
            for n, w in enumerate(["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima", "mike",
                                   "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform"])]
    res = dc.curate(rows, skew_min=20)
    assert any(s["rule"] == "label_skew" for s in res["report"]["suspicious"])


def test_contributor_name_never_reaches_the_output_and_the_fingerprint_is_stable():
    res = dc.curate([row("A long enough message about a loan offer today", who="Kum Akwo")], salt="s1")
    out = res["clean"][0]
    assert "Kum" not in json.dumps(res) and out["contributor"] == dc.fingerprint("kum akwo", "s1") != dc.fingerprint("kum akwo", "s2")


def test_pidgin_share_is_reported_against_the_target():
    rows = [row("Wetin dey happen, dem say make I send money for this number sharp sharp", language="pcm"),
            row("Your parcel is waiting at the post office, pay the fee to collect it", language="en"),
            row("Votre compte est bloque, appelez le service client maintenant", language="fr")]
    rep = dc.curate(rows, pcm_target=0.3)["report"]
    assert rep["language"] == {"pcm": 1, "en": 1, "fr": 1} and rep["pcm_target_met"] is True


def test_command_line_writes_clean_held_and_report_files(tmp_path):
    src = tmp_path / "in.csv"
    with src.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=HEAD)
        w.writeheader()
        w.writerow(row("Send 2000 FCFA to 671172400 from Paul Ndi to get your reward"))
        w.writerow(row("Send 2000 FCFA to 671172400 from Paul Ndi to get your reward"))
    out = tmp_path / "clean.csv"
    assert dc.main([str(src), "--out", str(out)]) == 0
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert len(rows) == 1 and "[PHONE]" in rows[0]["text"] and "[NAME]" in rows[0]["text"] and "671" not in rows[0]["text"]
    assert (tmp_path / "clean.held.csv").exists()
    assert json.loads((tmp_path / "clean.report.json").read_text(encoding="utf-8"))["exact_dropped"] == 1
