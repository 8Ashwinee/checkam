"""Crowd reputation wired into the app: who files a report event, what an analyst's word does, what the evidence tool makes of it,
and the abuse cases end to end. The threshold rule itself is tested in test_reputation.py."""
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from checkam import agents, crowd, privacy, reputation, security, store
from checkam.app import app
from checkam.reputation import DAY

client = TestClient(app)
PW = "a long enough passphrase"


def fresh():
    """A number and a link nobody has reported before, and a saved check that carries both."""
    digits = "67" + str(uuid.uuid4().int)[:7]
    code = privacy.pseudonym(digits)
    host = f"promo-{uuid.uuid4().hex[:8]}.com"
    cid = "C-" + uuid.uuid4().hex[:16]
    store.save_check({"id": cid, "created": store.now(), "masked_text": "send back to [PHONE]", "verdict": "looks_genuine", "confidence": 0.6, "language": "en",
                      "numbers": [code], "links": [host], "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": "other",
                      "amount_fcfa": None, "scheme": None})
    return digits, code, host, cid


def person(n):
    return {"X-Forwarded-For": f"10.9.{n // 250}.{n % 250}"}


def flag_as(cid, n, suggested="scam"):
    security._hits.clear()
    return client.post(f"/checks/{cid}/flag", json={"suggested": suggested}, headers=person(n))


def old_reports(code, host, who, days_ago):
    for kind, v in (("number", code), ("link", host)):
        reputation.record(store.conn(), kind, v, crowd.reporter(f"old-{who}"), at=time.time() - days_ago * DAY)


def sign_in(email, role="analyst", org="Desk"):
    store.add_analyst(email, PW, email.split("@")[0], org, role=role)
    security._hits.clear()
    r = client.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def asked(digits, host):
    """A check of a message that tells the reader to pay a personal number and open a link, with the cache and history out of the way."""
    text = f"Congratulations you won. Send 5000 FCFA to {digits} and open {host}/claim now to receive the prize. Ref {uuid.uuid4().hex[:6]}"
    return agents.run_check(text, persist=False, echo=False)


def standings(code, host):
    return crowd.standing("number", code), crowd.standing("link", host)


def test_the_table_exists_and_a_flag_as_scam_files_one_event_per_number_and_link():
    digits, code, host, cid = fresh()
    assert flag_as(cid, 1).status_code == 200
    n, l = standings(code, host)
    assert n.reporters == 1 and l.reporters == 1 and not n.reported and n.status == "building"
    rows = store.conn().execute("SELECT fp FROM report_events WHERE subject IN (?,?)", (code, host)).fetchall()
    assert len(rows) == 2 and all(len(r[0]) == 24 for r in rows)


def test_the_raw_address_is_never_stored():
    digits, code, host, cid = fresh()
    flag_as(cid, 7)
    dump = " ".join(str(tuple(r)) for r in store.conn().execute("SELECT * FROM report_events").fetchall())
    assert "10.9." not in dump and "testclient" not in dump


def test_a_flag_that_does_not_say_scam_files_nothing():
    digits, code, host, cid = fresh()
    flag_as(cid, 2, "looks_genuine")
    flag_as(cid, 3, "not_sure")
    assert standings(code, host)[0].reporters == 0


def test_contribute_as_scam_counts_and_as_genuine_does_not():
    digits, code, host, cid = fresh()
    security._hits.clear()
    assert client.post(f"/checks/{cid}/contribute", json={"agree": True, "label": "genuine"}, headers=person(4)).status_code == 200
    assert standings(code, host)[0].reporters == 0
    security._hits.clear()
    assert client.post(f"/checks/{cid}/contribute", json={"agree": True, "label": "scam"}, headers=person(5)).status_code == 200
    assert standings(code, host)[0].reporters == 1


def test_the_number_code_is_its_own_subject_not_its_three_digit_prefix():
    a, b = privacy.pseudonym("677111111"), privacy.pseudonym("677222222")
    assert reputation.subject_key("number", a) == a != reputation.subject_key("number", b)
    assert not reputation.is_protected("number", a)  # a code is no short code


# ---- abuse, end to end

def test_one_person_spamming_never_makes_a_number_reported_and_the_check_does_not_hear_it():
    digits, code, host, cid = fresh()
    for _ in range(30):
        flag_as(cid, 11)
    n, l = standings(code, host)
    assert n.reporters <= 1 and l.reporters <= 1 and not n.reported and not l.reported and n.quarantined > 0
    card = asked(digits, host)
    assert not any(e.get("table") == "reputation" for f in card["findings"] for e in f["evidence"])
    assert any("not been reported yet" in f["claim"] for f in card["findings"] if f["tool"] == "number_history")


def test_one_person_with_old_reports_and_a_new_one_is_still_one_reporter():
    digits, code, host, cid = fresh()
    for d in (5, 4, 3, 2, 1):
        reputation.record(store.conn(), "number", code, crowd.reporter("10.9.0.11"), at=time.time() - d * DAY)
    flag_as(cid, 11)
    assert standings(code, host)[0].reporters == 1 and not standings(code, host)[0].reported


def test_several_people_over_days_make_it_reported_and_the_evidence_tool_says_so_at_medium_weight():
    digits, code, host, cid = fresh()
    old_reports(code, host, "a", 3)
    old_reports(code, host, "b", 2)
    assert flag_as(cid, 21).status_code == 200  # the third, today
    n, l = standings(code, host)
    assert n.reported and l.reported and n.days >= 2
    card = asked(digits, host)
    heard = [f for f in card["findings"] if any(e.get("table") == "reputation" for e in f["evidence"])]
    assert heard and all(f["weight"] == "medium" and f["direction"] == "scam" for f in heard)
    assert {f["tool"] for f in heard} == {"number_history", "link_history"}
    assert "3 different people" in heard[0]["claim"] and digits not in " ".join(f["claim"] for f in heard)
    assert not any(f["weight"] == "strong" and any(e.get("table") == "reputation" for e in f["evidence"]) for f in card["findings"])


def test_a_flood_from_a_few_devices_in_minutes_is_set_aside():
    digits, code, host, cid = fresh()
    now = time.time()
    for i in range(24):
        reputation.record(store.conn(), "number", code, crowd.reporter(f"flood-{i % 3}"), at=now - i * 20)
    st = crowd.standing("number", code)
    assert not st.reported and st.quarantined > 0 and any("flood" in r or "too many" in r for r in st.reasons)


def test_a_protected_link_never_becomes_reported_whatever_is_filed():
    host = "www.mtn.cm"
    for i in range(6):
        for d in (4, 2, 0):
            reputation.record(store.conn(), "link", host, crowd.reporter(f"p{i}-{d}"), at=time.time() - d * DAY)
    reputation.record(store.conn(), "link", host, crowd.reporter("analyst:x"), analyst="confirm")
    st = crowd.standing("link", host)
    assert st.status == "protected" and not st.reported


def test_the_evidence_tool_ignores_the_crowd_for_an_official_sender_a_quiet_message_and_an_evaluation_run():
    digits, code, host, cid = fresh()
    old_reports(code, host, "a", 3)
    old_reports(code, host, "b", 2)
    flag_as(cid, 31)
    assert crowd.standing("number", code).reported
    base = {"asks": ["send_money"], "links": [host], "numbers": [{"code": code, "prefix": digits[:3]}], "promise": False, "text": "pay now"}
    trace = agents.Trace(echo=False)

    def case(**over):
        return agents.Case("r", "t", {**base, **over})
    assert agents._crowd_finding(case(), "number", code, "The number", "Le numéro", trace) is not None
    assert agents._crowd_finding(case(sender_kind="official"), "number", code, "The number", "Le numéro", trace) is None
    assert agents._crowd_finding(case(asks=[], links=[]), "number", code, "The number", "Le numéro", trace) is None
    held = agents.Case("r", "t", dict(base), holdout=frozenset({"x"}))
    assert agents._crowd_finding(held, "number", code, "The number", "Le numéro", trace) is None


# ---- analysts

def test_an_analyst_confirming_a_flag_as_scam_files_a_confirm_and_a_reject_clears_it(monkeypatch):
    monkeypatch.setattr("checkam.app.memory.remember", lambda *a, **k: {"memory": {"id": "m1"}})
    h = sign_in("crowd.analyst@example.org")
    digits, code, host, cid = fresh()
    flag_as(cid, 41)
    flag_id = client.get("/analyst/flags", headers=h).json()["flags"][0]["id"]
    flag_id = next(f["id"] for f in client.get("/analyst/flags", headers=h).json()["flags"] if f["check_id"] == cid)
    r = client.post(f"/analyst/flags/{flag_id}", json={"action": "confirm", "verdict": "scam"}, headers=h)
    assert r.status_code == 200, r.text
    n = crowd.standing("number", code)
    assert n.analyst_confirmed
    rows = store.conn().execute("SELECT analyst FROM report_events WHERE subject=? AND analyst!=''", (code,)).fetchall()
    assert [r[0] for r in rows] == ["confirm"]
    # a later rejection (the message was genuine after all) clears the subject and keeps it clear
    r = client.post(f"/analyst/checks/{cid}/correct", json={"action": "confirm", "verdict": "looks_genuine"}, headers=h)
    assert r.status_code == 200, r.text
    n = crowd.standing("number", code)
    assert n.status == "cleared" and not n.reported


def test_an_analyst_dismissing_a_scam_flag_rejects_and_an_automatic_flag_changes_nothing():
    h = sign_in("crowd.analyst2@example.org")
    digits, code, host, cid = fresh()
    flag_as(cid, 51)
    flag_id = next(f["id"] for f in client.get("/analyst/flags", headers=h).json()["flags"] if f["check_id"] == cid)
    assert client.post(f"/analyst/flags/{flag_id}", json={"action": "dismiss"}, headers=h).status_code == 200
    assert crowd.standing("number", code).status == "cleared"
    d2, code2, host2, cid2 = fresh()
    auto = store.add_flag(cid2, "", "auto: unfamiliar wording")
    assert client.post(f"/analyst/flags/{auto['id']}", json={"action": "dismiss"}, headers=h).status_code == 200
    assert crowd.standing("number", code2).status == "none"


def test_analysts_see_the_standing_and_its_reasons_citizens_do_not():
    h = sign_in("crowd.analyst3@example.org")
    digits, code, host, cid = fresh()
    flag_as(cid, 61)
    got = client.get(f"/analyst/checks/{cid}", headers=h).json()
    nums = [r for r in got["reputation"] if r["kind"] == "number"]
    assert nums and nums[0]["reasons"] and nums[0]["reporters"] == 1
    assert client.get(f"/analyst/numbers/{code}", headers=h).json()["reputation"]["reporters"] == 1
    assert client.get(f"/analyst/checks/{cid}").status_code == 401
    card = asked(digits, host)
    assert "reputation" not in card and "reasons" not in str(card.get("why"))


def test_schema_is_created_once_and_twice_without_harm():
    reputation.ensure_schema(store.conn())
    reputation.ensure_schema(store.conn())
    assert store.conn().execute("SELECT count(*) FROM report_events").fetchone()[0] >= 0
