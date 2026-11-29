from fastapi.testclient import TestClient

from checkam import security, store
from checkam.app import app

client = TestClient(app)


def headers(email, password, role, org):
    store.add_analyst(email, password, email.split("@")[0], org, role=role)
    security._hits.clear()
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def saved(check_id, operator, code):
    store.save_check({"id": check_id, "created": store.now(), "masked_text": "send back to [PHONE]", "verdict": "scam", "confidence": 0.9, "language": "en", "numbers": [code],
                      "links": [], "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": operator, "amount_fcfa": None, "scheme": "reversal"})


def test_an_operator_account_sees_only_its_own_operators_checks():
    saved("C-0pe00001", "mtn", "zzop01")
    saved("C-0pe00002", "orange", "zzop01")
    mtn = headers("fraud@mtn.example", "a long enough passphrase", "operator", "MTN")
    ids = {c["id"] for c in client.get("/analyst/checks", headers=mtn).json()["checks"]}
    assert "C-0pe00001" in ids and "C-0pe00002" not in ids
    assert client.get("/analyst/checks/C-0pe00001", headers=mtn).status_code == 200
    assert client.get("/analyst/checks/C-0pe00002", headers=mtn).status_code == 404
    seen = {c["id"] for c in client.get("/analyst/numbers/zzop01", headers=mtn).json()["checks"]}
    assert seen == {"C-0pe00001"}


def test_an_operator_cannot_ask_for_another_operators_numbers_and_an_analyst_still_sees_all():
    saved("C-0pe00003", "orange", "zzop02")
    mtn = headers("fraud2@mtn.example", "a long enough passphrase", "operator", "MTN")
    assert client.get("/analyst/stats?operator=orange", headers=mtn).json()["operator"] in ("mtn", None, "")
    everyone = headers("desk@example.org", "a long enough passphrase", "analyst", "Desk")
    ids = {c["id"] for c in client.get("/analyst/checks", headers=everyone).json()["checks"]}
    assert {"C-0pe00003"} <= ids


def test_the_watchlist_keeps_a_status_and_a_note_and_exports_them():
    mtn = headers("fraud3@mtn.example", "a long enough passphrase", "operator", "MTN")
    assert client.post("/analyst/watchlist", json={"kind": "number", "code": "zzop03", "status": "maybe"}, headers=mtn).status_code == 400
    r = client.post("/analyst/watchlist", json={"kind": "number", "code": "zzop03", "status": "blocked", "note": "SIM blocked 30 Nov"}, headers=mtn)
    assert r.status_code == 200
    listed = client.get("/analyst/watchlist", headers=mtn).json()
    row = next(w for w in listed["watchlist"] if w["code"] == "zzop03")
    assert row["status"] == "blocked" and row["operator"] == "mtn" and row["note"].startswith("SIM")
    assert "zzop03,mtn,blocked" in client.get("/analyst/watchlist/export", headers=mtn).text
    orange = headers("fraud@orange.example", "a long enough passphrase", "operator", "Orange")
    assert not any(w["code"] == "zzop03" for w in client.get("/analyst/watchlist", headers=orange).json()["watchlist"])


def test_lookup_turns_a_real_number_into_a_code_and_refuses_what_is_not_a_number():
    desk = headers("desk2@example.org", "a long enough passphrase", "analyst", "Desk")
    assert client.post("/analyst/lookup", json={"number": "hello there"}, headers=desk).status_code == 400
    r = client.post("/analyst/lookup", json={"number": "6 71 17 24 00"}, headers=desk)
    assert r.status_code == 200 and r.json()["code"]
    assert "671172400" not in r.text
    assert client.post("/analyst/lookup", json={"number": "671172400"}).status_code == 401


def test_only_an_administrator_can_make_operator_accounts():
    plain = headers("desk3@example.org", "a long enough passphrase", "analyst", "Desk")
    body = {"email": "new@mtn.example", "name": "New", "org": "MTN", "password": "another long passphrase", "role": "operator"}
    assert client.post("/admin/analysts", json=body, headers=plain).status_code == 403
