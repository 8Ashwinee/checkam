from fastapi.testclient import TestClient

from checkam import security, store
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def sign_in(email, role, org):
    store.add_analyst(email, PW, email.split("@")[0], org, role=role)
    security._hits.clear()
    return {"Authorization": "Bearer " + client.post("/auth/login", json={"email": email, "password": PW}).json()["token"]}


def saved(cid, operator, code):
    store.save_check({"id": cid, "created": store.now(), "masked_text": "send back to [PHONE]", "verdict": "scam", "confidence": 0.9, "language": "en", "numbers": [code], "links": [],
                      "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": operator, "amount_fcfa": 5000, "scheme": "reversal"})


def test_a_report_is_a_signed_pdf_that_can_be_confirmed_and_not_forged():
    saved("C-4e90a001", "mtn", "zzrp01")
    h = sign_in("auditor@reports.example", "regulator", "ANTIC")
    r = client.post("/analyst/reports", json={"kind": "case_file", "code": "zzrp01"}, headers=h)
    assert r.status_code == 200 and r.content[:5] == b"%PDF-" and r.headers["x-report-id"].startswith("R-")
    rid = r.headers["x-report-id"]
    row = store.report_get(rid)
    assert row["issued_to"] == "auditor@reports.example" and len(row["sha256"]) == 64
    assert client.get(f"/verify/report/{rid}?sha={row['sha256']}").json()["genuine"] is True
    assert client.get(f"/verify/report/{rid}?sha={'0' * 64}").json()["genuine"] is False
    assert client.get("/verify/report/not-an-id?sha=x").status_code == 400


def test_each_kind_renders_and_an_operator_only_gets_its_own_records():
    saved("C-4e90a002", "orange", "zzrp02")
    op = sign_in("fraud@reports.example", "operator", "MTN")
    assert client.post("/analyst/reports", json={"kind": "check", "code": "C-4e90a002"}, headers=op).status_code == 404
    assert client.post("/analyst/reports", json={"kind": "period", "days": 30}, headers=op).status_code == 200
    desk = sign_in("desk@reports.example", "analyst", "Desk")
    assert client.post("/analyst/reports", json={"kind": "check", "code": "C-4e90a002"}, headers=desk).status_code == 200
    assert client.post("/analyst/reports", json={"kind": "case_file", "code": "x"}, headers=desk).status_code == 400
    assert client.post("/analyst/reports", json={"kind": "period"}).status_code == 401


def test_a_spreadsheet_cell_that_starts_like_a_formula_is_neutralised():
    op = sign_in("fraud2@reports.example", "operator", "MTN")
    client.post("/analyst/watchlist", json={"kind": "number", "code": "zzrp03", "status": "new", "note": "=HYPERLINK(\"http://x\")"}, headers=op)
    assert "'=HYPERLINK" in client.get("/analyst/watchlist/export", headers=op).text
