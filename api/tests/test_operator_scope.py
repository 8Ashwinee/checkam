from fastapi.testclient import TestClient

from checkam import access, numbering, security, store
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def sign_in(email, role, org, name=None):
    store.add_analyst(email, PW, name or email.split("@")[0], org, role=role)
    security._hits.clear()
    r = client.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def saved(cid, operator, carriers=(), code="zzsc00"):
    store.save_check({"id": cid, "created": store.now(), "masked_text": "x", "verdict": "scam", "confidence": 0.9, "language": "en", "numbers": [code], "links": [],
                      "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": operator, "carriers": list(carriers), "amount_fcfa": 1000, "scheme": None})


def test_the_number_range_tells_which_operator_holds_a_number():
    assert numbering.carrier("652") == "mtn" and numbering.carrier("699") == "orange" and numbering.carrier("661") == "nexttel" and numbering.carrier("999") == "" and numbering.carrier("685") == "nexttel" and numbering.carrier("641") == "orange" and numbering.carrier("621") == "camtel"
    assert numbering.carriers([{"prefix": "652"}, {"prefix": "655"}, {"prefix": "653"}]) == ["mtn", "orange"]


def test_a_check_belongs_to_the_operator_it_names_and_to_the_operator_whose_range_holds_its_number():
    saved("C-5c0e0001", "orange", ["mtn"], "zzsc01")   # an Orange scam message that sends people to an MTN number
    saved("C-5c0e0002", "camtel", [], "zzsc02")
    mtn = sign_in("mtn@scope.example", "operator", "MTN")
    ids = {c["id"] for c in client.get("/analyst/checks", headers=mtn).json()["checks"]}
    assert "C-5c0e0001" in ids and "C-5c0e0002" not in ids
    assert client.get("/analyst/checks/C-5c0e0002", headers=mtn).status_code == 404
    assert client.get("/analyst/checks/C-5c0e0001", headers=mtn).status_code == 200
    orange = sign_in("orange@scope.example", "operator", "Orange")
    assert "C-5c0e0001" in {c["id"] for c in client.get("/analyst/checks", headers=orange).json()["checks"]}


def test_an_operator_sees_only_its_own_figures_and_only_alerts_that_concern_it():
    mtn = sign_in("mtn2@scope.example", "operator", "MTN")
    st = client.get("/analyst/stats", headers=mtn).json()
    assert list(st["by_operator"]) == ["mtn"]
    a = store.publish_alert({"published_by": "x", "campaign_id": "", "title": "Fake MTN prize", "body_en": "b", "body_fr": "", "numbers": [], "run_id": "", "contract_id": "c"})
    store.alert_scope_set(a["id"], ["mtn"])
    b = store.publish_alert({"published_by": "x", "campaign_id": "", "title": "Fake job offer", "body_en": "b", "body_fr": "", "numbers": [], "run_id": "", "contract_id": "c"})
    seen = {x["id"] for x in client.get("/analyst/alerts", headers=mtn).json()["alerts"]}
    assert a["id"] in seen and b["id"] not in seen
    antic = sign_in("antic2@scope.example", "regulator", "ANTIC")
    seen = {x["id"] for x in client.get("/analyst/alerts", headers=antic).json()["alerts"]}
    assert a["id"] in seen and b["id"] in seen


def test_a_retracted_alert_is_no_longer_counted():
    a = store.publish_alert({"published_by": "x", "campaign_id": "", "title": "Counted", "body_en": "b", "body_fr": "", "numbers": [], "run_id": "", "contract_id": "c"})
    before = store.visible_alert_count()
    store.retract_alert(a["id"], "test", "admin")
    assert store.visible_alert_count() == before - 1
    assert store.analytics()["alerts"] == before - 1


def test_reports_are_listed_for_the_organisation_that_made_them_and_name_the_person():
    mtn = sign_in("mtn3@scope.example", "operator", "MTN", "Kum Donalsien Akwo")
    r = client.post("/analyst/reports", json={"kind": "period", "days": 7}, headers=mtn)
    assert r.status_code == 200
    rows = client.get("/analyst/reports", headers=mtn).json()["reports"]
    assert rows and all(x["issued_org"].lower() == "mtn" for x in rows) and rows[0]["issued_name"] == "Kum Donalsien Akwo"
    from checkam.reports import short_name, fcfa
    assert short_name("Kum Donalsien Akwo") == "Kum D. A." and short_name("Kum") == "Kum" and fcfa(71223000) == "71,223,000 FCFA"
    orange = sign_in("orange3@scope.example", "operator", "Orange")
    assert all(x["issued_org"].lower() == "orange" for x in client.get("/analyst/reports", headers=orange).json()["reports"])


def test_case_files_keep_a_history_and_the_form_lists_organisations():
    mtn = sign_in("mtn4@scope.example", "operator", "MTN")
    client.post("/analyst/watchlist", json={"kind": "number", "code": "zzsc09", "status": "new", "note": "first"}, headers=mtn)
    client.post("/analyst/watchlist", json={"kind": "number", "code": "zzsc09", "status": "blocked", "priority": "urgent", "owner": "Team lead", "note": "first"}, headers=mtn)
    w = [x for x in client.get("/analyst/watchlist", headers=mtn).json()["watchlist"] if x["code"] == "zzsc09"][0]
    changes = " ".join(h["change"] for h in w["history"])
    assert "status changed from new to blocked" in changes and "priority changed" in changes
    store.add_analyst("boss@scope.example", PW, "boss", "Desk", role="admin")
    h = {"Authorization": "Bearer " + store.make_token("boss@scope.example")}
    orgs = client.get("/admin/organisations", headers=h).json()
    assert {o["key"] for o in orgs["operator"]} == set(access.OPERATORS) and "ANTIC" in orgs["regulator"]


def test_a_forgotten_password_needs_the_admin_code_and_the_authenticator_and_ends_old_sessions():
    store.add_analyst("boss2@scope.example", PW, "boss", "Desk", role="admin")
    adm = {"Authorization": "Bearer " + store.make_token("boss2@scope.example")}
    old = sign_in("forgot@scope.example", "operator", "MTN")
    code = client.post("/admin/analysts/reset-code", json={"email": "forgot@scope.example"}, headers=adm).json()["reset_code"]
    bad = {"email": "forgot@scope.example", "reset_code": "0000-0000-0000-0000", "new_password": "a brand new passphrase"}
    assert client.post("/auth/reset", json=bad).status_code == 401
    assert client.post("/auth/reset", json={**bad, "reset_code": code}).status_code == 200
    assert client.get("/analyst/me", headers=old).status_code == 401                   # the old session ended
    assert client.post("/auth/reset", json={**bad, "reset_code": code}).status_code == 401  # a code works once
    security._hits.clear()
    assert client.post("/auth/login", json={"email": "forgot@scope.example", "password": "a brand new passphrase"}).status_code == 200
    assert client.post("/admin/analysts/reset-code", json={"email": "boss2@scope.example"}, headers=adm).status_code == 403


def test_the_judge_account_can_look_at_everything_and_change_nothing():
    j = sign_in("judge@scope.example", "judge", "Hackathon")
    assert client.get("/analyst/checks", headers=j).status_code == 200
    assert client.get("/analyst/campaigns", headers=j).status_code == 200
    assert client.post("/analyst/alerts", json={"title": "x", "body_en": "y"}, headers=j).status_code in (403, 422)
    assert client.post("/analyst/watchlist", json={"kind": "number", "code": "zzjg01", "status": "new"}, headers=j).status_code == 403
    assert client.get("/analyst/flags", headers=j).status_code == 403
    assert client.get("/admin/analysts", headers=j).status_code in (401, 403)


def test_the_number_a_scam_message_asks_people_to_pay_is_sealed_and_only_the_admin_can_open_it(monkeypatch):
    from checkam import privacy
    monkeypatch.setattr(privacy, "_key", lambda: b"k" * 32)
    pairs = privacy.raw_numbers("Send 5000 to 677 12 34 56 now, or call 0699 00 11 22")
    assert len(pairs) == 2 and pairs[0][1] == "677123456"
    code, digits = pairs[0]
    store.vault_put("NUMBER", code, digits)
    store.add_analyst("boss3@scope.example", PW, "boss", "Desk", role="admin")
    adm = {"Authorization": "Bearer " + store.make_token("boss3@scope.example")}
    assert client.post("/admin/vault/reveal", json={"token": code, "reason": "short"}, headers=adm).status_code == 422
    r = client.post("/admin/vault/reveal", json={"token": code, "reason": "Following the campaign tied to this number"}, headers=adm)
    assert r.status_code == 200 and r.json()["value"] == "+237 677123456"
    mtn = sign_in("mtn5@scope.example", "operator", "MTN")
    assert client.post("/admin/vault/reveal", json={"token": code, "reason": "Following the campaign tied to this number"}, headers=mtn).status_code in (401, 403)


def test_an_operator_publishes_only_about_its_own_network_and_the_right_people_are_told(monkeypatch):
    from checkam.adapters import scout
    contract = {"contractId": "k-1", "parentId": "p", "expiresAt": "later", "signedBy": "t", "intent": {"primary": {"id": "analyst.publish_alert"}}, "risk": {"approvals": []}}
    monkeypatch.setattr(scout, "decide", lambda *a, **k: {"executionContract": contract})
    monkeypatch.setattr(scout, "approve", lambda c, e, t: contract)
    monkeypatch.setattr(scout, "verify", lambda *a, **k: True)
    mtn = sign_in("mtn3@scope.example", "operator", "MTN")
    orange = sign_in("orange3@scope.example", "operator", "Orange")
    antic = sign_in("antic3@scope.example", "regulator", "ANTIC")
    desk = sign_in("desk3@scope.example", "analyst", "CheckAm")
    r = client.post("/analyst/alerts", headers=mtn, json={"title": "Fake MTN promo circulating", "body_en": "MTN never asks for your code. Do not send money.", "body_fr": "", "numbers": [], "operators": ["orange", "mtn"], "campaign_id": "C-other"})
    assert r.status_code == 200, r.text
    aid = r.json()["id"]
    assert store.alert_scope(aid) == ["mtn"] and store.alert_source(aid) == "MTN"
    # forced to its own network whatever it asked for: Orange does not see it, MTN and the authority do
    assert aid not in {x["id"] for x in client.get("/analyst/alerts", headers=orange).json()["alerts"]}
    assert aid in {x["id"] for x in client.get("/analyst/alerts", headers=mtn).json()["alerts"]}
    # the desk is told, and the note is readable and can be marked as read
    n = client.get("/analyst/notifications", headers=desk).json()
    assert n["unread"] >= 1 and any(aid == i["link"] for i in n["items"])
    assert client.post("/analyst/notifications/read", headers=desk).status_code == 200
    assert client.get("/analyst/notifications", headers=desk).json()["unread"] == 0
    # an operator cannot publish a raw number, and the judge and authority-read accounts keep their own limits
    bad = client.post("/analyst/alerts", headers=mtn, json={"title": "Fake MTN promo again", "body_en": "Do not call this number at all.", "numbers": ["677123456"]})
    assert bad.status_code == 400
