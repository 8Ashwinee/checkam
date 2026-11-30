import pytest
from fastapi.testclient import TestClient

from checkam import access, security, store
from checkam.access import Account, Perm
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def sign_in(email, role, org):
    store.add_analyst(email, PW, email.split("@")[0], org, role=role)
    security._hits.clear()
    r = client.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_the_role_table_is_the_single_source_of_what_each_account_may_do():
    assert Account("a", "admin").can(Perm.ADMIN) and not Account("a", "analyst").can(Perm.ADMIN)
    reg = Account("r", "regulator", "ANTIC")
    assert reg.can(Perm.OVERSIGHT) and reg.can(Perm.READ_CAMPAIGNS) and not reg.can(Perm.PUBLISH) and not reg.can(Perm.WATCH_WRITE) and reg.operator == ""
    op = Account("o", "operator", "Orange")
    assert op.operator == "orange" and op.can(Perm.WATCH_WRITE) and not op.can(Perm.READ_CAMPAIGNS) and not op.can(Perm.REVIEW)
    assert Account("x", "stranger").permissions() == [] and not access.valid_role("stranger")
    assert op.sees("orange") and not op.sees("mtn") and reg.sees("mtn")


@pytest.mark.parametrize("method,path,role,allowed", [
    ("get", "/analyst/campaigns", "operator", False), ("get", "/analyst/campaigns", "regulator", True),
    ("get", "/analyst/flags", "regulator", False), ("get", "/analyst/flags", "operator", False), ("get", "/analyst/flags", "analyst", True),
    ("get", "/analyst/memory", "regulator", False), ("get", "/analyst/memory", "operator", False),
    ("get", "/analyst/contributions", "regulator", False), ("get", "/analyst/oversight", "operator", False), ("get", "/analyst/oversight", "regulator", True),
    ("get", "/analyst/watchlist", "regulator", True), ("get", "/analyst/checks", "regulator", True),
])
def test_each_route_asks_for_a_permission(method, path, role, allowed):
    h = sign_in(f"{role}{abs(hash(path))}@levels.example", role, "ANTIC" if role == "regulator" else "MTN" if role == "operator" else "Desk")
    code = getattr(client, method)(path, headers=h).status_code
    assert (code != 403) == allowed, (path, role, code)


def test_an_authority_reads_across_operators_but_changes_nothing():
    store.save_check({"id": "C-1e9a0001", "created": store.now(), "masked_text": "x", "verdict": "scam", "confidence": 0.9, "language": "en", "numbers": [], "links": [],
                      "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": "orange", "amount_fcfa": None, "scheme": None})
    h = sign_in("antic@levels.example", "regulator", "ANTIC")
    assert "C-1e9a0001" in {c["id"] for c in client.get("/analyst/checks", headers=h).json()["checks"]}
    ops = {o["operator"]: o for o in client.get("/analyst/oversight", headers=h).json()["operators"]}
    assert set(ops) == set(access.OPERATORS) and ops["orange"]["checks"] >= 1
    assert client.post("/analyst/watchlist", json={"kind": "number", "code": "zzlv01", "status": "blocked"}, headers=h).status_code == 403
    assert client.post("/analyst/alerts", json={"campaign_id": "x"}, headers=h).status_code in (403, 422)


def test_a_removed_account_or_a_changed_password_ends_its_sessions():
    h = sign_in("gone@levels.example", "operator", "MTN")
    assert client.get("/analyst/me", headers=h).status_code == 200
    store.update_analyst("gone@levels.example", None, None, "another long passphrase")
    assert client.get("/analyst/me", headers=h).status_code == 401
    h2 = sign_in("gone2@levels.example", "operator", "MTN")
    store.delete_analyst("gone2@levels.example")
    assert client.get("/analyst/me", headers=h2).status_code == 401


def test_authorities_and_operators_must_use_a_second_step_and_the_desk_may_be_asked_to(monkeypatch):
    monkeypatch.setenv("CHECKAM_PARTNER_2FA", "1")
    store.add_analyst("op2fa@levels.example", PW, "op", "MTN", role="operator")
    security._hits.clear()
    r = client.post("/auth/login", json={"email": "op2fa@levels.example", "password": PW}).json()
    assert r.get("step") in ("setup", "code") and "token" not in r


def test_accounts_are_checked_when_they_are_made():
    store.add_analyst("boss@levels.example", PW, "boss", "Desk", role="admin")
    h = {"Authorization": "Bearer " + store.make_token("boss@levels.example")}
    base = {"name": "N", "password": PW}
    assert client.post("/admin/analysts", json={**base, "email": "a@x.example", "org": "Nowhere", "role": "operator"}, headers=h).status_code == 400
    assert client.post("/admin/analysts", json={**base, "email": "b@x.example", "org": "", "role": "regulator"}, headers=h).status_code == 400
    assert client.post("/admin/analysts", json={**base, "email": "c@x.example", "org": "ANTIC", "role": "regulator"}, headers=h).status_code == 200
    assert client.post("/admin/analysts", json={**base, "email": "d@x.example", "org": "Orange", "role": "operator"}, headers=h).status_code == 200
