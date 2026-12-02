import pytest
from fastapi.testclient import TestClient

from checkam import privacy, security, store, totp
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def admin_headers():
    store.add_analyst("boss@enrol.example", PW, "boss", "Desk", role="admin")
    return {"Authorization": "Bearer " + store.make_token("boss@enrol.example")}


def test_emails_accounts_cards_and_identity_numbers_are_hidden_the_same_way_each_time_and_can_be_recovered(monkeypatch):
    kept = {}
    text = "mail me at john.doe@gmail.com or john.doe@gmail.com, IBAN FR7630006000011234567890189, card 4111 1111 1111 1111, CNI no 123456789 thanks"
    out = privacy.mask(text, lambda kind, tok, original: kept.__setitem__(tok, original))
    for secret in ("john.doe@gmail.com", "FR7630006000011234567890189", "4111 1111 1111 1111", "123456789"):
        assert secret not in out, out
    assert out.count("[EMAIL:") == 2 and len(set(t for t in kept if t.startswith("[EMAIL:"))) == 1
    assert kept[next(t for t in kept if t.startswith("[CARD:"))] == "4111 1111 1111 1111"
    assert privacy.mask("order 1234 5678 9012 3456 shipped") == "order 1234 5678 9012 3456 shipped"  # fails the card check, so it is not a card
    assert privacy.mask("call me at 12345 about job 2024") == "call me at 12345 about job 2024"


def test_break_glass_recovers_a_hidden_value_only_with_a_reason_and_is_audited():
    h = admin_headers()
    store.vault_put("EMAIL", "[EMAIL:deadbeef]", "who@example.com")
    assert client.post("/admin/vault/reveal", json={"token": "[EMAIL:deadbeef]", "reason": "short"}, headers=h).status_code == 422
    r = client.post("/admin/vault/reveal", json={"token": "[EMAIL:deadbeef]", "reason": "Court order 12/2026 from the prosecutor"}, headers=h)
    assert r.json() == {"kind": "EMAIL", "value": "who@example.com"}
    assert any(a["action"] == "vault_reveal" and "Court order" in a["detail"] for a in store.admin_audit(20))
    assert client.post("/admin/vault/reveal", json={"token": "[EMAIL:deadbeef]", "reason": "x" * 20}).status_code == 401


def test_a_new_account_needs_the_administrators_code_to_set_up_its_phone_and_a_reset_stops_the_old_phone(monkeypatch):
    monkeypatch.setenv("CHECKAM_PARTNER_2FA", "1")
    h = admin_headers()
    body = {"email": "auth@enrol.example", "name": "Auth", "org": "ANTIC", "password": PW, "role": "regulator"}
    code = client.post("/admin/analysts", json=body, headers=h).json()["setup_code"]
    security._hits.clear()
    login = client.post("/auth/login", json={"email": "auth@enrol.example", "password": PW}).json()
    assert login["step"] == "setup" and login["setup_code_required"] is True
    assert client.post("/auth/2fa/start", json={"challenge": login["challenge"]}).status_code == 403
    assert client.post("/auth/2fa/start", json={"challenge": login["challenge"], "setup_code": "0000-0000-0000"}).status_code == 403
    secret = client.post("/auth/2fa/start", json={"challenge": login["challenge"], "setup_code": code}).json()["secret"]
    done = client.post("/auth/2fa/setup", json={"challenge": login["challenge"], "code": totp.code_at(secret)})
    assert done.status_code == 200 and not store.enrol_pending("auth@enrol.example")
    new = client.post("/admin/analysts/setup-code", json={"email": "auth@enrol.example"}, headers=h).json()["setup_code"]
    assert new != code and store.twofa_get("auth@enrol.example") is None


def test_the_desk_analyst_signs_in_with_a_second_step_but_the_public_judge_account_does_not(monkeypatch):
    monkeypatch.setenv("CHECKAM_ANALYST_2FA", "1")
    monkeypatch.setenv("CHECKAM_JUDGE_EMAIL", "judge@enrol.example")
    store.add_analyst("analyst@enrol.example", PW, "a", "Desk", role="analyst")
    store.add_analyst("judge@enrol.example", PW, "j", "Judges", role="analyst")
    security._hits.clear()
    assert client.post("/auth/login", json={"email": "analyst@enrol.example", "password": PW}).json().get("step") in ("setup", "code")
    security._hits.clear()
    assert "token" in client.post("/auth/login", json={"email": "judge@enrol.example", "password": PW}).json()


def test_an_operator_sees_only_its_own_totals_and_anonymous_flag_notes_are_masked():
    store.save_check({"id": "C-5c0be00000000001", "created": store.now(), "masked_text": "x", "verdict": "scam", "confidence": .9, "language": "en", "numbers": [], "links": [],
                      "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": "orange", "amount_fcfa": 1, "scheme": None})
    store.add_analyst("fraud@enrol.example", PW, "f", "MTN", role="operator")
    security._hits.clear()
    h = {"Authorization": "Bearer " + client.post("/auth/login", json={"email": "fraud@enrol.example", "password": PW}).json()["token"]}
    st = client.get("/analyst/stats", headers=h).json()
    assert set(st["by_operator"]) <= {"mtn"}
    assert "orange" not in st["by_operator"] and "orange" not in {k for k in st["by_operator"]}  # the other operators' totals are not shown
    row = store.add_flag("C-5c0be00000000001", "genuine", "the sender was mail@someone.org and card 4111 1111 1111 1111")
    assert "someone.org" not in row["note"] and "4111" not in row["note"]
