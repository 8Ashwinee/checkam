import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from checkam import access, agents, ledger, merchant, security, store
from checkam.access import Account, Perm
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def admin_headers():
    store.add_analyst("keys-admin@risk.example", PW, "Admin", "CheckAm", role="admin")
    security._hits.clear()
    return {"Authorization": "Bearer " + store.make_token("keys-admin@risk.example")}  # the second step is covered in test_totp.py


def new_key(name="Shop", per_minute=60):
    r = client.post("/admin/api-clients", json={"name": name, "per_minute": per_minute}, headers=admin_headers())
    assert r.status_code == 200, r.text
    return r.json()


def card(verdict, level, why=None):
    return {"verdict": verdict, "evidence_level": level, "language": "en", "why": why or []}


@pytest.fixture
def fake_check(monkeypatch):
    seen = []

    def run(text, **k):
        seen.append((text, k))
        return run.card
    monkeypatch.setattr(agents, "run_check", run)
    run.seen = seen
    run.card = card("cant_tell", "none")
    security._hits.clear()
    return run


def test_the_api_client_is_a_role_that_may_only_use_the_risk_api():
    c = Account("key:K-1", "api_client", "Shop")
    assert c.can(Perm.RISK_API) and c.permissions() == ["risk_api"] and access.valid_role("api_client")
    assert not c.can(Perm.READ_CHECKS) and not c.can(Perm.ADMIN) and not Account("a", "operator", "MTN").can(Perm.RISK_API)


def test_only_the_administrator_issues_lists_and_revokes_keys():
    h = admin_headers()
    assert client.post("/admin/api-clients", json={"name": "x"}).status_code == 401
    store.add_analyst("desk@risk.example", PW, "Desk", "CheckAm", role="analyst")
    security._hits.clear()
    t = client.post("/auth/login", json={"email": "desk@risk.example", "password": PW}).json()["token"]
    assert client.post("/admin/api-clients", json={"name": "x"}, headers={"Authorization": "Bearer " + t}).status_code == 403
    made = client.post("/admin/api-clients", json={"name": "Boutique Mboa"}, headers=h).json()
    assert made["key"].startswith("ck_") and made["id"].startswith("K-")
    listed = client.get("/admin/api-clients", headers=h).json()["clients"]
    row = next(c for c in listed if c["id"] == made["id"])
    assert row["name"] == "Boutique Mboa" and row["uses"] == 0 and not row["revoked_at"] and "key" not in row and "key_hash" not in row
    assert made["key"] not in str(listed)  # the key is shown once and not kept
    assert client.post(f"/admin/api-clients/{made['id']}/revoke", headers=h).status_code == 200
    assert client.post("/admin/api-clients/K-0000000000/revoke", headers=h).status_code == 404


def test_the_risk_call_needs_a_valid_key_and_something_to_check(fake_check):
    body = {"message": "Send 5000 to 677000000"}
    assert client.post("/api/v1/risk", json=body).status_code == 401
    assert client.post("/api/v1/risk", json=body, headers={"X-Api-Key": "ck_nope"}).status_code == 401
    k = new_key()
    h = {"X-Api-Key": k["key"]}
    assert client.post("/api/v1/risk", json={"channel": "sms"}, headers=h).status_code == 400
    assert client.post("/api/v1/risk", json={"message": "x", "amount_fcfa": -1}, headers=h).status_code == 422
    assert fake_check.seen == []


def test_the_answer_has_the_promised_shape_and_the_signature_verifies(fake_check):
    fake_check.card = card("scam", "strong", [{"text": "The number is reported 4 times", "weight": "strong", "evidence": [{"table": "reports", "id": "677-abcdef"}, {"table": "reports", "id": "677-abcdef"}]}])
    k = new_key()
    r = client.post("/api/v1/risk", json={"message": "Pay 5000 to claim your prize", "number": "677000000", "link": "mtn-win.xyz", "amount_fcfa": 5000, "channel": "sms"}, headers={"X-Api-Key": k["key"]})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    out = r.json()
    assert out["risk"] == "high" and out["verdict"] == "scam" and out["signed"] is True
    assert out["reasons"] == ["The number is reported 4 times"] and out["evidence_ids"] == ["reports:677-abcdef"]
    # what the pipeline read: the message with the number, link and amount as plain lines
    text = fake_check.seen[-1][0]
    assert "Pay 5000" in text and "Number: 677000000" in text and "Link: mtn-win.xyz" in text and "Amount: 5000 FCFA" in text
    assert fake_check.seen[-1][1].get("persist") is False  # nothing about the customer is saved
    # anyone with the public key can verify it; a changed answer fails
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(out["public_key"]))
    import hashlib, json
    fields = {f: out[f] for f in merchant.SIGNED}
    digest = hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    assert digest == out["hash"] and out["public_key"] == ledger.public_key_b64()
    pub.verify(base64.b64decode(out["signature"]), digest.encode())
    forged = {**fields, "risk": "low"}
    bad = hashlib.sha256(json.dumps(forged, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    with pytest.raises(Exception):
        pub.verify(base64.b64decode(out["signature"]), bad.encode())


@pytest.mark.parametrize("verdict,level,risk", [("looks_genuine", "positive", "low"), ("looks_genuine", "quiet", "low"), ("suspicious", "limited", "medium"),
                                                 ("cant_tell", "none", "unknown"), ("scam", "strong", "high")])
def test_the_risk_word_follows_the_verdict(fake_check, verdict, level, risk):
    fake_check.card = card(verdict, level)
    r = client.post("/api/v1/risk", json={"message": "hello there friend"}, headers={"X-Api-Key": new_key()["key"]}).json()
    assert r["risk"] == risk and r["verdict"] == verdict


def test_high_is_never_given_without_the_scam_verdict_and_its_evidence():
    assert merchant.risk_of({"verdict": "suspicious", "evidence_level": "strong"}) == "medium"   # soft signs earn a warning, not an accusation
    assert merchant.risk_of({"verdict": "scam", "evidence_level": "limited"}) == "medium"
    assert merchant.risk_of({"verdict": "scam", "evidence_level": "strong"}) == "high"
    assert merchant.risk_of({"error": "x"}) == "unknown"


def test_the_real_pipeline_gives_high_only_for_hard_evidence_and_stores_nothing():
    k = new_key()
    h = {"X-Api-Key": k["key"]}
    before = store.counts()
    soft = client.post("/api/v1/risk", json={"message": "Hello, how are you today?"}, headers=h).json()
    assert soft["risk"] in ("low", "unknown") and soft["signed"]
    pin = client.post("/api/v1/risk", json={"message": "Congratulations you won 500000 FCFA. Send 5000 FCFA to 677000123 to claim your prize today"}, headers=h).json()
    assert pin["risk"] == "high" and pin["verdict"] == "scam" and pin["reasons"]
    after = store.counts()
    assert before == after  # the check ran without saving


def test_each_key_has_its_own_rate_limit_and_usage_count(fake_check):
    a, b = new_key("A", per_minute=3), new_key("B", per_minute=3)
    ha, hb = {"X-Api-Key": a["key"]}, {"X-Api-Key": b["key"]}
    body = {"message": "hello there friend"}
    codes = [client.post("/api/v1/risk", json=body, headers=ha).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    limited = client.post("/api/v1/risk", json=body, headers=ha)
    assert int(limited.headers["retry-after"]) > 0
    assert client.post("/api/v1/risk", json=body, headers=hb).status_code == 200  # another key is not slowed down
    rows = {c["id"]: c for c in client.get("/admin/api-clients", headers=admin_headers()).json()["clients"]}
    assert rows[a["id"]]["uses"] == 3 and rows[b["id"]]["uses"] == 1 and rows[a["id"]]["last_used"]


def test_a_revoked_key_stops_working_at_once(fake_check):
    k = new_key()
    h = {"X-Api-Key": k["key"]}
    assert client.post("/api/v1/risk", json={"message": "hello there friend"}, headers=h).status_code == 200
    assert client.post(f"/admin/api-clients/{k['id']}/revoke", headers=admin_headers()).status_code == 200
    assert client.post("/api/v1/risk", json={"message": "hello there friend"}, headers=h).status_code == 401
    assert next(c for c in client.get("/admin/api-clients", headers=admin_headers()).json()["clients"] if c["id"] == k["id"])["revoked_at"]


def test_an_error_card_becomes_unknown_not_a_failure(fake_check):
    fake_check.card = {"error": "Paste a message", "run_id": "r"}
    r = client.post("/api/v1/risk", json={"number": "677000000"}, headers={"X-Api-Key": new_key()["key"]})
    assert r.status_code == 200 and r.json()["risk"] == "unknown" and r.json()["reasons"] == []
