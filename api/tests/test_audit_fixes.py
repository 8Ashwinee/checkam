import json

from fastapi.testclient import TestClient

from checkam import config, privacy, security, store
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"


def sign_in(email, role, org):
    store.add_analyst(email, PW, email.split("@")[0], org, role=role)
    security._hits.clear()
    return {"Authorization": "Bearer " + client.post("/auth/login", json={"email": email, "password": PW}).json()["token"]}


def test_an_operator_cannot_ask_for_a_dossier_through_the_run_route():
    h = sign_in("op@audit.example", "operator", "MTN")
    assert client.post("/run", json={"mode": "investigate"}, headers=h).status_code == 403
    assert client.post("/run", json={"mode": "investigate"}).status_code == 401


def test_only_the_desk_reads_full_step_logs_and_the_public_route_does_not_crash():
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    (config.LOG_DIR / "trace-auditrun1.jsonl").write_text(json.dumps({"agent": "Investigator", "step": "sql", "ms": 3, "sql": "SELECT secret FROM t"}) + "\n", encoding="utf-8")
    assert client.get("/traces/auditrun1").status_code == 200
    anon = client.get("/traces/auditrun1").text
    assert "SELECT secret" not in anon
    assert "SELECT secret" not in client.get("/traces/auditrun1", headers=sign_in("op2@audit.example", "operator", "Orange")).text
    assert "SELECT secret" in client.get("/traces/auditrun1", headers=sign_in("desk@audit.example", "analyst", "Desk")).text


def test_a_phone_number_written_with_a_leading_zero_is_masked():
    for written in ("0671172400", "0 671 17 24 00", "+237 6 71 17 24 00", "671172400"):
        assert "671172400" not in privacy.mask(f"call {written} now").replace(" ", "").replace(".", "").replace("-", ""), written
    assert privacy.extract("call 0671172400")["numbers"] == privacy.extract("call 671172400")["numbers"]


def test_a_watch_note_is_masked_and_a_deleted_account_leaves_no_phone_behind():
    h = sign_in("op3@audit.example", "operator", "MTN")
    client.post("/analyst/watchlist", json={"kind": "number", "code": "zzau01", "status": "new", "note": "owner is 671172400"}, headers=h)
    assert "671172400" not in client.get("/analyst/watchlist", headers=h).text
    store.twofa_start("gone@audit.example", "sealed")
    store.add_analyst("gone@audit.example", PW, "g", "MTN", role="operator")
    store.delete_analyst("gone@audit.example")
    assert store.twofa_get("gone@audit.example") is None
