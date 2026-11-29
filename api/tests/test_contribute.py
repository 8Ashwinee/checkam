from fastapi.testclient import TestClient

from checkam import store
from checkam.app import app

client = TestClient(app)


def saved(check_id="C-c0ffee01"):
    store.save_check({"id": check_id, "created": store.now(), "masked_text": "send back to [PHONE]", "verdict": "scam", "confidence": 0.9, "language": "en", "numbers": [], "links": [],
                      "scam_types": [], "campaign_id": None, "run_id": "r", "channel": "text", "operator": "other", "amount_fcfa": None, "scheme": "reversal"})
    return check_id


def test_nothing_is_kept_without_the_persons_yes():
    cid = saved()
    assert client.post(f"/checks/{cid}/contribute", json={"agree": False, "label": "scam"}).status_code == 400
    assert not any(c["check_id"] == cid for c in store.contributions())


def test_an_agreed_check_is_kept_with_what_the_person_says_it_was():
    cid = saved("C-c0ffee02")
    assert client.post(f"/checks/{cid}/contribute", json={"agree": True, "label": "genuine"}).json() == {"ok": True}
    row = next(c for c in store.contributions() if c["check_id"] == cid)
    assert row["label"] == "genuine" and row["verdict"] == "scam" and "PHONE" in row["masked_text"]


def test_bad_ids_labels_and_unknown_checks_are_refused_and_the_list_is_for_analysts():
    assert client.post("/checks/not-an-id/contribute", json={"agree": True, "label": "scam"}).status_code == 400
    assert client.post("/checks/C-c0ffee03/contribute", json={"agree": True, "label": "maybe"}).status_code == 400
    assert client.post("/checks/C-00000000/contribute", json={"agree": True, "label": "scam"}).status_code == 404
    assert client.get("/analyst/contributions").status_code == 401
