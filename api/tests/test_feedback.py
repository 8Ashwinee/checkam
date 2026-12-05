import base64

from fastapi.testclient import TestClient

from checkam import security, store
from checkam.app import app

client = TestClient(app)
PW = "a long enough passphrase"
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 40


def sign_in(email, role, org):
    store.add_analyst(email, PW, email.split("@")[0], org, role=role)
    security._hits.clear()
    if role == "admin":  # an administrator signs in with a code as well (test_totp.py); the session is issued directly here
        return {"Authorization": "Bearer " + store.make_token(email)}
    r = client.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_anyone_can_send_feedback_and_only_an_administrator_can_read_it():
    security._hits.clear()
    r = client.post("/feedback", json={"kind": "bug", "message": "The button is cut off. Call me on 677123456", "contact": "me@x.cm", "page": "/", "device": "Android 360x740",
                                       "image_b64": base64.b64encode(PNG).decode()})
    assert r.status_code == 200, r.text
    fid = r.json()["id"]
    desk = sign_in("fb-desk@x.example", "admin", "CheckAm")
    an = sign_in("fb-analyst@x.example", "analyst", "CheckAm")
    assert client.get("/analyst/feedback", headers=an).status_code == 403   # the product team only
    items = client.get("/analyst/feedback", headers=desk).json()["items"]
    row = next(i for i in items if i["id"] == fid)
    assert row["has_image"] and "677123456" not in row["message"]       # the number in the text is masked
    img = client.get(f"/analyst/feedback/{fid}/image", headers=desk)
    assert img.status_code == 200 and img.headers["content-type"] == "image/png"
    op = sign_in("fb-op@x.example", "operator", "MTN")
    assert client.get("/analyst/feedback", headers=op).status_code == 403
    assert client.get(f"/analyst/feedback/{fid}/image", headers=op).status_code == 403
    assert client.post(f"/analyst/feedback/{fid}/done", headers=desk).status_code == 200
    assert fid not in {i["id"] for i in client.get("/analyst/feedback", headers=desk).json()["items"]}
    assert client.get(f"/analyst/feedback/{fid}/image", headers=desk).status_code == 404     # a handled note keeps no screenshot


def test_feedback_rejects_a_screenshot_that_is_not_an_image_or_too_big():
    security._hits.clear()
    bad = client.post("/feedback", json={"message": "hello there", "image_b64": base64.b64encode(b"<script>alert(1)</script>").decode()})
    assert bad.status_code == 400
    big = client.post("/feedback", json={"message": "hello there", "image_b64": base64.b64encode(PNG + b"0" * 1_600_000).decode()})
    assert big.status_code in (400, 422)
    assert client.post("/feedback", json={"message": "hi"}).status_code == 422


def test_the_contact_must_be_an_email_or_empty_and_is_dropped_once_handled():
    security._hits.clear()
    assert client.post("/feedback", json={"message": "hello there", "contact": "call 677123456"}).status_code == 422
    ok = client.post("/feedback", json={"message": "hello there friend", "contact": "reply@x.cm"})
    assert ok.status_code == 200
    fid = ok.json()["id"]
    adm = sign_in("fb-adm2@x.example", "admin", "CheckAm")
    row = next(i for i in client.get("/analyst/feedback", headers=adm).json()["items"] if i["id"] == fid)
    assert row["contact"] == "reply@x.cm"
    client.post(f"/analyst/feedback/{fid}/done", headers=adm)
    done = client.get("/analyst/feedback?status=done", headers=adm).json()["items"]
    assert next(i for i in done if i["id"] == fid)["contact"] == ""


def test_feedback_bell_reaches_administrators_not_the_analysts():
    security._hits.clear()
    client.post("/feedback", json={"message": "bell check please"})
    adm = sign_in("fb-adm3@x.example", "admin", "CheckAm")
    an = sign_in("fb-an3@x.example", "analyst", "CheckAm")
    assert any("bell check" in n["text"] for n in client.get("/analyst/notifications", headers=adm).json()["items"])
    assert not any("bell check" in n["text"] for n in client.get("/analyst/notifications", headers=an).json()["items"])
