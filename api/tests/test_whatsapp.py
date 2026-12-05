import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from checkam import security, whatsapp
from checkam.app import app

client = TestClient(app)
SECRET = "app-secret-for-tests"
PID = "106540352242922"


class FakeCloud:
    """Stands in for Meta: records what would be sent, serves a fixed image."""

    def __init__(self):
        self.sent, self.media_asked = [], []

    def send(self, phone_number_id, to, text):
        self.sent.append((phone_number_id, to, text))
        return f"wamid.OUT{len(self.sent)}"

    def media(self, media_id):
        self.media_asked.append(media_id)
        return "aGVsbG8=", "image/jpeg"


def payload(*messages, statuses=None):
    """The shape in Meta's WhatsApp Cloud API webhook documentation."""
    value = {"messaging_product": "whatsapp", "metadata": {"display_phone_number": "15550783881", "phone_number_id": PID},
             "contacts": [{"profile": {"name": "Test"}, "wa_id": "237671000001"}]}
    if messages:
        value["messages"] = list(messages)
    if statuses:
        value["statuses"] = statuses
    return {"object": "whatsapp_business_account", "entry": [{"id": "102290129340398", "changes": [{"value": value, "field": "messages"}]}]}


def text_msg(body, mid="wamid.A1", **extra):
    return {"from": "237671000001", "id": mid, "timestamp": "1700000000", "type": "text", "text": {"body": body}, **extra}


def image_msg(media_id="MEDIA1", caption="", mid="wamid.I1"):
    return {"from": "237671000001", "id": mid, "timestamp": "1700000000", "type": "image", "image": {"caption": caption, "mime_type": "image/jpeg", "sha256": "x", "id": media_id}}


@pytest.fixture
def wa(monkeypatch):
    monkeypatch.setenv("WHATSAPP_TOKEN", "tok")
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "verify-me")
    monkeypatch.setenv("WHATSAPP_APP_SECRET", SECRET)
    fake = FakeCloud()
    monkeypatch.setattr(whatsapp, "client", fake)
    monkeypatch.setattr(whatsapp.threading, "Thread", lambda target, args, daemon: type("T", (), {"start": lambda self: target(*args)})())
    whatsapp._seen.clear()
    whatsapp._threads.clear()
    security._hits.clear()
    return fake


def sign(raw: bytes, secret=SECRET) -> dict:
    return {"X-Hub-Signature-256": "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest(), "Content-Type": "application/json"}


def post(body: dict, headers=None):
    raw = json.dumps(body).encode()
    return client.post("/whatsapp/webhook", content=raw, headers=sign(raw) if headers is None else headers)


def test_the_channel_is_off_without_its_settings_and_health_says_so(monkeypatch):
    for k in ("WHATSAPP_TOKEN", "WHATSAPP_VERIFY_TOKEN", "WHATSAPP_APP_SECRET"):
        monkeypatch.delenv(k, raising=False)
    assert not whatsapp.enabled() and client.get("/health/channels").json()["whatsapp"] == "off"
    assert client.get("/whatsapp/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "", "hub.challenge": "1"}).status_code == 403
    assert client.post("/whatsapp/webhook", json=payload(text_msg("hi"))).status_code == 404
    monkeypatch.setenv("WHATSAPP_TOKEN", "t")
    assert not whatsapp.enabled()  # all three are needed
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "v")
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "s")
    assert whatsapp.enabled() and client.get("/health/channels").json()["whatsapp"] == "on"
    assert client.get("/health").json() == {"ok": True}


def test_meta_verification_handshake_echoes_the_challenge_only_for_our_token(wa):
    ok = client.get("/whatsapp/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "verify-me", "hub.challenge": "1158201444"})
    assert ok.status_code == 200 and ok.text == "1158201444"
    assert client.get("/whatsapp/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "wrong", "hub.challenge": "1"}).status_code == 403
    assert client.get("/whatsapp/webhook", params={"hub.mode": "unsubscribe", "hub.verify_token": "verify-me", "hub.challenge": "1"}).status_code == 403


def test_a_bad_or_missing_signature_is_rejected_and_nothing_is_processed(wa, monkeypatch):
    ran = []
    monkeypatch.setattr(whatsapp, "handle", lambda p: ran.append(p))
    raw = json.dumps(payload(text_msg("Send 5000 to 677000000 now"))).encode()
    assert client.post("/whatsapp/webhook", content=raw, headers={"Content-Type": "application/json"}).status_code == 403
    assert client.post("/whatsapp/webhook", content=raw, headers=sign(raw, "another-secret")).status_code == 403
    assert client.post("/whatsapp/webhook", content=raw + b" ", headers=sign(raw)).status_code == 403  # body changed after signing
    assert ran == []
    assert client.post("/whatsapp/webhook", content=raw, headers=sign(raw)).status_code == 200 and len(ran) == 1


def test_a_text_message_is_checked_and_answered_in_french_with_the_card(wa, monkeypatch):
    seen = {}
    card = {"verdict": "scam", "language": "fr", "evidence_level": "strong", "headline": "Arnaque *connue*", "explain": "Ne payez rien.",
            "why": [{"text": "Le numéro est signalé 4 fois"}], "do_now": ["Ne payez pas"], "dont": ["Ne donnez pas votre code"],
            "receipt": {"url": "https://checkam.me/v/C-1a2b3c4d"}, "check_id": "C-1a2b3c4d"}
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda text, **k: seen.update(text=text, **k) or card)
    r = post(payload(text_msg("Bonjour vous avez gagné 500000 FCFA envoyez 5000 au 677000000 pour recevoir votre prix")))
    assert r.status_code == 200
    assert seen["text"].startswith("Bonjour vous avez gagné") and seen["images"] == []
    assert wa.sent[0][2] == "🔎 Vérification…"
    answer = wa.sent[-1][2]
    assert answer.startswith("*🔴 ARNAQUE*") and "*Arnaque connue*" in answer and "Pourquoi" in answer and "Réponse signée: https://checkam.me/v/C-1a2b3c4d" in answer
    assert len(answer) < 1500 and all(pid == PID and to == "237671000001" for pid, to, _ in wa.sent)


def test_an_image_is_downloaded_through_the_media_api_and_checked(wa, monkeypatch):
    seen = {}
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda text, **k: seen.update(text=text, **k) or {"verdict": "looks_genuine", "language": "en", "evidence_level": "positive", "headline": "Looks real"})
    assert post(payload(image_msg("MEDIA77", caption="is this real?"))).status_code == 200
    assert wa.media_asked == ["MEDIA77"] and seen["images"] == [("aGVsbG8=", "image/jpeg")] and seen["text"] == "is this real?"
    assert wa.sent[-1][2].startswith("*🟢 LOOKS GENUINE*")


def test_status_callbacks_and_reactions_are_ignored(wa, monkeypatch):
    ran = []
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda *a, **k: ran.append(1) or {})
    statuses = [{"id": "wamid.S1", "status": "delivered", "timestamp": "1700000001", "recipient_id": "237671000001"}]
    assert post(payload(statuses=statuses)).status_code == 200
    reaction = {"from": "237671000001", "id": "wamid.R1", "type": "reaction", "reaction": {"message_id": "wamid.X", "emoji": "👍"}}
    assert post(payload(reaction)).status_code == 200
    assert wa.sent == [] and ran == []
    assert post({"object": "page", "entry": []}).status_code == 200 and wa.sent == []


def test_the_same_message_id_is_answered_once(wa, monkeypatch):
    ran = []
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda text, **k: ran.append(text) or {"verdict": "cant_tell", "language": "en", "headline": "x"})
    body = payload(text_msg("Send 5000 to 677000000 now", mid="wamid.DUP"))
    post(body)
    post(body)  # Meta delivers again when it hears nothing in time
    assert len(ran) == 1


def test_checks_are_rate_limited_like_telegram_and_voice_notes_are_explained(wa, monkeypatch):
    ran = []
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda text, **k: ran.append(text) or {"verdict": "cant_tell", "language": "en", "headline": "x"})
    for i in range(12):
        post(payload(text_msg("Send 5000 to 677000000 now", mid=f"wamid.RL{i}")))
    assert len(ran) == 8 and "Too many checks" in wa.sent[-1][2]
    voice = {"from": "237671000002", "id": "wamid.V1", "type": "audio", "audio": {"id": "AUD", "mime_type": "audio/ogg"}}
    post(payload(voice))
    assert "voice notes" in wa.sent[-1][2]


def test_start_and_privacy_need_no_check_and_the_number_is_never_kept(wa, monkeypatch):
    ran = []
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda *a, **k: ran.append(1) or {})
    post(payload(text_msg("start", mid="wamid.S")))
    assert "Forward me" in wa.sent[-1][2] and "*CheckAm*" in wa.sent[-1][2]
    post(payload(text_msg("confidentialité", mid="wamid.P")))
    assert "Votre vie privée" in wa.sent[-1][2] and ran == []
    # what the channel keeps in memory is hashed: the number appears in no key
    held = " ".join(str(k) for k in list(whatsapp._threads) + list(whatsapp._seen) + [k for k in security._hits])
    assert "237671000001" not in held and "671000001" not in held
    assert whatsapp.who("237671000001") != "237671000001" and len(whatsapp.who("237671000001")) == 20


def test_a_reply_to_our_questions_goes_back_to_the_agents_with_the_message(wa, monkeypatch):
    seen = []
    card = {"verdict": "cant_tell", "language": "en", "headline": "Need more", "questions": ["Did anyone ask you for money?"], "ask_sender": False, "evidence_level": "none"}
    monkeypatch.setattr(whatsapp.agents, "run_check", lambda text, **k: seen.append(text) or card)
    post(payload(text_msg("You have received 30 000 FCFA, transaction 123 from a stranger please confirm", mid="wamid.F1")))
    assert "Did anyone ask you" in wa.sent[-1][2]
    question_id = f"wamid.OUT{len(wa.sent)}"
    post(payload(text_msg("Then a man called asking me to send it back to him", mid="wamid.F2", context={"from": "15550783881", "id": question_id})))
    assert len(seen) == 2 and seen[1].startswith("You have received") and "send it back" in seen[1]


def test_a_failure_inside_the_channel_is_logged_and_never_raised(monkeypatch, capsys):
    monkeypatch.setattr(whatsapp, "_handle", lambda p: 1 / 0)
    whatsapp.handle({"object": "whatsapp_business_account"})
    assert "ZeroDivisionError" in capsys.readouterr().err


def test_the_cloud_client_calls_meta_with_the_token(monkeypatch):
    monkeypatch.setenv("WHATSAPP_TOKEN", "tok-123")
    calls = []

    class R:
        status_code = 200
        content = b"png-bytes"

        def __init__(self, data):
            self.data = data

        def json(self):
            return self.data

    class Http:
        def post(self, url, headers=None, json=None):
            calls.append(("post", url, headers, json))
            return R({"messages": [{"id": "wamid.OK"}]})

        def get(self, url, headers=None):
            calls.append(("get", url, headers))
            return R({"url": "https://lookaside.example/x", "mime_type": "image/png", "file_size": 9})

    c = whatsapp.Cloud()
    c._http = Http()
    assert c.send("PID", "237600000000", "hello") == "wamid.OK"
    assert calls[0][1].endswith("/PID/messages") and calls[0][2]["Authorization"] == "Bearer tok-123"
    assert calls[0][3] == {"messaging_product": "whatsapp", "to": "237600000000", "type": "text", "text": {"body": "hello", "preview_url": False}}
    assert c.media("MID") == ("cG5nLWJ5dGVz", "image/png") and calls[1][1].endswith("/MID") and calls[2][1] == "https://lookaside.example/x"
