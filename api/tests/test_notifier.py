from checkam import notifier, store


class Capture(notifier.Channel):
    name = "capture"

    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    def enabled(self):
        return True

    def send(self, audience, emails, subject, plain, page):
        if self.fail:
            raise RuntimeError("down")
        self.sent.append((audience, emails, subject, plain, page))


def test_the_right_people_get_the_email(monkeypatch):
    store.add_analyst("op@mail.example", "a long enough passphrase", "Op", "MTN", role="operator")
    store.add_analyst("og@mail.example", "a long enough passphrase", "Og", "Orange", role="operator")
    store.add_analyst("dk@mail.example", "a long enough passphrase", "Dk", "CheckAm", role="analyst")
    assert "op@mail.example" in notifier.recipients("operator:mtn") and "og@mail.example" not in notifier.recipients("operator:mtn")
    assert "dk@mail.example" in notifier.recipients("desk") and "op@mail.example" not in notifier.recipients("desk")


def test_the_email_is_branded_escaped_and_has_a_plain_text_version(monkeypatch):
    plain, page = notifier.render("MTN <b>published</b> an alert", "A-1")
    assert "CheckAm" in page and "#f5a524" in page and "&lt;b&gt;" in page and "<b>published" not in page
    assert "Sign in" in plain and "/analyst" in plain and "password" in plain


def test_a_failing_channel_never_stops_the_others_or_the_caller(monkeypatch):
    bad, good = Capture(fail=True), Capture()
    monkeypatch.setattr(notifier, "CHANNELS", [bad, good])
    notifier.dispatch("desk", "hello", "A-2", wait=True)
    assert len(good.sent) == 1 and good.sent[0][0] == "desk" and good.sent[0][2].startswith("CheckAm: ")


def test_with_no_channel_set_up_nothing_is_sent(monkeypatch):
    monkeypatch.setattr(notifier, "CHANNELS", [notifier.Smtp(), notifier.HuaweiSmn()])
    for k in ("CHECKAM_SMTP_HOST", "HUAWEI_SMN_TOPICS"):
        monkeypatch.delenv(k, raising=False)
    notifier.dispatch("desk", "hello", wait=True)   # must simply return


def test_huawei_smn_publishes_to_the_audiences_topic(monkeypatch):
    for k, v in {"HUAWEI_SMN_PROJECT_ID": "p1", "HUAWEI_SMN_REGION": "af-south-1", "HUAWEI_SMN_USER": "u", "HUAWEI_SMN_PASSWORD": "x", "HUAWEI_SMN_DOMAIN": "d",
                 "HUAWEI_SMN_TOPICS": '{"desk": "urn:smn:af-south-1:p1:desk", "operator:mtn": "urn:smn:af-south-1:p1:mtn"}'}.items():
        monkeypatch.setenv(k, v)
    calls = []
    smn = notifier.HuaweiSmn()
    monkeypatch.setattr(smn, "token", lambda: "tok")
    monkeypatch.setattr(smn, "_call", lambda url, body, token="": calls.append((url, body, token)) or (200, {}, ""))
    assert smn.enabled()
    smn.send("operator:mtn", [], "CheckAm: x", "plain text", "<p>html</p>")
    assert calls[0][0].endswith("/v2/p1/notifications/topics/urn:smn:af-south-1:p1:mtn/publish") and calls[0][1]["message"] == "plain text" and calls[0][2] == "tok"
