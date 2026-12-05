"""Round 2: the mechanisms behind genuine messages called scams and scams cleared, found by the full evaluation with the
language model on. Each test states the mechanism, not the message it was found on."""
import pytest

from checkam import agents, claims
from checkam.trace import Trace


def _intake(text, sender="", model_asks=None, monkeypatch=None):
    """Intake with a model that reports the given demands, as the live one sometimes does."""
    if model_asks is not None:
        monkeypatch.setattr(agents.nvidia, "chat_json", lambda *a, **k: {"language": "en", "asks": model_asks, "promise": False})
    return agents.intake(text, Trace(), sender=sender)


# ---- a demand the model reports counts only when the message has the words that make it ----------------------------

@pytest.mark.parametrize("ask,text", [
    ("pin", "Reset it yourself: dial *126#, press 7, then 3, and set your new PIN instantly"),
    ("pin", "Your verification code is 4821. Do not share this OTP with anyone"),
    ("pin", "Ne partagez jamais ce code avec personne"),
    ("click_link", "ACCES: https://example.org/x LOGIN : abc PASS : def"),
])
def test_footprint_rejects_labels_negations_and_own_pin_setup(ask, text):
    assert not agents.footprint_holds(ask, text)


@pytest.mark.parametrize("ask,text", [
    ("pin", "Please send me your PIN so I can unblock the account"),
    ("pin", "Il m'a demandé mon code secret"),
    ("pin", "It is urgent. Give me the code you received"),
    ("click_link", "Cliquez ici pour confirmer"),
    ("click_link", "Please log in at the link below"),
])
def test_footprint_keeps_real_demands(ask, text):
    assert agents.footprint_holds(ask, text)


def test_model_cannot_add_a_pin_demand_to_a_message_that_only_sets_the_readers_own_pin(monkeypatch):
    f = _intake("Reset your PIN easily: dial *126#, press 7, then 3, and set your new PIN", sender="MOMOCARE", model_asks=["pin"], monkeypatch=monkeypatch)
    assert "pin" not in f["asks"]


def test_model_cannot_turn_a_do_not_share_notice_into_a_pin_demand(monkeypatch):
    f = _intake("Your Skills Academy OTP is: 482913. Do not share this OTP.", sender="MyMTNapp", model_asks=["pin"], monkeypatch=monkeypatch)
    assert "pin" not in f["asks"]


def test_model_cannot_turn_a_credentials_label_into_a_click_demand(monkeypatch):
    f = _intake("Welcome to the video club. ACCES: https://club.example.org/ue1 LOGIN : user1 PASS : pw1 Cost: 200F/day", sender="8710", model_asks=["click_link"], monkeypatch=monkeypatch)
    assert "click_link" not in f["asks"]


# ---- a sender that was blanked out vouches for nothing ---------------------------------------------------------------

def test_redacted_sender_is_no_sender():
    f = _intake("Hello", sender="[REDACTED]")
    assert not (f.get("sender") or "").strip()


def test_a_retold_credit_under_a_redacted_sender_is_not_cleared():
    card = agents.run_check("It just said money was sent to my account in the same way the operator would send it", sender="[REDACTED]", persist=False)
    assert card["verdict"] in ("suspicious", "scam")
    assert any(f["tool"] == "unverified_credit" for f in card["findings"])


# ---- an account of a contact the teller cut off or saw through ------------------------------------------------------

def test_a_contact_the_teller_cut_off_is_reported_as_an_attempt_not_cleared():
    card = agents.run_check("It was somehow convincing but I cut the call", persist=False)
    assert card["verdict"] == "suspicious"
    assert any(f["tool"] == "retold_contact" for f in card["findings"])


def test_broke_off_needs_a_stranger_and_a_first_person_account():
    base = {"text": "I hung up on him", "retold": True, "asks": [], "numbers": [], "links": []}
    assert agents.broke_off(base)
    assert not agents.broke_off({**base, "sender_kind": "contact"})
    assert not agents.broke_off({**base, "retold": False})
    assert not agents.broke_off({**base, "text": "The meeting was moved to Friday"})


# ---- a completed payment with a promotion under it is still a notice of what the reader did -------------------------

RECEIPT = ("Your payment of 1200 XAF to City Water has been completed at 2026-09-29 07:16:06. Your new balance: 300 XAF. Fee was 0 XAF. "
           "Receiver's number [PHONE:671-abcdef]. Transaction Id: [TXN_ID]. Back-to-School is Here! For any transaction from XAF 5,000, stand a chance to win "
           "every day. Dial *126*6# or download the New MoMo App.")


def test_a_payment_completed_notice_is_read_as_a_notice():
    f = _intake(RECEIPT, sender="")
    assert f["notice"]
    assert not f["promise"]


def test_a_completed_payment_with_a_real_prize_claim_is_not_a_notice():
    f = _intake(RECEIPT + " You won a car, claim it now.", sender="")
    assert not f["notice"]


def test_a_completed_payment_receipt_with_official_routes_is_not_called_scam():
    card = agents.run_check(RECEIPT, persist=False)
    assert card["verdict"] not in ("scam", "suspicious"), card


# ---- a notice in an office-holder's voice for a named organisation ------------------------------------------------

def test_office_holder_voice_for_a_named_organisation_is_a_claim():
    assert "official_document" in claims.found("Le directeur général de la Cameroon Civil Aviation Authority (CCAA), chargé de la gestion de l'aviation civile")
    assert "official_document" in claims.found("The Managing Director of Acme Holdings Ltd announces a new programme")


def test_office_holder_voice_needs_a_named_organisation_and_the_start_of_a_line():
    assert "official_document" not in claims.found("Le directeur de l'école a dit que la réunion est demain")
    assert "official_document" not in claims.found("I told my sister that the director of Acme Holdings said hello")


def test_a_header_with_nothing_behind_it_is_not_cleared_as_harmless():
    card = agents.run_check("Le directeur général de la Compagnie Nationale des Eaux de Kribi (CNEK), entreprise publique, chargé de la distribution de l'eau potable dans la région", persist=False)
    assert card["verdict"] == "suspicious", card


# ---- a company introduced by what it is is a named issuer ---------------------------------------------------------

def test_a_company_introduced_by_what_it_is_is_a_named_issuer():
    assert agents.named_issuer("le groupe Zenith Foods vous informe d'une campagne de recrutement").endswith("Zenith Foods")
    assert agents.named_issuer("la société Santa Lucia recrute")
    assert agents.named_issuer("Total Énergie recrute")


def test_a_recruitment_notice_for_a_company_with_no_channel_is_not_left_unquestioned():
    card = agents.run_check("Avis de recrutement. Dans le cadre de la lutte contre le chômage, le groupe Zenith Foods vous informe du lancement d'une campagne de recrutement du personnel prêt à travailler", persist=False)
    assert card["verdict"] == "suspicious"
    assert any(f["tool"] == "unverified_issuer" for f in card["findings"])
