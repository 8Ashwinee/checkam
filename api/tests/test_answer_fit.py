from checkam import advice, agents
from checkam.adapters import linkcheck


def card(text, lang=""):
    return agents.run_check(text, sender="", language=lang, persist=False, echo=False)


def test_a_parcel_held_for_a_fee_has_its_own_advice_not_a_sellers():
    c = card("DHL: votre colis est bloque a Douala. Payez 10000 FCFA de frais de douane au 677889900 pour la livraison.")
    assert c["verdict"] == "scam" and c["scheme"] == "parcel"
    joined = " ".join(c["do_now"] + c["dont"]).lower()
    assert "transporteur" in joined and "lieu public" not in joined


def test_a_message_called_a_scam_never_says_do_not_act_yet():
    for text in ("Hello your MoMo account is blocked, send me your code to unblock", "Votre compte MoMo est bloque, envoyez-moi votre code secret pour le debloquer"):
        c = card(text)
        assert c["verdict"] == "scam"
        assert advice.NOT_YET[0] not in c["do_now"] and advice.NOT_YET[1] not in c["do_now"]


def test_paying_by_momo_does_not_make_a_job_offer_speak_for_mtn():
    text = "Offre d'emploi TotalEnergies: 300000 FCFA/mois. Payez 15000 FCFA de frais de dossier par MoMo au 670000001."
    assert linkcheck.claimed(text) is not None          # the payment channel still matters when a link is checked
    assert linkcheck.claimed(text, strict=True) is None  # but the advice must not send people to MTN's site for a TotalEnergies job
    assert "mtn" not in " ".join(card(text, "fr")["do_now"]).lower()
    assert linkcheck.claimed("MTN Cameroon: your account is blocked", strict=True) is not None


def test_every_kind_of_scam_has_a_name_in_both_languages_and_advice_lines():
    for key, (_, en, fr) in advice.SCHEMES.items():
        assert en and fr and key in advice.LINES and key in advice.SCHEME_GUIDE, key
