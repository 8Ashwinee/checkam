import pytest

from checkam import agents

# confirmations of something the reader already did: nothing in them asks for anything, and a bonus that comes with the bundle is not a prize
CONFIRMATIONS = [
    "You have purchased 500Mb/7D for 250 FCFA via Orange Money. Your gift of 100MB bonus is valid 24h. Dial #123# to check.",
    "Vous avez achete 500Mo valable 7 jours a 250 FCFA. Un bonus de 100Mo vous est offert. Merci d'avoir choisi Orange.",
    "Cher client, votre souscription au forfait Internet 500Mo/7j (250 FCFA) est confirmee. Pour consulter votre solde composez #123#. Orange Cameroun",
    "Orange Money: transaction reussie. Vous avez recharge 500 FCFA. Frais: 0 FCFA. Solde: 1450 FCFA",
]


@pytest.mark.parametrize("text", CONFIRMATIONS)
def test_a_purchase_confirmation_is_never_called_a_fake_prize(text):
    c = agents.run_check(text, sender="", persist=False, echo=False)
    assert c["verdict"] == "looks_genuine" and c.get("scheme") is None


def test_winning_words_still_make_a_promise_even_after_a_purchase():
    text = "Bundle purchase successful. 500Mb/7D 250FCFA. Congratulations! You are eligible for a free 1GB bonus, dial *100# to claim."
    assert agents.completed_purchase(text) is False
    c = agents.run_check(text, sender="", persist=False, echo=False)
    assert c["verdict"] in ("suspicious", "scam")


def test_a_message_that_asks_for_money_is_not_a_confirmation():
    text = "You have purchased 500Mb by mistake. Please send 5000 FCFA back to 677000001 now."
    c = agents.run_check(text, sender="", persist=False, echo=False)
    assert c["verdict"] in ("suspicious", "scam")
