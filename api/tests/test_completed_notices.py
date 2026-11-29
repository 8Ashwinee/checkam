import pytest

from checkam import agents, notices

# confirmations of something the reader already did: they ask for nothing, and a bonus or a "Congratulations" is not a prize
CONFIRMATIONS = [
    "Congratulations, you have just made a payment of 250 FCFA for 250U = 500 Mb/7D. Transaction number: MP261117.1359.C39931. New balance: 150 FCFA. More service at #150#",
    "Felicitations, vous venez d'effectuer un paiement de 500 FCFA pour le forfait 1Go/7j. Numero de transaction: MP261118.0912.A11223. Nouveau solde: 2400 FCFA.",
    "You have purchased 500Mb/7D for 250 FCFA via Orange Money. Your gift of 100MB bonus is valid 24h. Dial #123# to check.",
    "Vous avez achete 500Mo valable 7 jours a 250 FCFA. Un bonus de 100Mo vous est offert. Merci d'avoir choisi Orange.",
    "Cher client, votre souscription au forfait Internet 500Mo/7j (250 FCFA) est confirmee. Pour consulter votre solde composez #123#. Orange Cameroun",
    "Orange Money: transaction reussie. Vous avez recharge 500 FCFA. Frais: 0 FCFA. Solde: 1450 FCFA",
]

# what a prize scam GRANTS, with or without the politeness words around it
PRIZES = [
    "Congratulations! You have won 500000 FCFA in the MTN lucky draw. Send 5000 FCFA to 677000001 to claim your prize.",
    "Felicitations, vous avez gagne un iPhone 15. Cliquez sur http://mtn-promo.xyz pour reclamer votre cadeau.",
    "Congratulations, you have been selected to receive a free bonus. Dial *100# to claim.",
    "Bundle purchase successful. 500Mb/7D 250FCFA. Congratulations! You are eligible for a free 1GB bonus, dial *100# to claim.",
]


@pytest.mark.parametrize("text", CONFIRMATIONS)
def test_a_payment_or_purchase_confirmation_is_read_as_a_notice_and_never_called_a_fake_prize(text):
    assert notices.TransactionNotice.parse(text) is not None
    c = agents.run_check(text, sender="", persist=False, echo=False)
    assert c["verdict"] == "looks_genuine" and c.get("scheme") is None


@pytest.mark.parametrize("text", PRIZES)
def test_what_a_message_grants_decides_not_the_words_around_it(text):
    assert notices.grants_something(text) and notices.TransactionNotice.parse(text) is None
    c = agents.run_check(text, sender="", persist=False, echo=False)
    assert c["verdict"] in ("suspicious", "scam")


def test_a_notice_that_asks_for_anything_is_not_a_notice():
    text = "You have just made a payment of 50000 FCFA by mistake. Please send it back to 677000001, it is for my child's hospital."
    assert notices.TransactionNotice.parse(text) is None
    assert agents.run_check(text, sender="", persist=False, echo=False)["verdict"] in ("suspicious", "scam")


def test_the_notice_object_carries_what_was_read():
    n = notices.TransactionNotice.parse(CONFIRMATIONS[0])
    assert n.kind == "payment" and n.amounts[0] == 250 and n.balance == 150 and n.reference == "MP261117.1359.C39931" and "#150#" in n.codes
    assert "250 FCFA" in n.summary and "balance 150" in n.summary


def test_a_message_from_a_person_is_never_a_notice():
    assert notices.TransactionNotice.parse("I have just paid the rent for my sister, she will call you tomorrow") is None
    assert notices.TransactionNotice.parse("Hello") is None
