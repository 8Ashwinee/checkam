import pytest

from checkam import agents

RECEIPTS = [
    "You have received 5,000 FCFA from JEAN PAUL. Your new balance is 12,300 FCFA. Transaction ID 8837263.",
    "Vous avez recu 5000 FCFA de MARIE. Nouveau solde 12300 FCFA. ID de transaction 8837263.",
]


@pytest.mark.parametrize("text", RECEIPTS)
def test_an_everyday_money_receipt_is_never_called_a_scam_or_a_fake(text):
    card = agents.run_check(text, persist=False)
    assert card["verdict"] != "scam", card
    assert "fake" not in str(card.get("headline", "")).lower() and "fausse" not in str(card.get("headline", "")).lower()
