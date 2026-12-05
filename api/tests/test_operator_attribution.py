import json

from checkam import agents


def run(text, sender, lang="fr"):
    return agents.run_check(text, sender=sender, language=lang, persist=False, echo=False)


def names(card):
    return " ".join(str(f.get("claim", "")) for f in card.get("findings", []) if isinstance(f, dict)) + " " + json.dumps(card, ensure_ascii=False)


def test_a_message_sent_as_mtn_is_never_called_a_real_orange_message():
    text = "NEVER RUN OUT AGAIN! With Prolongation, borrow Call, Internet bundles or Airtime whenever you need them. Tape *121#."
    card = run(text, "MTN")
    blob = names(card).lower()
    assert "vrai message de orange" not in blob and "real orange message" not in blob and "message orange" not in blob


def test_declared_operator_comes_from_the_sender_first_then_the_text():
    case = agents.Case.__new__(agents.Case)
    case.facts = {"sender": "MTN", "text": "Orange Money promo"}
    assert agents.declared_operators(case) == {"mtn"}
    case.facts = {"sender": "", "text": "Your Orange Money balance"}
    assert agents.declared_operators(case) == {"orange"}
    case.facts = {"sender": "", "text": "Send it from MTN MoMo to my Orange Money"}
    assert agents.declared_operators(case) == set()
