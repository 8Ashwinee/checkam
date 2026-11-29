"""Messages that report something the reader already did: a purchase, a recharge, a payment, an activation.

The earlier approach looked for words ("bonus", "congratulations") and mistook a payment confirmation for a prize scam.
This module understands the structure instead. A transaction notice is a message that

  * states that an action by the reader has already happened (past tense, from the reader's side),
  * carries the marks of a system record: an amount in francs, and a reference number or a balance,
  * asks the reader for nothing and grants nothing for free.

A prize scam differs in what it GRANTS: it says the reader won, was selected, or can claim something. Politeness words such as
"Congratulations" do not grant anything by themselves, so they are no evidence either way. The classes below keep these two
ideas apart, and every other part of CheckAm asks them instead of repeating its own word lists."""
import re
from dataclasses import dataclass, field

# what a windfall actually says: the reader wins, is chosen, may claim, is owed something they did not buy
GRANT = re.compile(
    r"(?i)\byou (?:have |'ve )?(?:just )?(?:won|been (?:selected|chosen|picked|awarded)|are (?:selected|chosen|eligible|entitled|the winner)|qualify)\b"
    r"|\b(?:winner|jackpot|lottery|loterie|lucky draw|tirage au sort)\b|\bprize\b|\bprix\b|\bclaim (?:your|the|it|now)\b|\bto claim\b"
    r"|\bvous avez (?:gagn|[ée]t[ée] (?:s[ée]lectionn|choisi|tir[ée]))\w*|\bgagnant\b|\br[ée]clam\w*|\bavez droit\b|\b[ée]ligible\b|\bentitled\b"
    r"|\bcongratulations\b[^.!?\n]{0,80}\b(?:won|winner|selected|chosen|awarded|award|prize|reward|lucky|lottery|receive|eligible|entitled|free gift)\b"
    r"|\bf[ée]licitations\b[^.!?\n]{0,80}\b(?:gagn\w*|gagnant|s[ée]lectionn\w*|prix|cadeau|r[ée]compense|chanceux|loterie|recevoir|[ée]ligible)\b")

# the reader's own completed action
_ACTION = {
    "purchase": r"you (?:have |'ve )?(?:just |successfully )?(?:bought|purchased|subscribed|renewed|topped up)|vous avez (?:bien )?(?:achet|souscrit|renouvel)\w*|"
                r"(?:purchase|subscription|achat|souscription)\s+(?:was |is )?(?:successful|completed|confirm\w*|r[ée]ussie?|effectu[ée]e?)|bundle (?:purchase )?(?:successful|activated)",
    "payment": r"you (?:have |'ve )?(?:just )?(?:successfully )?(?:made|completed|done) (?:a |an )?(?:payment|purchase|transfer|transaction|recharge)|you (?:have |'ve )?(?:just )?paid\b|"
               r"vous venez d'effectuer (?:un|une)\b|vous avez (?:bien )?(?:effectu[ée]|pay[ée])\w*|payment (?:was |is )?(?:successful|completed|confirmed)|paiement (?:r[ée]ussi|confirm[ée]|effectu[ée])",
    "recharge": r"you (?:have |'ve )?(?:just )?(?:successfully )?(?:recharged|credited|topped)|vous avez (?:bien )?recharg\w*|recharge (?:was |is )?(?:successful|completed)|recharge (?:r[ée]ussie|effectu[ée]e)",
    "activation": r"(?:has|have) been (?:activated|renewed|confirmed|processed)|\bactivated\b|\bactiv[ée]e?\b|a (?:bien )?[ée]t[ée] (?:activ|renouvel|confirm|trait)\w*|votre (?:forfait|souscription)\b[^.]{0,60}(?:activ|confirm)\w*",
    "transfer": r"you (?:have |'ve )?(?:just )?(?:successfully )?(?:sent|transferred)\b|vous avez (?:bien )?(?:envoy|transf[ée]r)\w*|transfer (?:was |is )?(?:successful|completed)|transfert (?:r[ée]ussi|effectu[ée])",
}
_ACTIONS = {k: re.compile("(?i)" + v) for k, v in _ACTION.items()}

_AMOUNT = re.compile(r"(?i)(\d[\d .,]*)\s*(?:fcfa|f\s?cfa|xaf|francs?|frs?\b|\bf\b)")
_BALANCE = re.compile(r"(?i)\b(?:new balance|nouveau solde|solde(?: actuel| disponible| apr[èe]s)?|balance)\s*:?\s*(\d[\d .,]*)")
_REFERENCE = re.compile(r"(?i)\b(?:transaction|trans\.?|txn|ref(?:erence)?|r[ée]f[ée]rence|id|n°|num[ée]ro)\s*(?:number|no\.?|id|de transaction)?\s*[:#]?\s*([A-Z0-9][A-Z0-9._/-]{5,})")
_USSD = re.compile(r"[*#]\d{2,4}(?:[*#][\w*#]*)?#?")
# an ask changes everything: a notice that wants something is not a notice
_ASKS = re.compile(r"(?i)\b(?:send|return|refund|give|share|read|forward|call|click|open|reply|confirm|renvoy|rembours|donne|envoy|appel|cliqu|ouvr|r[ée]pond)\w*\b[^.]{0,40}\b(?:back|code|pin|otp|link|lien|money|argent|number|num[ée]ro|me|moi)\b")


def _digits(raw: str) -> int | None:
    cleaned = re.sub(r"[^\d]", "", raw)
    return int(cleaned) if cleaned else None


@dataclass(frozen=True)
class TransactionNotice:
    """A confirmation of something the reader already did, read from its structure."""
    kind: str
    amounts: tuple[int, ...] = ()
    balance: int | None = None
    reference: str | None = None
    codes: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def parse(cls, text: str) -> "TransactionNotice | None":
        """The notice the text is, or None when it is anything else (a request, a prize, a story, a message from a person)."""
        if not text or GRANT.search(text) or _ASKS.search(text):
            return None
        kind = next((k for k, rx in _ACTIONS.items() if rx.search(text)), None)
        if kind is None:
            return None
        amounts = tuple(a for a in (_digits(m.group(1)) for m in _AMOUNT.finditer(text)) if a)
        balance_match = _BALANCE.search(text)
        balance = _digits(balance_match.group(1)) if balance_match else None
        ref = _REFERENCE.search(text)
        reference = ref.group(1).rstrip(".,;:") if ref and re.search(r"\d", ref.group(1)) else None
        # the marks of a system record: an amount, plus a reference or a balance (a bundle notice may carry only the amount and the size)
        if not amounts and balance is None:
            return None
        if not (reference or balance is not None or re.search(r"(?i)\b\d+\s*(?:mo|mb|go|gb|gigas?|min(?:utes?)?|sms)\b|/\s*\d+\s*[jd]\b", text)):
            return None
        return cls(kind=kind, amounts=amounts, balance=balance, reference=reference, codes=tuple(_USSD.findall(text)))

    @property
    def summary(self) -> str:
        bits = [self.kind]
        if self.amounts:
            bits.append(f"{self.amounts[0]} FCFA")
        if self.balance is not None:
            bits.append(f"balance {self.balance}")
        if self.reference:
            bits.append(f"ref {self.reference}")
        return ", ".join(bits)


def grants_something(text: str) -> bool:
    """The message gives the reader a prize, a gift or a right they did not buy."""
    return bool(GRANT.search(text))
