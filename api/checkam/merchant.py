"""Merchant and fintech risk API.

A shop, a wallet or a bank sends what a customer showed them (a message, a number, a link, an amount) and gets back one of
low, medium, high or unknown, with the reasons, the ids of the evidence behind them and a signature. The decision is the one the
app and the bots make: the same agents, the same number and link history, the same verdict gate. "high" is only ever the
word "scam", and the gate gives that word only to a message with hard evidence (what it does or what our records show, never how
it looks), so a merchant cannot be told "high" on a feeling.

Keys belong to the "api_client" role in access.py. Only the administrator creates and revokes them. A key is shown once and kept as
a hash. Nothing about the customer is stored: the check runs without saving, so no message, number or link is written, and a
merchant cannot add a customer's number to the history by asking about it."""
import base64
import hashlib
import json
import secrets
import threading

from pydantic import BaseModel, Field

from . import agents, ledger, security, store
from .access import Account, Perm

DEFAULT_PER_MINUTE = 60
CHANNELS = ("sms", "whatsapp", "call", "web", "ussd", "email", "other")
SIGNED = ("risk", "verdict", "reasons", "evidence_ids", "issued_at")
RISK_OF = {"scam": "high", "suspicious": "medium", "looks_genuine": "low"}
_lock = threading.Lock()

TABLE = """CREATE TABLE IF NOT EXISTS api_clients (
  id TEXT PRIMARY KEY, name TEXT, key_hash TEXT, prefix TEXT, created TEXT, created_by TEXT,
  revoked_at TEXT, uses INTEGER DEFAULT 0, last_used TEXT, per_minute INTEGER DEFAULT 60)"""


class RiskIn(BaseModel):
    message: str = Field("", max_length=4000)
    number: str = Field("", max_length=40)
    link: str = Field("", max_length=300)
    amount_fcfa: int | None = Field(None, ge=0, le=50_000_000)
    channel: str = Field("", max_length=20, pattern=r"^[a-z]*$")


# ---------------------------------------------------------------------------------------------------------------- keys
def _db():
    c = store.conn()
    c.execute(TABLE)  # cheap and idempotent, so a reopened database never lacks the table
    return c


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create(name: str, created_by: str, per_minute: int = DEFAULT_PER_MINUTE) -> dict:
    """A new key. The key itself is in the answer once and is never kept: only its hash is."""
    key = "ck_" + secrets.token_urlsafe(30)
    cid = "K-" + secrets.token_hex(5)
    with _lock:
        c = _db()
        c.execute("INSERT INTO api_clients (id, name, key_hash, prefix, created, created_by, uses, per_minute) VALUES (?,?,?,?,?,?,0,?)",
                  (cid, name.strip(), _hash(key), key[:7], store.now(), created_by.lower(), int(per_minute)))
        c.commit()
    return {"id": cid, "name": name.strip(), "key": key, "per_minute": int(per_minute)}


def clients() -> list[dict]:
    rows = _db().execute("SELECT id, name, prefix, created, created_by, revoked_at, uses, last_used, per_minute FROM api_clients ORDER BY created DESC").fetchall()
    return [dict(r) for r in rows]


def revoke(cid: str) -> bool:
    with _lock:
        c = _db()
        row = c.execute("SELECT revoked_at FROM api_clients WHERE id=?", (cid,)).fetchone()
        if not row:
            return False
        if not row["revoked_at"]:
            c.execute("UPDATE api_clients SET revoked_at=? WHERE id=?", (store.now(), cid))
            c.commit()
    return True


def authenticate(key: str) -> tuple[Account, dict] | None:
    """The account a key stands for (role api_client) and its record, or None for an unknown or revoked key."""
    if not key or len(key) > 120:
        return None
    row = _db().execute("SELECT id, name, revoked_at, per_minute FROM api_clients WHERE key_hash=?", (_hash(key),)).fetchone()
    if not row or row["revoked_at"]:
        return None
    return Account(f"key:{row['id']}", "api_client", row["name"] or ""), dict(row)


def _count(cid: str) -> None:
    with _lock:
        c = _db()
        c.execute("UPDATE api_clients SET uses = COALESCE(uses, 0) + 1, last_used=? WHERE id=?", (store.now(), cid))
        c.commit()


def allowed(client: dict) -> tuple[bool, int]:
    """One key, its own allowance: per minute as set for the key, and a daily ceiling of 100 times that."""
    rpm = max(1, int(client.get("per_minute") or DEFAULT_PER_MINUTE))
    group = f"risk:{rpm}"
    security.LIMITS.setdefault(group, [(rpm, 60), (rpm * 100, 86400)])
    return security.allowed(f"key:{client['id']}", group)


# ------------------------------------------------------------------------------------------------------------- the check
def compose(body: RiskIn) -> str:
    """What the pipeline reads: the message, then the number, the link and the amount the merchant gave, in plain lines."""
    lines = [body.message.strip()] if body.message.strip() else []
    if body.number.strip():
        lines.append(f"Number: {body.number.strip()}")
    if body.link.strip():
        lines.append(f"Link: {body.link.strip()}")
    if body.amount_fcfa:
        lines.append(f"Amount: {body.amount_fcfa} FCFA")
    return "\n".join(lines)


def _evidence_ids(card: dict) -> list[str]:
    out: list[str] = []
    for w in card.get("why", []):
        for e in w.get("evidence", []):
            if isinstance(e, dict) and e.get("table") and e.get("id") is not None:
                ident = f"{e['table']}:{e['id']}"
                if ident not in out:
                    out.append(ident)
    return out[:12]


def risk_of(card: dict) -> str:
    """The merchant's word for the verdict. "high" needs the verdict "scam" and strong evidence, which is what the gate demands."""
    v = card.get("verdict")
    if v == "scam" and card.get("evidence_level") == "strong":
        return "high"
    if v in ("scam", "suspicious"):
        return "medium"
    if v == "looks_genuine":
        return "low"
    return "unknown"


def sign(body: dict) -> dict:
    """Ed25519 over the SHA-256 of the canonical JSON of the signed fields: the key family of the alerts and the receipts."""
    fields = {k: body.get(k) for k in SIGNED}
    digest = hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    sig = base64.b64encode(ledger._load().sign(digest.encode())).decode()
    return {"hash": digest, "signature": sig, "public_key": ledger.public_key_b64()}


def assess(body: RiskIn) -> dict:
    text = compose(body)
    card = agents.run_check(text, echo=False, persist=False)  # nothing is saved: no message, number or link of the merchant's customer
    if "verdict" not in card:
        card = {"verdict": "cant_tell", "why": []}
    reasons = [w["text"] for w in card.get("why", [])[:5]]
    out = {"risk": risk_of(card), "verdict": card["verdict"], "reasons": reasons, "evidence_ids": _evidence_ids(card), "issued_at": store.now()}
    return {**out, "signed": True, "algorithm": "Ed25519 over SHA-256 of canonical JSON of risk, verdict, reasons, evidence_ids, issued_at", **sign(out)}


def serve(key: str, body: RiskIn) -> tuple[int, dict, dict]:
    """(status, JSON, headers) for one call of POST /api/v1/risk."""
    got = authenticate(key)
    if not got:
        return 401, {"detail": "Missing, unknown or revoked API key"}, {}
    acc, client = got
    if not acc.can(Perm.RISK_API):
        return 403, {"detail": "This key may not use the risk API"}, {}
    if not (body.message.strip() or body.number.strip() or body.link.strip()):
        return 400, {"detail": "Send at least one of message, number or link"}, {}
    ok, wait = allowed(client)
    if not ok:
        return 429, {"detail": f"Too many requests for this key. Try again in {wait} s."}, {"Retry-After": str(wait)}
    _count(client["id"])
    return 200, assess(body), {}
