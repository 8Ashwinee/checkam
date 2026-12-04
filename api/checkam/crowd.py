"""The glue between the case store and reputation.py: who reported what, and what the crowd's word is worth.

A person who marks a check as a scam adds one report event for each number code and each link in that check. The reporter is
a fingerprint (HMAC of the network address under a server salt), never the address. An analyst's decision on a flag or a
correction is filed as a confirm or a reject. Whether a number or link is then "reported" is decided only by reputation.evaluate."""
from __future__ import annotations

import hashlib
import hmac
import json

from . import config, reputation, store


def salt() -> str:
    """CHECKAM_REPUTATION_SALT when set; otherwise derived from the session secret so it is never a known constant."""
    given = config.env("CHECKAM_REPUTATION_SALT")
    return given or hmac.new(config.SECRET.encode(), b"checkam-reputation-v1", hashlib.sha256).hexdigest()


def reporter(raw: str) -> str:
    return reputation.fingerprint(salt(), raw or "?")


def subjects(check_id: str) -> list[tuple[str, str]]:
    """The numbers (as codes) and links of a saved check, as (kind, value)."""
    c = store.get_check(check_id)
    if not c:
        return []
    out: list[tuple[str, str]] = []
    for kind, col in (("number", "numbers"), ("link", "links")):
        try:
            vals = json.loads(c.get(col) or "[]")
        except ValueError:
            vals = []
        out += [(kind, v) for v in vals if isinstance(v, str) and v.strip()]
    return out


def report_check(check_id: str, raw_reporter: str) -> int:
    """A person says this check was a scam. Returns how many subjects got an event."""
    fp = reporter(raw_reporter)
    n = 0
    for kind, value in subjects(check_id):
        with store._lock:
            reputation.record(store.conn(), kind, value, fp)
        n += 1
    return n


def analyst_decision(check_id: str, email: str, decision: str) -> int:
    """An analyst confirms or rejects the subjects of a check. `decision` is confirm or reject."""
    fp = reporter("analyst:" + email.lower())
    n = 0
    for kind, value in subjects(check_id):
        with store._lock:
            reputation.record(store.conn(), kind, value, fp, analyst=decision)
        n += 1
    return n


def standing(kind: str, value: str) -> reputation.Standing:
    return reputation.standing(store.conn(), kind, value)


def for_check(check_id: str) -> list[dict]:
    """The standing of every number and link of a check, with the rules' reasons, for an analyst."""
    return [{"kind": k, "subject": v, **standing(k, v).as_dict()} for k, v in subjects(check_id)]
