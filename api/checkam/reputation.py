"""Crowd reputation of numbers and links, with the abuse rules that stop one person (or a rival) from poisoning it.

A number or link is called "reported" only when a threshold rule passes. The rule is a pure function of a list of
report events, so it can be tested with abuse scenarios and re-run at any time:

  * reporter identity is a fingerprint, an HMAC of an ip or session value under a server salt. The raw value is never stored;
  * each fingerprint counts once per subject, however often it reports (the per-reporter weight cap);
  * at least `min_reporters` (default 3) distinct fingerprints are needed;
  * those reports must span at least `min_days` (default 2) distinct calendar days, or one analyst must have confirmed the subject;
  * a reporter that files more than `per_hour` reports in an hour, or more than `per_day` a day, is rate limited: the extras are
    quarantined, and so is that reporter's whole burst;
  * a coordinated flood (at least `flood_reports` reports for one subject inside `flood_minutes`, from at most `flood_max_fps`
    fingerprints) is quarantined whole;
  * evidence decays: a report loses half its weight every `half_life_days` (default 30) and none counts after `max_age_days`;
    the decayed weight must reach `min_weight` (default 1.5);
  * official operator numbers and short codes (data/official_channels.json plus an extra list) are protected: crowd reports can
    never make them "reported", and neither can an analyst confirmation (remove them from the list on purpose if that is wrong);
  * an analyst rejection clears a subject and keeps it clear.

What this does not stop: one determined person who controls many real devices or networks and spreads reports over several days
looks like a crowd. The defence for that case is the protected list, the analyst review, and the fact that "reported" is a hint
shown beside the evidence, never a verdict on its own. The result says which rule held it back so an analyst can see why."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

CHANNELS = Path(__file__).parent / "data" / "official_channels.json"
DAY = 86400.0
CODE = re.compile(r"[0-9a-z]{3}-[a-z]{6}|intl-[a-z]{6}")  # a pseudonymised number, see privacy.pseudonym

SCHEMA = """
CREATE TABLE IF NOT EXISTS report_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, subject TEXT, fp TEXT, at REAL, analyst TEXT DEFAULT ''
)"""


@dataclass(frozen=True)
class Policy:
    min_reporters: int = 3
    min_days: int = 2
    per_hour: int = 6
    per_day: int = 15
    flood_minutes: int = 10
    flood_reports: int = 8
    flood_max_fps: int = 3
    half_life_days: float = 30.0
    max_age_days: float = 180.0
    min_weight: float = 1.5


POLICY = Policy()


@dataclass
class Report:
    kind: str          # "number" or "link"
    subject: str       # normalised key, see subject_key()
    fp: str            # reporter fingerprint, see fingerprint()
    at: float          # unix seconds
    analyst: str = ""  # "confirm" or "reject" for an analyst decision, else ""


@dataclass
class Standing:
    status: str                     # reported | building | none | protected | cleared
    reported: bool
    reporters: int = 0              # distinct, counted fingerprints
    days: int = 0                   # distinct calendar days among counted reports
    weight: float = 0.0             # decayed weight of the counted reporters
    quarantined: int = 0            # reports set aside by an anti-abuse rule
    analyst_confirmed: bool = False
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def fingerprint(salt: str, raw: str) -> str:
    """Reporter fingerprint: HMAC-SHA256 of the ip or session value under a server-side salt, shortened. The raw value is not kept."""
    return hmac.new(salt.encode(), (raw or "").encode(), hashlib.sha256).hexdigest()[:24]


def subject_key(kind: str, value: str) -> str:
    """One spelling per number or link, so +237 6 71 17 24 00 and 671172400 are the same subject."""
    v = (value or "").strip().lower()
    if kind == "number" and CODE.fullmatch(v):
        return v  # a CheckAm number code (the form the case store keeps) is already one spelling
    if kind == "number":
        d = re.sub(r"\D", "", v)
        if d.startswith("237") and len(d) == 12:
            d = d[3:]
        return d
    v = re.sub(r"^https?://", "", v)
    v = re.sub(r"^www\.", "", v)
    return v.split("#")[0].rstrip("/")


@lru_cache(maxsize=1)
def _official() -> frozenset[str]:
    try:
        raw = json.loads(CHANNELS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset()
    out: set[str] = set()
    for op in raw.values():
        for key in ("short_codes", "whatsapp", "customer care", "customer_care"):
            for v in op.get(key, []) or []:
                out.add(subject_key("number", v) if re.sub(r"\D", "", v) == v else v.strip().lower())
                out.add(re.sub(r"\D", "", v))
        for w in op.get("websites", []) or []:
            out.add(subject_key("link", w))
    out.discard("")
    return frozenset(out)


def is_protected(kind: str, subject: str, extra: tuple[str, ...] | list[str] = ()) -> bool:
    """Official operator numbers, short codes and websites, plus an extra list the operator can supply. USSD codes such as *126#
    are compared as typed; any very short code (up to five digits) is a service code and is protected by shape."""
    if kind == "number" and CODE.fullmatch(subject.strip().lower()):
        return subject.strip().lower() in {e.strip().lower() for e in extra}  # a code is no short code; only the extra list protects it
    s = subject.strip().lower() if subject.strip()[:1] in "*#" else subject_key(kind, subject)
    digits = re.sub(r"\D", "", s)
    protected = set(_official()) | {subject_key(kind, e) if kind == "link" else re.sub(r"\D", "", e) or e.strip().lower() for e in extra}
    if kind == "link":
        host = s.split("/")[0]
        return any(host == p or host.endswith("." + p) for p in protected if "." in p)
    if s.startswith(("*", "#")):
        return True  # USSD codes are the operators', never a person's number
    if digits and len(digits) <= 5:
        return True
    return s in protected or (digits in protected if digits else False)


def _day(t: float) -> int:
    return int(t // DAY)


def evaluate(reports: list[Report], now: float, policy: Policy = POLICY, protected: bool = False) -> Standing:
    """The standing of one subject from every report event filed about it (pure; no clock, no database)."""
    if protected:
        return Standing("protected", False, reasons=["official operator channel: crowd reports never mark it"])
    decisions = sorted((r for r in reports if r.analyst), key=lambda r: r.at)
    if decisions and decisions[-1].analyst == "reject":
        return Standing("cleared", False, analyst_confirmed=False, reasons=["an analyst rejected it"])
    confirmed = bool(decisions) and decisions[-1].analyst == "confirm"

    crowd = sorted((r for r in reports if not r.analyst and 0 <= now - r.at <= policy.max_age_days * DAY), key=lambda r: r.at)
    quarantined: set[int] = set()  # indexes into crowd
    reasons: list[str] = []

    # rate limits per reporter: the extras are quarantined, and a reporter who trips a limit loses the whole burst
    by_fp: dict[str, list[int]] = {}
    for i, r in enumerate(crowd):
        by_fp.setdefault(r.fp, []).append(i)
    for fp, idx in by_fp.items():
        hit = False
        for a in range(len(idx)):
            hour = [j for j in idx[a:] if crowd[j].at - crowd[idx[a]].at < 3600]
            day = [j for j in idx[a:] if crowd[j].at - crowd[idx[a]].at < DAY]
            if len(hour) > policy.per_hour:
                quarantined.update(hour)
                hit = True
            if len(day) > policy.per_day:
                quarantined.update(day)
                hit = True
        if hit:
            reasons.append("one reporter filed too many reports, set aside")

    # coordinated flood: many reports inside minutes from few fingerprints
    window = policy.flood_minutes * 60
    for a in range(len(crowd)):
        group = [j for j in range(a, len(crowd)) if crowd[j].at - crowd[a].at <= window]
        if len(group) >= policy.flood_reports and len({crowd[j].fp for j in group}) <= policy.flood_max_fps:
            quarantined.update(group)
            if "flood" not in " ".join(reasons):
                reasons.append("a flood of reports from very few reporters inside minutes, set aside")

    kept = [r for i, r in enumerate(crowd) if i not in quarantined]
    # weight cap: one count per fingerprint, taken from its most recent report so decay reflects its latest word
    latest: dict[str, Report] = {}
    for r in kept:
        latest[r.fp] = r
    counted = list(latest.values())
    weight = sum(0.5 ** ((now - r.at) / DAY / policy.half_life_days) for r in counted)
    days = len({_day(r.at) for r in kept})  # every kept report shows how long the pattern lasted

    st = Standing("none", False, reporters=len(counted), days=days, weight=round(weight, 3), quarantined=len(quarantined),
                  analyst_confirmed=confirmed, reasons=reasons)
    if len(counted) < policy.min_reporters:
        if counted or confirmed:
            st.status = "building"
        st.reasons.append(f"{len(counted)} of {policy.min_reporters} independent reporters")
        return st
    if days < policy.min_days and not confirmed:
        st.status = "building"
        st.reasons.append(f"reports all within {days} day, need {policy.min_days} days or an analyst")
        return st
    if weight < policy.min_weight:
        st.status = "building"
        st.reasons.append("reports are too old to count enough")
        return st
    st.status, st.reported = "reported", True
    st.reasons.append("enough independent reporters over enough time" + (" with analyst confirmation" if confirmed else ""))
    return st


# ---------------------------------------------------------------- SQL helper

def ensure_schema(conn) -> None:
    """Create the table. PostgreSQL (pgcompat) already creates it with its own types, so only SQLite needs the statement."""
    import sqlite3
    if isinstance(conn, sqlite3.Connection):
        conn.execute(SCHEMA)
        conn.commit()


def record(conn, kind: str, value: str, fp: str, at: float | None = None, analyst: str = "") -> None:
    """File one report event. `fp` must already be a fingerprint(); `analyst` is "", "confirm" or "reject"."""
    if analyst not in ("", "confirm", "reject"):
        raise ValueError("analyst decision must be confirm or reject")
    t = at if at is not None else datetime.now(timezone.utc).timestamp()
    conn.execute("INSERT INTO report_events (kind, subject, fp, at, analyst) VALUES (?,?,?,?,?)", (kind, subject_key(kind, value), fp, t, analyst))
    conn.commit()


def standing(conn, kind: str, value: str, now: float | None = None, policy: Policy = POLICY, extra_protected: tuple[str, ...] = ()) -> Standing:
    subject = subject_key(kind, value)
    rows = conn.execute("SELECT kind, subject, fp, at, analyst FROM report_events WHERE kind=? AND subject=?", (kind, subject)).fetchall()
    reports = [Report(r[0], r[1], r[2], float(r[3]), r[4] or "") for r in rows]
    t = now if now is not None else datetime.now(timezone.utc).timestamp()
    return evaluate(reports, t, policy, protected=is_protected(kind, value, extra_protected))
