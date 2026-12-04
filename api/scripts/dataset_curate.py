"""Clean a batch of candidate messages before it goes anywhere near the dataset or the training tables.

Reads a CSV, JSON or JSONL file of candidate messages (the columns of huawei_ict/message_log_template.csv:
date, who, source, link, text, language, label, organisation_or_scam_type, notes) and does, in this order:

  1. validates language (en, fr, pcm, mixed) and label (scam, genuine, unsure) and drops empty or oversized text;
  2. masks phone numbers as [PHONE], e-mail addresses as [EMAIL] and names as [NAME];
  3. drops exact duplicates and near duplicates (word-shingle Jaccard); a dropped copy shares the group id of the record
     it copies, so the train/dev/blind split can keep every near copy on one side;
  4. flags suspicious bursts (many records from one contributor in a short time or on one day, one contributor over
     the cap, a contributor who only ever sends one label) and groups whose copies carry different labels;
  5. writes the clean file, a held file (flagged records: they need a human before use) and a JSON report.

The contributor name in `who` is never written out. It becomes a short salted fingerprint.

  api\\.venv\\Scripts\\python.exe api\\scripts\\dataset_curate.py in.csv --out clean.csv
  api\\.venv\\Scripts\\python.exe api\\scripts\\dataset_curate.py in.csv --out clean.csv --names-file names.txt --salt SECRET

This script never decides a label and never adds a record to the training or evidence tables. A person reviews its output.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

LANGUAGES = ("en", "fr", "pcm", "mixed")
LABELS = ("scam", "genuine", "unsure")
MIN_CHARS, MAX_CHARS = 8, 4000
OUT_FIELDS = ["id", "text", "language", "label", "group_id", "contributor", "source", "link", "date", "category", "flags"]

# Cameroon mobile and fixed numbers, with or without +237 / 00237, in groups of any spacing; plus other international numbers.
PHONE = re.compile(r"(?<![\w.])(?:(?:\+|00)?237[\s.-]?)?[62](?:[\s.-]?\d){8}(?![\d])|(?<![\w])\+\d(?:[\s.-]?\d){7,14}(?![\d])")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CUE = (r"(?i:from|de|d'|à|chez|mr|mrs|ms|mme|mlle|monsieur|madame|dear|hello|hi|bonjour|salut|cher|chère|congratulations|"
       r"félicitations|felicitations|my name is|i am|i['’]m|je suis|je m['’]appelle|appelé|called)")
NAME_TOKEN = r"(?:[A-ZÀ-Þ][a-zà-ÿ'’-]{1,}|[A-ZÀ-Þ]{3,})"
NAME_CUE = re.compile(rf"(?<![\w])({CUE})(\s+|:\s*)((?:{NAME_TOKEN})(?:\s+{NAME_TOKEN}){{0,2}})")
# Words that follow a cue but are not a person: operators, banks, platforms, greetings, titles, common capitalised nouns.
NOT_NAMES = {w.lower() for w in """MTN Orange Camtel Nexttel Momo MoMo Mobile Money Express Union Afriland Uba UBA Ecobank Cameroun Cameroon Camerounais
CheckAm WhatsApp Facebook Instagram Telegram Tiktok Google Android Apple Paypal Western Western Moneygram Wafacash Ria Sir Madam
Monsieur Madame Client Customer Cher Chere Chère Dear Mr Mrs Ms Mme Mlle Yaoundé Yaounde Douala Buea Bamenda Bafoussam Garoua
Bertoua Limbe Kribi Ebolowa Ngaoundéré Maroua MINFI MINPOSTEL Eneo Camwater Canal Dstv DSTV SMS USSD PIN OTP FCFA XAF The Le La Les
Un Une Des Du Au Aux Et Ou Is My Your Votre Notre Ce Cet Cette Ton Ta Tes Mes Mon Ma Hello Bonjour Salut Hi Merci Thanks Thank
Please Vous Nous Tu Il Elle Ils Elles Je On Ca Ça Oui Non Yes No Ok OK Compte Account Credit Crédit Solde Balance Transfert
Transfer Retrait Dépôt Depot Deposit Withdrawal Code Mot Passe Password""".split()}
CAP_PAIR = re.compile(rf"(?<![.!?]\s)(?<!^)\b([A-ZÀ-Þ][a-zà-ÿ'’-]{{2,}})\s+([A-ZÀ-Þ][a-zà-ÿ'’-]{{2,}})\b")


def _strip(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")


def mask_names_list(text: str, names: list[str]) -> str:
    """Mask every occurrence of a known name (the reliable path: contributors and relatives are known to the collector)."""
    for n in sorted({x.strip() for x in names if len(x.strip()) >= 2}, key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(n)}(?!\w)", "[NAME]", text, flags=re.IGNORECASE)
    return text


def mask(text: str, names: list[str] | None = None) -> str:
    """Phone numbers, e-mails and names to [PHONE], [EMAIL], [NAME]. Amounts, operators and message wording are kept."""
    text = EMAIL.sub("[EMAIL]", text)
    text = PHONE.sub("[PHONE]", text)
    if names:
        text = mask_names_list(text, names)

    def name(m: re.Match) -> str:
        toks = m.group(3).split()
        keep = []
        for i, t in enumerate(toks):
            if t.lower() in NOT_NAMES or t.lower().strip("'’") in NOT_NAMES:
                break
            keep.append(t)
        if not keep:
            return m.group(0)
        rest = toks[len(keep):]
        return f"{m.group(1)}{m.group(2)}[NAME]" + (" " + " ".join(rest) if rest else "")

    return NAME_CUE.sub(name, text)


def name_review(text: str) -> bool:
    """True when two capitalised words in a row survive mid-sentence: a person may have been missed, so a human looks."""
    for a, b in CAP_PAIR.findall(text):
        if a.lower() not in NOT_NAMES and b.lower() not in NOT_NAMES:
            return True
    return False


def normalise(text: str) -> list[str]:
    t = _strip(text).lower()
    t = re.sub(r"\[(phone|name|email)\]", lambda m: f"x{m.group(1)}x", t)
    t = re.sub(r"\d+", "0", t)  # amounts and ids change between copies of one template
    return re.findall(r"\w+", t)


def shingles(tokens: list[str], k: int = 3) -> frozenset:
    if len(tokens) < k:
        return frozenset({tuple(tokens)}) if tokens else frozenset()
    return frozenset(tuple(tokens[i:i + k]) for i in range(len(tokens) - k + 1))


def jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def read_records(path: Path) -> list[dict]:
    suffix = path.suffix.lower()
    raw = path.read_text(encoding="utf-8-sig")
    if suffix == ".json":
        data = json.loads(raw)
        rows = data.get("records", []) if isinstance(data, dict) else data
    elif suffix == ".jsonl":
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        rows = list(csv.DictReader(raw.splitlines()))
    return [{str(k).strip().lower(): ("" if v is None else str(v)) for k, v in r.items()} for r in rows]


def write_records(path: Path, rows: list[dict]) -> None:
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    elif suffix == ".jsonl":
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    else:
        with path.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=OUT_FIELDS)
            w.writeheader()
            w.writerows({k: r.get(k, "") for k in OUT_FIELDS} for r in rows)


def parse_when(s: str) -> tuple[datetime | None, bool]:
    """(moment, has_time). Dates without a time still count for the per-day cap."""
    s = (s or "").strip()
    if not s:
        return None, False
    try:
        d = datetime.fromisoformat(s.replace("/", "-"))
    except ValueError:
        return None, False
    return d, bool(re.search(r"\d[T ]\d{1,2}:\d{2}", s))


def fingerprint(who: str, salt: str) -> str:
    who = (who or "").strip().lower()
    return hashlib.sha256((salt + "|" + who).encode()).hexdigest()[:10] if who else "anonymous"


def curate(rows: list[dict], *, names: list[str] | None = None, salt: str = "", jaccard_min: float = 0.8, max_per_group: int = 1,
           burst_count: int = 10, burst_minutes: int = 10, day_cap: int = 40, contributor_cap: int = 200,
           skew_min: int = 20, skew_share: float = 0.95, pcm_target: float = 0.2) -> dict:
    rejected: list[dict] = []
    dropped: list[dict] = []
    staged: list[dict] = []

    # 1 and 2: validate, mask
    for i, r in enumerate(rows, start=2):  # row 2 is the first data row of a CSV
        text = (r.get("text") or "").strip()
        lang = (r.get("language") or "").strip().lower()
        label = (r.get("label") or "").strip().lower()
        why = None
        if not text:
            why = "empty_text"
        elif len(text) < MIN_CHARS:
            why = "text_too_short"
        elif len(text) > MAX_CHARS:
            why = "text_too_long"
        elif lang not in LANGUAGES:
            why = f"bad_language:{lang or 'missing'}"
        elif label not in LABELS:
            why = f"bad_label:{label or 'missing'}"
        if why:
            rejected.append({"row": i, "reason": why})
            continue
        masked = mask(text, names)
        flags = []
        if name_review(masked):
            flags.append("name_review")
        staged.append({"row": i, "text": masked, "language": lang, "label": label, "contributor": fingerprint(r.get("who", ""), salt),
                       "source": mask(r.get("source", ""), names).strip(), "link": r.get("link", "").strip(), "date": r.get("date", "").strip(),
                       "category": r.get("organisation_or_scam_type", r.get("category", "")).strip(), "flags": flags})

    # 3: duplicates. Exact copies are always dropped. Near copies beyond max_per_group are dropped. Every copy shares a group id.
    kept: list[dict] = []
    seen_exact: dict[str, dict] = {}
    index: dict[tuple, list[int]] = defaultdict(list)
    members: dict[str, list[dict]] = defaultdict(list)
    for rec in staged:
        toks = normalise(rec["text"])
        rec["_norm"] = " ".join(toks)
        rec["_raw"] = re.sub(r"\s+", " ", rec["text"].lower()).strip()
        rec["_sh"] = shingles(toks)
        twin = seen_exact.get(rec["_raw"])
        reason = "exact" if twin else None
        if not twin:
            cand = {j for s in rec["_sh"] for j in index.get(s, ())}
            best, score = None, 0.0
            for j in cand:
                sc = jaccard(rec["_sh"], kept[j]["_sh"])
                if sc > score:
                    best, score = kept[j], sc
            if best is not None and score >= jaccard_min:
                twin, reason = best, "near"
                rec["_score"] = round(score, 3)
        if twin:
            gid = twin["group_id"]
            if reason == "near" and len(members[gid]) < max_per_group:
                rec["group_id"] = gid
                members[gid].append(rec)
                seen_exact[rec["_raw"]] = rec
                kept.append(rec)
                for s in rec["_sh"]:
                    index[s].append(len(kept) - 1)
                continue
            if rec["label"] != twin["label"]:
                twin["flags"].append("label_conflict")
                twin.setdefault("_conflict", set()).add(rec["label"])
            dropped.append({"row": rec["row"], "reason": reason, "copy_of_row": twin["row"], "group_id": gid,
                            "similarity": 1.0 if reason == "exact" else rec.get("_score")})
            continue
        rec["group_id"] = "G-" + hashlib.sha256(rec["_norm"].encode()).hexdigest()[:10]
        members[rec["group_id"]].append(rec)
        seen_exact[rec["_raw"]] = rec
        kept.append(rec)
        for s in rec["_sh"]:
            index[s].append(len(kept) - 1)
    # a group whose members disagree on the label is held whole: this is how a poisoned or careless label shows up
    by_group: dict[str, set] = defaultdict(set)
    for rec in kept:
        by_group[rec["group_id"]].add(rec["label"])
    for rec in kept:
        if len(by_group[rec["group_id"]]) > 1 and "label_conflict" not in rec["flags"]:
            rec["flags"].append("label_conflict")

    # 4: bursts and contributor patterns
    per_who: dict[str, list[dict]] = defaultdict(list)
    for rec in kept:
        per_who[rec["contributor"]].append(rec)
    suspicious: list[dict] = []
    for who, recs in per_who.items():
        if who == "anonymous":
            continue
        if len(recs) > contributor_cap:
            for rec in recs:
                rec["flags"].append("contributor_cap")
            suspicious.append({"contributor": who, "rule": "contributor_cap", "records": len(recs)})
        days: dict[str, list[dict]] = defaultdict(list)
        timed: list[tuple[datetime, dict]] = []
        for rec in recs:
            d, has_time = parse_when(rec["date"])
            if d is None:
                continue
            days[d.date().isoformat()].append(rec)
            if has_time:
                timed.append((d, rec))
        for day, drecs in days.items():
            if len(drecs) > day_cap:
                for rec in drecs:
                    rec["flags"].append("day_burst")
                suspicious.append({"contributor": who, "rule": "day_burst", "day": day, "records": len(drecs)})
        timed.sort(key=lambda x: x[0])
        lo = 0
        hit: set[int] = set()
        for hi in range(len(timed)):
            while (timed[hi][0] - timed[lo][0]).total_seconds() > burst_minutes * 60:
                lo += 1
            if hi - lo + 1 >= burst_count:
                hit.update(range(lo, hi + 1))
        if hit:
            for k in hit:
                timed[k][1]["flags"].append("time_burst")
            suspicious.append({"contributor": who, "rule": "time_burst", "records": len(hit)})
        if len(recs) >= skew_min:
            top, n = Counter(r["label"] for r in recs).most_common(1)[0]
            if n / len(recs) >= skew_share:
                for rec in recs:
                    rec["flags"].append("label_skew")
                suspicious.append({"contributor": who, "rule": "label_skew", "label": top, "share": round(n / len(recs), 3), "records": len(recs)})

    # 5: split clean and held, assign ids
    clean, held = [], []
    for rec in kept:
        rec["flags"] = sorted(set(rec["flags"]))
        rec["id"] = "M-" + hashlib.sha256(rec["_raw"].encode()).hexdigest()[:12]
        out = {k: rec.get(k, "") for k in OUT_FIELDS}
        out["flags"] = "|".join(rec["flags"])
        (held if set(rec["flags"]) - {"name_review"} else clean).append(out)

    langs = Counter(r["language"] for r in clean)
    labels = Counter(r["label"] for r in clean)
    pcm_share = round((langs["pcm"] + langs["mixed"]) / len(clean), 3) if clean else 0.0
    report = {
        "input_rows": len(rows), "rejected": len(rejected), "duplicates_dropped": len(dropped),
        "exact_dropped": sum(1 for d in dropped if d["reason"] == "exact"), "near_dropped": sum(1 for d in dropped if d["reason"] == "near"),
        "clean": len(clean), "held_for_review": len(held), "groups": len({r["group_id"] for r in clean + held}),
        "name_review_in_clean": sum(1 for r in clean if "name_review" in r["flags"]),
        "language": dict(langs), "label": dict(labels), "pcm_or_mixed_share": pcm_share, "pcm_or_mixed_target": pcm_target,
        "pcm_target_met": pcm_share >= pcm_target, "suspicious": suspicious,
        "settings": {"jaccard_min": jaccard_min, "max_per_group": max_per_group, "burst_count": burst_count, "burst_minutes": burst_minutes,
                     "day_cap": day_cap, "contributor_cap": contributor_cap, "skew_min": skew_min, "skew_share": skew_share},
        "rejected_rows": rejected, "dropped_rows": dropped,
    }
    return {"clean": clean, "held": held, "report": report}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Mask, validate, deduplicate and flag candidate messages.")
    p.add_argument("input", type=Path, help="CSV, JSON or JSONL of candidate messages")
    p.add_argument("--out", type=Path, required=True, help="clean output (.csv, .json or .jsonl); held file and report go beside it")
    p.add_argument("--names-file", type=Path, help="one known name per line, masked everywhere as [NAME]")
    p.add_argument("--salt", default="", help="secret salt for the contributor fingerprint")
    p.add_argument("--jaccard", type=float, default=0.8, help="near-duplicate threshold on 3-word shingles (default 0.8)")
    p.add_argument("--max-per-group", type=int, default=1, help="how many near copies of one wording to keep (default 1)")
    p.add_argument("--burst-count", type=int, default=10)
    p.add_argument("--burst-minutes", type=int, default=10)
    p.add_argument("--day-cap", type=int, default=40)
    p.add_argument("--contributor-cap", type=int, default=200)
    p.add_argument("--pcm-target", type=float, default=0.2, help="wanted share of pcm plus mixed in the clean file")
    a = p.parse_args(argv)
    names = [n for n in a.names_file.read_text(encoding="utf-8").splitlines() if n.strip()] if a.names_file else []
    res = curate(read_records(a.input), names=names, salt=a.salt, jaccard_min=a.jaccard, max_per_group=a.max_per_group, burst_count=a.burst_count,
                 burst_minutes=a.burst_minutes, day_cap=a.day_cap, contributor_cap=a.contributor_cap, pcm_target=a.pcm_target)
    write_records(a.out, res["clean"])
    held_path = a.out.with_name(a.out.stem + ".held" + a.out.suffix)
    write_records(held_path, res["held"])
    report_path = a.out.with_name(a.out.stem + ".report.json")
    report_path.write_text(json.dumps(res["report"], ensure_ascii=False, indent=2), encoding="utf-8")
    r = res["report"]
    print(f"input {r['input_rows']} | rejected {r['rejected']} | duplicates dropped {r['duplicates_dropped']} | clean {r['clean']} | held {r['held_for_review']}")
    print(f"pcm+mixed share {r['pcm_or_mixed_share']} (target {r['pcm_or_mixed_target']}, met: {r['pcm_target_met']})")
    print(f"written: {a.out}, {held_path}, {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
