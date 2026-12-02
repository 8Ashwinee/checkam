"""Signed PDF reports for operators, authorities, auditors and courts.

Written for people who are not technical. A report opens with what it found in plain sentences, then the figures, then the detail.
Money is written the way it is read ("71,223,000 FCFA"), numbers are never shown (only CheckAm's code for them), and every page names
who prepared the report and for which organisation, so a copy can always be traced back to a person.

A ReportBuilder collects what a report says (headings, sentences, key figures, bars, tables). One PdfRenderer draws it, so every
report has the same look. The last page tells the reader how to confirm that the report is genuine and unchanged: a SHA-256 of the
content, a signature made with the service key, and an address where anyone can check both. Each issued report is recorded (who
asked, when, for whom, the hash) so that confirmation does not depend on holding the file.

Three kinds exist: a case file for one number or link, the record of a single check, and a summary for a period."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import BaseDocTemplate, Flowable, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.platypus.doctemplate import NextPageTemplate

from . import access, config, store

INK = colors.HexColor("#0f1620")
AMBER = colors.HexColor("#c77d00")
GREY = colors.HexColor("#586373")
LINE = colors.HexColor("#d7d2c6")
TINT = colors.HexColor("#f6f4ef")
RED = colors.HexColor("#c2412d")
GOLD = colors.HexColor("#d9a21b")
GREEN = colors.HexColor("#2f7d57")
VERIFY_BASE = "https://checkam.me/verify/report/"
ANSWER = {"scam": "Scam", "suspicious": "Be careful", "looks_genuine": "Looks genuine", "genuine": "Looks genuine", "cant_tell": "Could not tell"}


def fcfa(n) -> str:
    """Money the way people read it."""
    return f"{int(n or 0):,} FCFA"


def short_name(name: str) -> str:
    """One name in full and the others as an initial with a full stop: 'Kum Donalsien Akwo' becomes 'Kum D. A.'."""
    parts = [p for p in (name or "").replace(".", " ").split() if p]
    if not parts:
        return "CheckAm user"
    return " ".join([parts[0]] + [p[0].upper() + "." for p in parts[1:]])


def plain(kind: str) -> str:
    return (kind or "").replace("_", " ").capitalize()


@dataclass
class Block:
    kind: str                      # heading | text | facts | table | note | tiles | bars | lead
    text: str = ""
    rows: list = field(default_factory=list)
    widths: list | None = None


class ReportBuilder:
    """Collects what a report says. It knows nothing about how a page looks."""

    def __init__(self, kind: str, title: str, subject: str, audience: str = ""):
        self.kind, self.title, self.subject, self.audience = kind, title, subject, audience
        self.blocks: list[Block] = []

    def _add(self, b: Block) -> "ReportBuilder":
        self.blocks.append(b)
        return self

    def heading(self, text: str): return self._add(Block("heading", text))
    def text(self, text: str): return self._add(Block("text", text))
    def lead(self, text: str): return self._add(Block("lead", text))
    def note(self, text: str): return self._add(Block("note", text))

    def facts(self, pairs: list[tuple[str, str]]):
        return self._add(Block("facts", rows=[[k, "" if v is None else str(v)] for k, v in pairs]))

    def tiles(self, pairs: list[tuple[str, str]]):
        return self._add(Block("tiles", rows=[[k, str(v)] for k, v in pairs]))

    def bars(self, rows: list[tuple[str, int]], tone: str = "amber"):
        return self._add(Block("bars", text=tone, rows=[[str(k), int(v)] for k, v in rows]))

    def table(self, header: list[str], rows: list[list], widths: list[float] | None = None):
        return self._add(Block("table", rows=[header] + [["" if c is None else str(c) for c in r] for r in rows], widths=widths))

    def content_hash(self) -> str:
        body = json.dumps([self.kind, self.title, self.subject, [(b.kind, b.text, b.rows) for b in self.blocks]], ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()


def sign(report_id: str, sha: str) -> str:
    return hmac.new(config.SECRET.encode(), f"report|{report_id}|{sha}".encode(), hashlib.sha256).hexdigest()[:32]


def confirm(report_id: str, sha: str) -> dict:
    """Is this a report CheckAm issued, with exactly this content? Answers only yes or no and what the record says."""
    row = store.report_get(report_id)
    ok = bool(row) and hmac.compare_digest(row["sha256"], sha) and hmac.compare_digest(sign(report_id, sha), row["signature"])
    return {"genuine": ok, "issued": row["created"] if ok else None, "kind": row["kind"] if ok else None, "subject": row["subject"] if ok else None}


class PdfStyle:
    def __init__(self):
        self.h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=INK, spaceBefore=16, spaceAfter=7)
        self.body = ParagraphStyle("body", fontName="Helvetica", fontSize=10, leading=15, textColor=INK, alignment=TA_LEFT, spaceAfter=7)
        self.lead = ParagraphStyle("lead", parent=self.body, fontSize=11.5, leading=17, spaceAfter=9)
        self.small = ParagraphStyle("small", parent=self.body, fontSize=8, leading=11, textColor=GREY)
        self.cell = ParagraphStyle("cell", parent=self.body, fontSize=9, leading=12, spaceAfter=0)
        self.cellb = ParagraphStyle("cellb", parent=self.cell, fontName="Helvetica-Bold")
        self.head = ParagraphStyle("head", parent=self.cell, fontName="Helvetica-Bold", textColor=colors.white)
        self.note = ParagraphStyle("note", parent=self.body, fontSize=9, leading=13, textColor=GREY, leftIndent=8, borderPadding=7, backColor=TINT)
        self.cover_title = ParagraphStyle("ct", fontName="Helvetica-Bold", fontSize=28, leading=33, textColor=INK, spaceAfter=8)
        self.cover_sub = ParagraphStyle("cs", fontName="Helvetica", fontSize=13, leading=18, textColor=GREY, spaceAfter=4)
        self.tile_v = ParagraphStyle("tv", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=INK)
        self.tile_k = ParagraphStyle("tk", fontName="Helvetica", fontSize=8.5, leading=11, textColor=GREY)


class BarChart(Flowable):
    """Horizontal bars with the value at the end of each. Drawn directly, so it needs no image."""

    def __init__(self, rows, width, tone="amber"):
        super().__init__()
        self.rows, self.w = rows, width
        self.fill = {"amber": AMBER, "red": RED, "green": GREEN}.get(tone, AMBER)
        self.h = 7 * mm * max(1, len(rows))

    def wrap(self, aw, ah):
        return self.w, self.h

    def draw(self):
        c, top = self.canv, max([r[1] for r in self.rows] + [1])
        label_w, val_w = 52 * mm, 18 * mm
        track = self.w - label_w - val_w
        for i, (label, v) in enumerate(self.rows):
            y = self.h - (i + 1) * 7 * mm + 1.5 * mm
            c.setFillColor(INK)
            c.setFont("Helvetica", 9)
            c.drawString(0, y + 1, label[:34])
            c.setFillColor(TINT)
            c.rect(label_w, y, track, 4.5 * mm, stroke=0, fill=1)
            c.setFillColor(self.fill)
            c.rect(label_w, y, max(0.6, track * v / top), 4.5 * mm, stroke=0, fill=1)
            c.setFillColor(INK)
            c.setFont("Helvetica-Bold", 9)
            c.drawString(label_w + track + 2 * mm, y + 1, f"{v:,}")


class NumberedCanvas(pdfcanvas.Canvas):
    """Draws 'Page x of y' on every page, which needs the page count, so pages are held until the end."""

    def __init__(self, *a, footer=None, **k):
        super().__init__(*a, **k)
        self._pages, self._footer = [], footer

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        n = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            if self._pageNumber > 1 and self._footer:
                self._footer(self, self._pageNumber, n)
            super().showPage()
        super().save()


class PdfRenderer:
    def __init__(self, report: ReportBuilder, who: dict, report_id: str, sha: str, signature: str, when: str):
        self.r, self.who, self.id, self.sha, self.sig, self.when = report, who, report_id, sha, signature, when
        self.s = PdfStyle()

    @property
    def by_line(self) -> str:
        w = self.who
        label = access.LABEL.get(w.get("role", ""), "")
        org = w.get("org") or ""
        return f"By: {short_name(w.get('name', ''))}   |   From: {org}{' (' + label + ')' if label and org else label}"

    def _footer(self, c, page, pages):
        c.saveState()
        c.setStrokeColor(LINE)
        c.line(18 * mm, 16 * mm, A4[0] - 18 * mm, 16 * mm)
        c.setFont("Helvetica", 8)
        c.setFillColor(GREY)
        c.drawString(18 * mm, 11.5 * mm, self.by_line)
        c.drawRightString(A4[0] - 18 * mm, 11.5 * mm, f"Page {page} of {pages}")
        c.setFont("Helvetica", 7)
        c.drawString(18 * mm, 7.5 * mm, f"CheckAm   |   {self.r.title}   |   Document {self.id}   |   Issued {self.when}")
        c.restoreState()

    def _cover(self, c, doc):
        c.saveState()
        c.setFillColor(INK)
        c.rect(0, A4[1] - 16 * mm, A4[0], 16 * mm, stroke=0, fill=1)
        c.setFillColor(AMBER)
        c.rect(0, A4[1] - 17.5 * mm, A4[0], 1.5 * mm, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 13)
        c.drawString(18 * mm, A4[1] - 10.5 * mm, "CheckAm")
        c.setFont("Helvetica", 8.5)
        c.drawRightString(A4[0] - 18 * mm, A4[1] - 10.5 * mm, "Fraud intelligence for Cameroon")
        c.setFillColor(GREY)
        c.setFont("Helvetica", 8)
        c.drawString(18 * mm, 12 * mm, "Confidential. Prepared for the named recipient and not for publication.")
        c.restoreState()

    def _table(self, b: Block):
        s = self.s
        data = [[Paragraph(escape(c), s.head) for c in b.rows[0]]] + [[Paragraph(escape(c), s.cell) for c in row] for row in b.rows[1:]]
        width = A4[0] - 36 * mm
        cols = [width * w for w in b.widths] if b.widths else [width / len(b.rows[0])] * len(b.rows[0])
        t = Table(data, colWidths=cols, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), INK), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TINT]),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        return t

    def _facts(self, b: Block):
        s = self.s
        data = [[Paragraph(escape(k), s.cellb), Paragraph(escape(v), s.cell)] for k, v in b.rows]
        width = A4[0] - 36 * mm
        t = Table(data, colWidths=[width * 0.32, width * 0.68])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        return t

    def _tiles(self, b: Block):
        s = self.s
        width = (A4[0] - 36 * mm) / 3
        data = [[[Paragraph(escape(v), s.tile_v), Paragraph(escape(k), s.tile_k)] for k, v in b.rows[i:i + 3]] + [""] * (3 - len(b.rows[i:i + 3])) for i in range(0, len(b.rows), 3)]
        t = Table(data, colWidths=[width] * 3)
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.25, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.25, LINE), ("BACKGROUND", (0, 0), (-1, -1), TINT),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8), ("LEFTPADDING", (0, 0), (-1, -1), 9)]))
        return t

    def render(self) -> bytes:
        s, r = self.s, self.r
        buf = io.BytesIO()
        doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=24 * mm, bottomMargin=24 * mm,
                              title=r.title, author="CheckAm", subject=r.subject)
        frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f")
        doc.addPageTemplates([PageTemplate(id="cover", frames=[frame], onPage=self._cover), PageTemplate(id="body", frames=[frame])])
        w = self.who
        flow = [Spacer(1, 42 * mm), Paragraph(escape(r.title), s.cover_title), Paragraph(escape(r.subject), s.cover_sub), Spacer(1, 12 * mm)]
        flow.append(self._facts(Block("facts", rows=[["Prepared for", r.audience or "Official use"], ["Prepared by", short_name(w.get("name", ""))],
                                                    ["Organisation", (w.get("org") or "") + (f" ({access.LABEL.get(w.get('role', ''), '')})" if w.get("role") else "")],
                                                    ["Date issued", self.when], ["Document number", self.id]])))
        flow += [Spacer(1, 10 * mm), Paragraph("This document comes from CheckAm's records and is signed. The last page explains how anyone can confirm that it is genuine and has not been changed.", s.small)]
        flow += [NextPageTemplate("body"), PageBreak()]
        n = 0
        width = A4[0] - 36 * mm
        for b in r.blocks:
            if b.kind == "heading":
                n += 1
                flow.append(Paragraph(f"{n}. {escape(b.text)}", s.h1))
            elif b.kind == "lead":
                flow.append(Paragraph(escape(b.text), s.lead))
            elif b.kind == "text":
                flow.append(Paragraph(escape(b.text), s.body))
            elif b.kind == "note":
                flow += [Paragraph(escape(b.text), s.note), Spacer(1, 6)]
            elif b.kind == "facts":
                flow += [self._facts(b), Spacer(1, 6)]
            elif b.kind == "tiles":
                flow += [self._tiles(b), Spacer(1, 8)]
            elif b.kind == "bars" and b.rows:
                flow += [BarChart(b.rows, width, b.text), Spacer(1, 8)]
            elif b.kind == "table" and len(b.rows) > 1:
                flow += [self._table(b), Spacer(1, 8)]
            elif b.kind in ("table", "bars"):
                flow.append(Paragraph("Nothing to show for this period.", s.small))
        flow.append(KeepTogether([
            Paragraph("How to confirm this report is genuine", s.h1),
            Paragraph("Every report CheckAm issues is recorded when it is made. To check a copy, open the address below. It answers yes only if this exact report was issued by CheckAm and not a single character has changed since.", s.body),
            self._facts(Block("facts", rows=[["Document number", self.id], ["Confirm at", f"{VERIFY_BASE}{self.id}?sha={self.sha}"], ["Fingerprint (SHA-256)", self.sha], ["Signature", self.sig]])),
            Spacer(1, 6),
            Paragraph("Phone numbers never appear in a report, only CheckAm codes that stand for them. Messages appear with personal details hidden.", s.small)]))
        doc.build(flow, canvasmaker=lambda *a, **k: NumberedCanvas(*a, footer=self._footer, **k))
        return buf.getvalue()


def issue(report: ReportBuilder, email: str, name: str = "", org: str = "", role: str = "", scope: str = "all") -> tuple[str, bytes]:
    """Record the report as issued and draw it. Returns its number and the PDF."""
    rid = "R-" + secrets.token_hex(5).upper()
    sha = report.content_hash()
    when = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")
    signature = sign(rid, sha)
    store.report_add({"id": rid, "created": store.now(), "kind": report.kind, "subject": report.subject, "issued_to": email, "sha256": sha, "signature": signature,
                      "issued_name": name, "issued_org": org, "scope": scope})
    return rid, PdfRenderer(report, {"name": name, "org": org, "role": role, "email": email}, rid, sha, signature, when).render()


# ---- the three kinds of report, built from stored records -------------------------------------------------------------------------------
def _answers(by: dict) -> dict:
    return {"scam": by.get("scam", 0), "suspicious": by.get("suspicious", 0), "genuine": by.get("looks_genuine", 0) + by.get("genuine", 0), "unsure": by.get("cant_tell", 0)}


def case_file(code: str, kind: str, operator: str = "") -> ReportBuilder:
    rows = store.checks_with_number(code) if kind == "number" else store.checks_with_link(code)
    if operator:
        rows = [r for r in rows if store.in_scope(store.get_check(r["id"]), operator)]
    files = [w for w in store.watch_list(operator) if w["code"] == code and w["kind"] == kind]
    from .timeline import Timeline
    tl = Timeline.of([r["created"] for r in rows])
    what = "phone number" if kind == "number" else "link"
    rep = ReportBuilder("case_file", "Case file", f"{what.capitalize()} {code}", "Fraud investigation")
    rep.heading("What this file is about")
    rep.lead(f"This file gathers everything CheckAm holds about one {what}. People have asked CheckAm about it {len(rows)} time{'s' if len(rows) != 1 else ''}"
             + (f", first on {tl.first_seen.isoformat()} and most recently on {tl.last_seen.isoformat()}." if tl.first_seen and tl.last_seen else "."))
    rep.tiles([("Times people asked about it", len(rows)), ("In the last 7 days", tl.recent(7)), ("In the 7 days before that", tl.before_that(7))])
    rep.facts([("Subject", code + (" (CheckAm code for a phone number, the real number is not kept)" if kind == "number" else "")), ("First seen", tl.first_seen.isoformat() if tl.first_seen else "not seen yet"),
               ("Last seen", tl.last_seen.isoformat() if tl.last_seen else "not seen yet")])
    rep.heading("What the fraud team has done")
    rep.table(["Operator", "Status", "Priority", "Note", "Updated", "By"],
              [[(w["operator"] or "all").upper(), w["status"].capitalize(), (w.get("priority") or "normal").capitalize(), w["note"], w["updated"][:10], short_name(w["updated_by"].split("@")[0])] for w in files],
              [0.11, 0.14, 0.11, 0.34, 0.14, 0.16])
    rep.heading("The messages people asked about")
    rep.table(["Date", "Answer given", "Message (personal details hidden)"], [[r["created"][:10], ANSWER.get(r["verdict"], r["verdict"]), r["masked_text"][:300]] for r in sorted(rows, key=lambda r: r["created"])], [0.14, 0.17, 0.69])
    rep.note("Each line is one answer CheckAm gave to one person about one message. Several lines for the same number show that it is in use. They do not prove who holds it.")
    return rep


def check_report(check_id: str) -> ReportBuilder | None:
    c = store.check_detail(check_id)
    if not c:
        return None
    conf = round((c["confidence"] or 0) * 100)
    rep = ReportBuilder("check", "Record of one check", f"Check {check_id}", "Evidence file")
    rep.heading("What happened")
    rep.lead(f"On {c['created'][:10]} a person asked CheckAm about a message. CheckAm answered: {ANSWER.get(c['verdict'], c['verdict'])}.")
    rep.facts([("Check number", c["id"]), ("Date and time", c["created"].replace("T", " ")[:16]), ("Answer given", ANSWER.get(c["verdict"], c["verdict"])), ("How sure CheckAm was", f"{conf}%"),
               ("Language of the message", {"en": "English", "fr": "French", "pcm": "Pidgin"}.get(c["language"], c["language"])), ("How it arrived", "A photo or screenshot" if (c.get("channel") or "text") == "image" else "Pasted text"),
               ("Operator named in the message", access.OPERATOR_NAMES.get(c.get("operator") or "other", "Other")), ("Kind of scheme", plain(c.get("scheme") or "none identified")),
               ("Amount the message asked for", fcfa(c["amount_fcfa"]) if c.get("amount_fcfa") else "no amount")])
    rep.heading("The message")
    rep.text(c["masked_text"])
    rep.heading("Numbers and links in it")
    rep.table(["Kind", "What it is"], [["Phone number", f"CheckAm code {n}"] for n in c["numbers"]] + [["Link", h] for h in c["links"]], [0.25, 0.75])
    rep.note("The message is held only with personal details hidden. The signed answer given to the person can be confirmed from its own check page.")
    return rep


def period(days: int, operator: str = "") -> ReportBuilder:
    a = store.analytics(days=days, operator=operator)
    ans = _answers(a["by_verdict"])
    flagged = ans["scam"] + ans["suspicious"]
    name = access.OPERATOR_NAMES.get(operator, operator.upper()) if operator else "All operators"
    rep = ReportBuilder("period", f"{name} fraud summary" if operator else "National fraud summary", f"The last {days} days. Scope: {name}",
                        f"{name} fraud team" if operator else "Authority and desk briefing")
    pct = round(100 * flagged / a["total"]) if a["total"] else 0
    top_scheme = plain(a["top_types"][0]["key"]) if a["top_types"] else ""
    rep.heading("In short")
    if not a["total"]:
        rep.lead(f"No one asked CheckAm about a message that concerns {name if operator else 'any operator'} in the last {days} days.")
    else:
        rep.lead(f"In the last {days} days people asked CheckAm about {a['total']:,} message{'s' if a['total'] != 1 else ''}"
                 + (f" that concern {name}" if operator else "") + f". {flagged:,} of them ({pct}%) were scams or looked risky."
                 + (f" The most common kind of scheme was: {top_scheme.lower()}." if top_scheme else "")
                 + (f" Together the flagged messages asked for {fcfa(a['kept_fcfa'])}. This is the amount asked, not money lost." if a["kept_fcfa"] else ""))
    rep.tiles([("Messages checked", f"{a['total']:,}"), ("Scams or risky", f"{flagged:,}"), ("Amount scammers asked for", fcfa(a["kept_fcfa"])),
               ("Answered as a scam", f"{ans['scam']:,}"), ("Answered be careful", f"{ans['suspicious']:,}"), ("Public alerts showing", f"{a['alerts']:,}")])
    rep.heading("How the answers were split")
    rep.bars([("Scam", ans["scam"]), ("Be careful", ans["suspicious"]), ("Looks genuine", ans["genuine"]), ("Could not tell", ans["unsure"])], "amber")
    days_tbl: dict[str, int] = {}
    for r in a["by_day"]:
        if r["verdict"] in ("scam", "suspicious"):
            days_tbl[r["day"]] = days_tbl.get(r["day"], 0) + r["n"]
    rep.heading("Scams and risky messages, day by day")
    rep.bars(sorted(days_tbl.items())[-14:], "red")
    rep.heading("Kinds of scheme seen")
    rep.table(["Kind of scheme", "Messages"], [[plain(x["key"]), x["n"]] for x in a["top_types"]], [0.75, 0.25])
    rep.heading("Numbers reported most often")
    rep.text("Phone numbers are never printed. Each is shown as a CheckAm code that always stands for the same number.")
    rep.table(["Code for the number", "Times reported"], [[x["key"], x["n"]] for x in a["top_numbers"]], [0.75, 0.25])
    if not operator:
        rep.heading("Operator by operator")
        rep.table(["Operator", "Messages checked", "Scams or risky"], [[access.OPERATOR_NAMES.get(k, k), v["checks"], v["flagged"]] for k, v in a["by_operator"].items()], [0.5, 0.25, 0.25])
    rep.note("These figures come from messages that people chose to check. They show what is reaching people who check. They are not the full size of fraud in Cameroon.")
    return rep
