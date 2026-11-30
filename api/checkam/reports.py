"""Signed PDF reports for audits, legal files and authorities.

A Report is built from content blocks (heading, paragraph, key facts, table) by a ReportBuilder and drawn by one PdfStyle, so every
report has the same look: a cover with the document number, numbered headings, tables that repeat their header across pages, a page
footer with the document number and page count, and an integrity page. The integrity page carries a SHA-256 of the content, a
signature made with the service key, and an address where anyone can confirm the document is genuine and unchanged. Each issued
report is recorded (who asked, when, what for, the hash) so that confirmation does not depend on holding the file.

Three kinds exist: a case file for one number or link, a single check with its signed answer, and a period summary."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle)
from xml.sax.saxutils import escape

from . import config, store

INK = colors.HexColor("#0f1620")
AMBER = colors.HexColor("#c77d00")
GREY = colors.HexColor("#586373")
LINE = colors.HexColor("#cbc4b5")
TINT = colors.HexColor("#f5f3ee")
VERIFY_BASE = "https://checkam.me/verify/report/"


@dataclass
class Block:
    kind: str                      # heading | text | facts | table | note
    text: str = ""
    rows: list = field(default_factory=list)
    widths: list | None = None


class ReportBuilder:
    """Collects what a report says. It knows nothing about how a page looks."""

    def __init__(self, kind: str, title: str, subject: str, audience: str = ""):
        self.kind, self.title, self.subject, self.audience = kind, title, subject, audience
        self.blocks: list[Block] = []

    def heading(self, text: str) -> "ReportBuilder":
        self.blocks.append(Block("heading", text))
        return self

    def text(self, text: str) -> "ReportBuilder":
        self.blocks.append(Block("text", text))
        return self

    def note(self, text: str) -> "ReportBuilder":
        self.blocks.append(Block("note", text))
        return self

    def facts(self, pairs: list[tuple[str, str]]) -> "ReportBuilder":
        self.blocks.append(Block("facts", rows=[[k, "" if v is None else str(v)] for k, v in pairs]))
        return self

    def table(self, header: list[str], rows: list[list], widths: list[float] | None = None) -> "ReportBuilder":
        self.blocks.append(Block("table", rows=[header] + [["" if c is None else str(c) for c in r] for r in rows], widths=widths))
        return self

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
        self.h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=INK, spaceBefore=14, spaceAfter=6)
        self.body = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=14, textColor=INK, alignment=TA_LEFT, spaceAfter=6)
        self.small = ParagraphStyle("small", parent=self.body, fontSize=8, leading=11, textColor=GREY)
        self.cell = ParagraphStyle("cell", parent=self.body, fontSize=8.5, leading=11, spaceAfter=0)
        self.cellb = ParagraphStyle("cellb", parent=self.cell, fontName="Helvetica-Bold")
        self.head = ParagraphStyle("head", parent=self.cell, fontName="Helvetica-Bold", textColor=colors.white)
        self.note = ParagraphStyle("note", parent=self.body, fontSize=8.5, leading=12, textColor=GREY, leftIndent=8, borderPadding=6, backColor=TINT)
        self.cover_title = ParagraphStyle("ct", fontName="Helvetica-Bold", fontSize=26, leading=31, textColor=INK, spaceAfter=10)
        self.cover_sub = ParagraphStyle("cs", fontName="Helvetica", fontSize=12, leading=17, textColor=GREY, spaceAfter=4)


class PdfRenderer:
    def __init__(self, report: ReportBuilder, issued_to: str, report_id: str, sha: str, signature: str, when: str):
        self.r, self.who, self.id, self.sha, self.sig, self.when = report, issued_to, report_id, sha, signature, when
        self.s = PdfStyle()

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(LINE)
        canvas.line(18 * mm, 15 * mm, A4[0] - 18 * mm, 15 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(18 * mm, 10.5 * mm, f"CheckAm  |  {self.r.title}  |  {self.id}")
        canvas.drawRightString(A4[0] - 18 * mm, 10.5 * mm, f"Page {doc.page}")
        canvas.restoreState()

    def _cover(self, canvas, doc):
        canvas.saveState()
        canvas.setFillColor(INK)
        canvas.rect(0, A4[1] - 14 * mm, A4[0], 14 * mm, stroke=0, fill=1)
        canvas.setFillColor(AMBER)
        canvas.rect(0, A4[1] - 15.5 * mm, A4[0], 1.5 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 11)
        canvas.drawString(18 * mm, A4[1] - 9 * mm, "CheckAm")
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 9 * mm, "Fraud intelligence for Cameroon")
        canvas.restoreState()

    def _table(self, b: Block):
        s = self.s
        data = [[Paragraph(escape(c), s.head) for c in b.rows[0]]] + [[Paragraph(escape(c), s.cell) for c in row] for row in b.rows[1:]]
        width = A4[0] - 36 * mm
        cols = [width * w for w in b.widths] if b.widths else [width / len(b.rows[0])] * len(b.rows[0])
        t = Table(data, colWidths=cols, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), INK), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TINT]),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        return t

    def _facts(self, b: Block):
        s = self.s
        data = [[Paragraph(escape(k), s.cellb), Paragraph(escape(v), s.cell)] for k, v in b.rows]
        width = A4[0] - 36 * mm
        t = Table(data, colWidths=[width * 0.3, width * 0.7])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        return t

    def render(self) -> bytes:
        s, r = self.s, self.r
        buf = io.BytesIO()
        doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=24 * mm, bottomMargin=22 * mm,
                              title=r.title, author="CheckAm", subject=r.subject)
        frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f")
        doc.addPageTemplates([PageTemplate(id="cover", frames=[frame], onPage=self._cover), PageTemplate(id="body", frames=[frame], onPage=self._footer)])
        flow = [Spacer(1, 38 * mm), Paragraph(escape(r.title), s.cover_title), Paragraph(escape(r.subject), s.cover_sub), Spacer(1, 10 * mm)]
        flow.append(self._facts(Block("facts", rows=[["Document number", self.id], ["Issued", self.when], ["Issued to", self.who], ["Prepared for", r.audience or "Official use"]])))
        flow += [Spacer(1, 10 * mm), Paragraph("This document is generated from CheckAm records and is signed. Anyone can confirm that it is genuine and unchanged "
                                               f"at {VERIFY_BASE}{self.id}?sha=(the content hash printed on the last page).", s.small)]
        from reportlab.platypus.doctemplate import NextPageTemplate
        flow += [NextPageTemplate("body"), PageBreak()]
        n = 0
        for b in r.blocks:
            if b.kind == "heading":
                n += 1
                flow.append(Paragraph(f"{n}. {escape(b.text)}", s.h1))
            elif b.kind == "text":
                flow.append(Paragraph(escape(b.text), s.body))
            elif b.kind == "note":
                flow.append(Paragraph(escape(b.text), s.note))
                flow.append(Spacer(1, 4))
            elif b.kind == "facts":
                flow.append(self._facts(b))
                flow.append(Spacer(1, 6))
            elif b.kind == "table" and len(b.rows) > 1:
                flow.append(self._table(b))
                flow.append(Spacer(1, 8))
            elif b.kind == "table":
                flow.append(Paragraph("Nothing to list.", s.small))
        flow.append(KeepTogether([
            Paragraph("Integrity", s.h1),
            self._facts(Block("facts", rows=[["Document number", self.id], ["Content SHA-256", self.sha], ["Verification code", self.sig], ["Confirm at", f"{VERIFY_BASE}{self.id}?sha={self.sha}"]])),
            Spacer(1, 6),
            Paragraph("The content hash and the code are recorded when the report is issued. A copy that differs in any character will not match the record. "
                      "Phone numbers appear only as CheckAm codes and messages only in masked form; no personal data is printed that the system does not hold.", s.small)]))
        doc.build(flow)
        return buf.getvalue()


def issue(report: ReportBuilder, who: str) -> tuple[str, bytes]:
    """Record the report as issued and draw it. Returns its number and the PDF."""
    rid = "R-" + secrets.token_hex(5).upper()
    sha = report.content_hash()
    when = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")
    signature = sign(rid, sha)
    store.report_add({"id": rid, "created": store.now(), "kind": report.kind, "subject": report.subject, "issued_to": who, "sha256": sha, "signature": signature})
    return rid, PdfRenderer(report, who, rid, sha, signature, when).render()


# ---- the three kinds of report, built from stored records -------------------------------------------------------------------------------
def case_file(code: str, kind: str, operator: str = "") -> ReportBuilder:
    rows = store.checks_with_number(code) if kind == "number" else store.checks_with_link(code)
    if operator:
        rows = [r for r in rows if (store.get_check(r["id"]) or {}).get("operator") == operator]
    files = [w for w in store.watch_list(operator) if w["code"] == code and w["kind"] == kind]
    from .timeline import Timeline
    tl = Timeline.of([r["created"] for r in rows])
    rep = ReportBuilder("case_file", "Case file", f"{'Number code' if kind == 'number' else 'Link'} {code}", "Fraud investigation file")
    rep.heading("Summary")
    rep.facts([("Subject", code), ("Kind", "Phone number (as a CheckAm code)" if kind == "number" else "Link"), ("Citizen checks", len(rows)),
               ("First seen", tl.first_seen.isoformat() if tl.first_seen else "not seen"), ("Last seen", tl.last_seen.isoformat() if tl.last_seen else "not seen"),
               ("Last 7 days", tl.recent(7)), ("The 7 days before", tl.before_that(7))])
    rep.heading("Status and notes")
    rep.table(["Operator", "Status", "Note", "Updated", "By"], [[w["operator"], w["status"], w["note"], w["updated"][:16], w["updated_by"]] for w in files], [0.12, 0.14, 0.4, 0.19, 0.15])
    rep.heading("Citizen checks")
    rep.table(["Date", "Answer", "Masked message"], [[r["created"][:16].replace("T", " "), r["verdict"], r["masked_text"][:300]] for r in sorted(rows, key=lambda r: r["created"])], [0.18, 0.14, 0.68])
    rep.note("A check is an answer given to one person about one message. Several checks of the same number show that it is in use, they do not prove who holds it.")
    return rep


def check_report(check_id: str) -> ReportBuilder | None:
    c = store.check_detail(check_id)
    if not c:
        return None
    rep = ReportBuilder("check", "Check record", f"Check {check_id}", "Evidence file")
    rep.heading("The check")
    rep.facts([("Check", c["id"]), ("Date", c["created"]), ("Answer", c["verdict"]), ("Confidence", f"{round((c['confidence'] or 0) * 100)}%"), ("Language", c["language"]),
               ("Channel", c.get("channel") or "text"), ("Operator named", c.get("operator") or "other"), ("Kind of scheme", c.get("scheme") or "none identified"),
               ("Amount demanded (FCFA)", c.get("amount_fcfa") or "none")])
    rep.heading("Masked message")
    rep.text(c["masked_text"])
    rep.heading("Numbers and links found")
    rep.table(["Kind", "Value"], [["number code", n] for n in c["numbers"]] + [["link", h] for h in c["links"]], [0.25, 0.75])
    rep.note("The message is held only in masked form. The signed answer given to the person can be confirmed at the address on the last page of the original check.")
    return rep


def period(days: int, operator: str = "") -> ReportBuilder:
    a = store.analytics(days=days, operator=operator)
    who = operator.upper() if operator else "all operators"
    rep = ReportBuilder("period", "Fraud summary", f"Last {days} days, {who}", "Authority or operator briefing")
    rep.heading("Totals")
    rep.facts([("Checks", a["total"]), ("Answered scam", a["by_verdict"].get("scam", 0)), ("Answered suspicious", a["by_verdict"].get("suspicious", 0)),
               ("Answered looks genuine", a["by_verdict"].get("genuine", 0)), ("Amount demanded in flagged messages (FCFA)", a["kept_fcfa"]), ("Public alerts published", a["alerts"])])
    rep.heading("By day")
    days_tbl: dict[str, dict[str, int]] = {}
    for r in a["by_day"]:
        days_tbl.setdefault(r["day"], {})[r["verdict"]] = r["n"]
    rep.table(["Day", "Scam", "Suspicious", "Genuine"], [[d, v.get("scam", 0), v.get("suspicious", 0), v.get("genuine", 0)] for d, v in sorted(days_tbl.items(), reverse=True)], [0.3, 0.2, 0.25, 0.25])
    rep.heading("Most reported number codes")
    rep.table(["Code", "Reports"], [[x["key"], x["n"]] for x in a["top_numbers"]], [0.7, 0.3])
    rep.heading("Kinds of scheme")
    rep.table(["Kind", "Checks"], [[x["key"], x["n"]] for x in a["top_types"]], [0.7, 0.3])
    if not operator:
        rep.heading("By operator")
        rep.table(["Operator", "Checks", "Flagged"], [[k, v["checks"], v["flagged"]] for k, v in a["by_operator"].items()], [0.5, 0.25, 0.25])
    rep.note("Figures are counted from checks people chose to make. They show what is reaching people who check, not the full size of fraud in Cameroon.")
    return rep
