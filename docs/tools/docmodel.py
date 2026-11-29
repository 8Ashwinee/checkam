"""The project document as data, and the two ways across: a Word file into the data (import) and the data into a Word file (render).

The data in docs/source/project_document.json is the single source of truth. Nobody edits the Word file by hand and nobody patches the
last output: change the JSON, run render_project_document.py, and the .docx and the PDF are rebuilt from it. The Word file only
supplies the look: styles, page setup, header, watermark and the table designs."""
import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import docx
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Emu, Pt, RGBColor
from docx.table import Table
from docx.text.paragraph import Paragraph

CODE_FONT = "Consolas"

# names of files, tests, settings, routes and commands are set in a fixed-width font wherever they appear
CODE_TOKEN = re.compile(
    r"(\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"
    r"|\btest_[a-z0-9_]+\b"
    r"|\b(?:api|engines|web|data|evals|docs)/[\w./-]+"
    r"|\b[\w-]+\.(?:py|json|ts|tsx|md)\b"
    r"|\b(?:GET|POST) /[\w/{}.-]+(?:, /[\w/{}.-]+)*"
    r"|(?<![\w])/(?:health|check|run|alerts|receipts|traces|stats|analyst|auth|telegram|admin)[\w/{}.-]*"
    r"|docker (?:build|run) [^.;]*?checkam(?: \.)?)")

PARAGRAPH_ATTRS = {"spacing": ("before", "after", "line", "lineRule"), "ind": ("left", "hanging", "firstLine", "right")}


# ------------------------------------------------------------------------------------------------- the model
@dataclass
class Segment:
    text: str
    bold: bool = False
    italic: bool = False
    size: float | None = None     # points, only when set directly
    color: str | None = None      # hex, only when set directly

    def key(self):
        return (self.bold, self.italic, self.size, self.color)

    def to_json(self):
        return {"t": self.text, **({"b": True} if self.bold else {}), **({"i": True} if self.italic else {}),
                **({"s": self.size} if self.size else {}), **({"c": self.color} if self.color else {})}

    @classmethod
    def from_json(cls, v):
        return cls(v["t"], v.get("b", False), v.get("i", False), v.get("s"), v.get("c"))


def _plain(segs: list[Segment]) -> bool:
    return all(not (s.bold or s.italic or s.size or s.color) for s in segs)


def _pack(segs: list[Segment]):
    return "".join(s.text for s in segs) if _plain(segs) else [s.to_json() for s in segs]


def _unpack(value) -> list[Segment]:
    return [Segment(value)] if isinstance(value, str) else [Segment.from_json(v) for v in value]


@dataclass
class Block:
    kind: str                       # heading1, heading2, para, list, table, blank, pagebreak, image
    style: str = "Normal"
    segments: list[Segment] = field(default_factory=list)
    fmt: dict = field(default_factory=dict)      # direct paragraph formatting: align, spacing, indents, keep_next
    list_ref: tuple[int, int] | None = None     # (numId, level) for list items
    image: str = ""                 # picture file, relative to the source folder
    alt: str = ""
    size: tuple[int, int] = ()      # picture width and height in EMU
    widths: list[int] = field(default_factory=list)   # table column widths in twips
    cell_size: float | None = None  # the text size of the table's cells; a cell only names a size that differs
    rows: list[list[list[list[Segment]]]] = field(default_factory=list)  # table: rows -> cells -> paragraphs -> segments

    def to_json(self) -> dict:
        out: dict = {"kind": self.kind}
        if self.style != "Normal":
            out["style"] = self.style
        if self.segments:
            out["text"] = _pack(self.segments)
        if self.fmt:
            out["fmt"] = self.fmt
        if self.list_ref:
            out["list"] = list(self.list_ref)
        if self.image:
            out["image"], out["alt"], out["size"] = self.image, self.alt, list(self.size)
        if self.kind == "table":
            out["widths"] = self.widths
            if self.cell_size:
                out["cell_size"] = self.cell_size
            out["rows"] = [[[_pack(p) for p in cell] for cell in row] for row in self.rows]
        return out

    @classmethod
    def from_json(cls, d: dict) -> "Block":
        b = cls(kind=d["kind"], style=d.get("style", "Normal"), segments=_unpack(d["text"]) if "text" in d else [], fmt=d.get("fmt", {}))
        if "list" in d:
            b.list_ref = tuple(d["list"])
        if "image" in d:
            b.image, b.alt, b.size = d["image"], d.get("alt", ""), tuple(d["size"])
        if d["kind"] == "table":
            b.widths = d["widths"]
            b.cell_size = d.get("cell_size")
            b.rows = [[[_unpack(p) for p in cell] for cell in row] for row in d["rows"]]
        return b


# ------------------------------------------------------------------------------------------------- Word into data
def _segments(par: Paragraph) -> list[Segment]:
    """The text of a paragraph in runs of equal look. Fixed-width styling is a rendering rule, not data."""
    out: list[Segment] = []
    for r in par.runs:
        if not r.text:
            continue
        code = (r.font.name or "") == CODE_FONT
        color = str(r.font.color.rgb) if (not code and r.font.color is not None and r.font.color.type is not None and r.font.color.rgb is not None) else None
        s = Segment(r.text, bool(r.bold), bool(r.italic), None if code or r.font.size is None else r.font.size.pt, color)
        if out and out[-1].key() == s.key():
            out[-1].text += s.text
        else:
            out.append(s)
    return out


def _format(par: Paragraph) -> dict:
    """Direct paragraph formatting, as far as the document uses it."""
    out: dict = {}
    pPr = par._element.pPr
    if pPr is None:
        return out
    for tag, names in PARAGRAPH_ATTRS.items():
        el = pPr.find(qn(f"w:{tag}"))
        if el is not None:
            vals = {n: el.get(qn(f"w:{n}")) for n in names if el.get(qn(f"w:{n}")) is not None}
            if vals:
                out[tag] = vals
    jc = pPr.find(qn("w:jc"))
    if jc is not None:
        out["align"] = jc.get(qn("w:val"))
    bdr = pPr.find(qn("w:pBdr"))
    if bdr is not None:
        out["border"] = {c.tag.split("}")[1]: {k.split("}")[1]: v for k, v in c.attrib.items()} for c in bdr}
    if pPr.find(qn("w:keepNext")) is not None:
        out["keep_next"] = True
    if pPr.find(qn("w:pageBreakBefore")) is not None:
        out["page_break_before"] = True
    return out


def _list_ref(par: Paragraph) -> tuple[int, int] | None:
    pPr = par._element.pPr
    if pPr is None or pPr.numPr is None:
        return None
    num, lvl = pPr.numPr.numId, pPr.numPr.ilvl
    return (int(num.val) if num is not None else 0, int(lvl.val) if lvl is not None else 0)


def normalise_table(tb: Block) -> None:
    """The most common size in a table becomes its cell size, so cells that have it need not name it (and new cells inherit it)."""
    sizes = [s.size for row in tb.rows for cell in row for par in cell for s in par if s.size]
    if not sizes:
        return
    tb.cell_size = max(set(sizes), key=sizes.count)
    for row in tb.rows:
        for cell in row:
            for par in cell:
                for s in par:
                    if s.size == tb.cell_size:
                        s.size = None


def import_docx(path: Path, images_dir: Path | None = None) -> list[Block]:
    d = docx.Document(str(path))
    blocks: list[Block] = []
    for child in d.element.body.iterchildren():
        tag = child.tag.split("}")[1]
        if tag == "p":
            p = Paragraph(child, d)
            if p._element.xpath('.//w:br[@w:type="page"]'):
                blocks.append(Block("pagebreak"))
                continue
            fmt = _format(p)
            if p._element.xpath(".//w:drawing") and images_dir is not None:
                blip = p._element.xpath(".//a:blip/@r:embed")[0]
                part = d.part.related_parts[blip]
                docpr = p._element.xpath(".//wp:docPr")[0]
                name = f"{docpr.get('name') or 'image'}.{part.partname.ext or 'png'}"
                images_dir.mkdir(parents=True, exist_ok=True)
                (images_dir / name).write_bytes(part.blob)
                ext_el = p._element.xpath(".//wp:extent")[0]
                blocks.append(Block("image", fmt=fmt, image=f"images/{name}", alt=docpr.get("descr") or "", size=(int(ext_el.get("cx")), int(ext_el.get("cy")))))
                continue
            segs = _segments(p)
            style = p.style.name
            if not segs:
                blocks.append(Block("blank", fmt=fmt))
            elif style == "Heading 1":
                blocks.append(Block("heading1", "Heading 1", segs, fmt))
            elif style == "Heading 2":
                blocks.append(Block("heading2", "Heading 2", segs, fmt))
            elif _list_ref(p):
                blocks.append(Block("list", style, segs, fmt, list_ref=_list_ref(p)))
            else:
                blocks.append(Block("para", style, segs, fmt))
        elif tag == "tbl":
            t = Table(child, d)
            grid = [int(g.get(qn("w:w"))) for g in child.tblGrid.findall(qn("w:gridCol"))]
            tb = Block("table", widths=grid, rows=[[[_segments(p) for p in cell.paragraphs] for cell in row.cells] for row in t.rows])
            normalise_table(tb)
            blocks.append(tb)
    return blocks


# ------------------------------------------------------------------------------------------------- data into Word
def _add_runs(par: Paragraph, segs: list[Segment], default_size: float | None = None) -> None:
    for s in segs:
        if default_size and not s.size:
            s = Segment(s.text, s.bold, s.italic, default_size, s.color)
        pieces, pos = [], 0
        for m in CODE_TOKEN.finditer(s.text):
            if m.start() > pos:
                pieces.append((s.text[pos:m.start()], False))
            pieces.append((m.group(0), True))
            pos = m.end()
        if pos < len(s.text):
            pieces.append((s.text[pos:], False))
        for text, code in pieces or [(s.text, False)]:
            r = par.add_run(text)
            r.bold, r.italic = s.bold or None, s.italic or None
            if s.size:
                r.font.size = Pt(s.size)
            if s.color:
                r.font.color.rgb = RGBColor.from_string(s.color)
            if code:
                r.font.name = CODE_FONT
                r._element.rPr.rFonts.set(qn("w:eastAsia"), CODE_FONT)
                r.font.size = Pt(max(8.5, (s.size or 10.5) - 1))


def _clear(par: Paragraph) -> None:
    for r in list(par.runs):
        r._element.getparent().remove(r._element)


def _build_ppr(p_el, list_ref, fmt: dict) -> None:
    """The paragraph's properties in the order Word's schema requires: keep, page break, list, border, spacing, indents, alignment."""
    fmt = fmt or {}
    if not (list_ref or fmt):
        return
    pPr = p_el.get_or_add_pPr()
    if fmt.get("keep_next"):
        pPr.append(OxmlElement("w:keepNext"))
    if fmt.get("page_break_before"):
        pPr.append(OxmlElement("w:pageBreakBefore"))
    if list_ref:
        numPr = OxmlElement("w:numPr")
        ilvl, numId = OxmlElement("w:ilvl"), OxmlElement("w:numId")
        ilvl.set(qn("w:val"), str(list_ref[1]))
        numId.set(qn("w:val"), str(list_ref[0]))
        numPr.append(ilvl)
        numPr.append(numId)
        pPr.append(numPr)
    if "border" in fmt:
        bdr = OxmlElement("w:pBdr")
        for side, attrs in fmt["border"].items():
            el = OxmlElement(f"w:{side}")
            for k, v in attrs.items():
                el.set(qn(f"w:{k}"), v)
            bdr.append(el)
        pPr.append(bdr)
    for tag in ("spacing", "ind"):
        if tag in fmt:
            el = OxmlElement(f"w:{tag}")
            for k, v in fmt[tag].items():
                el.set(qn(f"w:{k}"), str(v))
            pPr.append(el)
    if "align" in fmt:
        jc = OxmlElement("w:jc")
        jc.set(qn("w:val"), fmt["align"])
        pPr.append(jc)


class Renderer:
    def __init__(self, template: Path, source_dir: Path | None = None):
        self.source_dir = Path(source_dir) if source_dir else Path(template).parent
        self.doc = docx.Document(str(template))
        body = self.doc.element.body
        self.protos: dict[int, tuple] = {}
        for t in self.doc.tables:
            n = len(t.rows[0].cells)
            if n not in self.protos and len(t.rows) > 1:
                self.protos[n] = (copy.deepcopy(t._tbl), copy.deepcopy(t.rows[0]._tr), copy.deepcopy(t.rows[1]._tr))
        self.sect = body.sectPr
        for child in list(body.iterchildren()):
            if child is not self.sect:
                body.remove(child)
        self.body = body

    def _append(self, el) -> None:
        self.sect.addprevious(el)

    def _new(self, style: str = "Normal", list_ref=None, fmt: dict | None = None) -> Paragraph:
        """A fresh paragraph: its style, its list position and only the direct formatting the data names."""
        el = OxmlElement("w:p")
        self._append(el)
        par = Paragraph(el, self.doc._body)
        if style != "Normal":
            par.style = style
        _build_ppr(el, list_ref, fmt)
        return par

    def block(self, b: Block) -> None:
        if b.kind == "pagebreak":
            par = self._new()
            par.add_run().add_break(docx.enum.text.WD_BREAK.PAGE)
        elif b.kind == "blank":
            self._new(fmt=b.fmt)
        elif b.kind == "image":
            par = self._new(fmt=b.fmt)
            par.add_run().add_picture(str(self.source_dir / b.image), width=Emu(b.size[0]), height=Emu(b.size[1]))
            for docpr in par._element.xpath(".//wp:docPr"):
                docpr.set("name", Path(b.image).stem)
                docpr.set("descr", b.alt)
                docpr.set("title", b.alt)
        elif b.kind == "table":
            self.table(b)
        else:
            par = self._new(b.style, b.list_ref, b.fmt)
            _add_runs(par, b.segments)

    def table(self, b: Block) -> None:
        n = len(b.rows[0])
        tbl_proto, head_tr, body_tr = self.protos[n]
        tbl = copy.deepcopy(tbl_proto)
        for tr in tbl.findall(qn("w:tr")):
            tbl.remove(tr)
        self._append(tbl)
        for ci, g in enumerate(tbl.tblGrid.findall(qn("w:gridCol"))):
            if ci < len(b.widths):
                g.set(qn("w:w"), str(b.widths[ci]))
        t = Table(tbl, self.doc._body)
        for ri, row in enumerate(b.rows):
            tbl.append(copy.deepcopy(head_tr if ri == 0 else body_tr))
            tr = t.rows[-1]
            for ci, (cell, paragraphs) in enumerate(zip(tr.cells, row)):
                if ci < len(b.widths):
                    tcW = cell._tc.get_or_add_tcPr().get_or_add_tcW()
                    tcW.type, tcW.w = "dxa", b.widths[ci]
                first = cell.paragraphs[0]
                proto = copy.deepcopy(first._element)
                for p in cell.paragraphs[1:]:
                    p._element.getparent().remove(p._element)
                _clear(first)
                _add_runs(first, paragraphs[0] if paragraphs else [], b.cell_size)
                last = first._element
                for segs in paragraphs[1:]:
                    el = copy.deepcopy(proto)
                    last.addnext(el)
                    par = Paragraph(el, first._parent)
                    _clear(par)
                    _add_runs(par, segs, b.cell_size)
                    last = el

    def save(self, path: Path) -> None:
        self.doc.save(str(path))


def load_source(path: Path) -> tuple[dict, list[Block]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return raw["meta"], [Block.from_json(x) for x in raw["blocks"]]


def save_source(path: Path, meta: dict, blocks: list[Block]) -> None:
    Path(path).write_text(json.dumps({"meta": meta, "blocks": [b.to_json() for b in blocks]}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
