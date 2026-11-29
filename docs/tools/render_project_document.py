"""Rebuild the project document from its source.

    python docs/tools/render_project_document.py            writes docs/CheckAm_Project_Document.docx and .pdf
    python docs/tools/render_project_document.py --import X imports the contents of an existing .docx into the source (done once)

The text lives in docs/source/project_document.json; the look comes from docs/source/template.docx. LibreOffice makes the PDF."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from docmodel import Renderer, import_docx, load_source, save_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "source" / "project_document.json"
TEMPLATE = ROOT / "source" / "template.docx"
SOFFICE = Path(r"C:\Program Files\LibreOffice\program\soffice.exe")


def render(out_dir: Path = ROOT) -> Path:
    meta, blocks = load_source(SOURCE)
    r = Renderer(TEMPLATE, SOURCE.parent)
    for b in blocks:
        r.block(b)
    docx_path = out_dir / "CheckAm_Project_Document.docx"
    r.save(docx_path)
    if SOFFICE.exists():
        subprocess.run([str(SOFFICE), "--headless", "--convert-to", "pdf", "--outdir", str(out_dir), str(docx_path)], capture_output=True, timeout=240)
    return docx_path


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--import":
        save_source(SOURCE, {"title": "CheckAm Project Document"}, import_docx(Path(sys.argv[2]), SOURCE.parent / "images"))
        print("imported", SOURCE)
    else:
        print("wrote", render())
