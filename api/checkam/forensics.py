"""Screenshot tamper signals that can be measured, and the limits of each. Pillow and numpy only.

analyse(image_bytes) returns {"signals": [...], "score": 0..1, "confident": bool, "notes": [...]}. Every signal is a plain
statistical observation with a strength between 0 and 1. None of them proves a forgery, and a clean result proves nothing:
a careful forger (or a screenshot of a screenshot) leaves none of these traces. The score is a triage hint for an analyst,
`confident` is true only when two independent signals are both strong, and the caller must word anything shown to a citizen as
"this image shows signs of editing, check the SMS on the phone itself", never as "this is fake".

Signals
  exif_software   the file names an image editor in its Software tag, or its modified date differs from the capture date.
                  Strong evidence the file passed through an editor, weak evidence of a forgery (people crop and annotate).
  ela             error level analysis: re-save as JPEG (with the file's own quantisation tables when it has them) and compare.
                  A region that was pasted in and compressed fewer times than its surroundings leaves a different residual.
                  JPEG input only. Text edges leave residual by themselves, so the residual is divided by local edge energy.
  noise           local noise level (high-pass residual) of a patch that differs sharply from the rest of the image. A
                  digitally rendered number pasted on a camera or recompressed background is smoother than its surroundings.
  duplicate       copy-move: identical 16x16 blocks of textured content at many places that all share one shift vector.
                  Ordinary UI repeats (rows of identical icons, a list of equal rows) can trigger it.
  jpeg_grid       the 8x8 JPEG block grid is misaligned in a patch compared with the rest of the image, which happens when
                  content cut from another JPEG is pasted at an offset and the file is then saved losslessly or at high
                  quality. After a full lossy re-save of the whole image the grid is rewritten and this signal is blind.
  qtable          the quantisation tables are not the standard ones scaled by a quality factor (a hand-tuned encoder). Weak.

Not implemented: font and size consistency of the amount line (it needs layout knowledge of every wallet app).

What this cannot do: PNG screenshots carry no compression history, so ela, jpeg_grid and qtable are skipped for them and only
exif_software, noise and duplicate can speak. A screenshot of a screenshot, or one forwarded through WhatsApp (which recompresses),
erases most traces. The measured detection and false positive rates on synthetic images are in api/scripts/offline_forensics_eval.py
and reported in the worklog; they describe synthetic pastes only, not real forgeries."""
from __future__ import annotations

import io

import numpy as np
from PIL import ExifTags, Image

EDITORS = ("photoshop", "gimp", "canva", "picsart", "snapseed", "pixlr", "facetune", "lightroom", "paint.net", "photoscape",
           "affinity", "fotor", "befunky", "ibis paint", "photopea", "illustrator", "inshot", "vsco")
STD_LUMA = np.array([
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99], float)
CELL = 16


def _sig(name: str, strength: float, detail: str, where: list[int] | None = None) -> dict:
    s = {"name": name, "strength": round(float(min(1.0, max(0.0, strength))), 3), "detail": detail}
    if where:
        s["box"] = where  # x0, y0, x1, y1 in image pixels
    return s


def _gray(im: Image.Image) -> np.ndarray:
    return np.asarray(im.convert("L"), dtype=np.float32)


def _cells(a: np.ndarray, size: int = CELL) -> np.ndarray:
    h, w = (a.shape[0] // size) * size, (a.shape[1] // size) * size
    return a[:h, :w].reshape(h // size, size, w // size, size).mean(axis=(1, 3))


def _largest_blob(mask: np.ndarray) -> list[tuple[int, int]]:
    seen = np.zeros_like(mask, dtype=bool)
    best: list[tuple[int, int]] = []
    H, W = mask.shape
    for y in range(H):
        for x in range(W):
            if mask[y, x] and not seen[y, x]:
                stack, blob = [(y, x)], []
                seen[y, x] = True
                while stack:
                    cy, cx = stack.pop()
                    blob.append((cy, cx))
                    for ny, nx in ((cy + 1, cx), (cy - 1, cx), (cy, cx + 1), (cy, cx - 1)):
                        if 0 <= ny < H and 0 <= nx < W and mask[ny, nx] and not seen[ny, nx]:
                            seen[ny, nx] = True
                            stack.append((ny, nx))
                if len(blob) > len(best):
                    best = blob
    return best


def _box(blob: list[tuple[int, int]], size: int = CELL) -> list[int]:
    ys, xs = [b[0] for b in blob], [b[1] for b in blob]
    return [min(xs) * size, min(ys) * size, (max(xs) + 1) * size, (max(ys) + 1) * size]


def _z(v: np.ndarray) -> np.ndarray:
    med = np.median(v)
    mad = np.median(np.abs(v - med)) * 1.4826 + 0.05
    return (v - med) / mad


def exif_signal(im: Image.Image) -> dict | None:
    try:
        ex = im.getexif()
    except Exception:
        return None
    if not ex:
        return None
    named = {ExifTags.TAGS.get(k, k): v for k, v in ex.items()}
    try:
        named.update({ExifTags.TAGS.get(k, k): v for k, v in ex.get_ifd(0x8769).items()})
    except Exception:
        pass
    sw = str(named.get("Software", "")).lower()
    hit = next((e for e in EDITORS if e in sw), "")
    if hit:
        return _sig("exif_software", 0.6, f"the Software tag names an editor ({hit})")
    made, changed = str(named.get("DateTimeOriginal", "")), str(named.get("DateTime", ""))
    if made and changed and made != changed:
        return _sig("exif_software", 0.3, "the file's modified date differs from its capture date")
    return None


def ela_signal(im: Image.Image, jpeg: bool) -> dict | None:
    if not jpeg:
        return None
    rgb = im.convert("RGB")
    buf = io.BytesIO()
    layer = getattr(im, "layer", None) or [(1, 2, 2, 0)]
    sub = {(2, 2): 2, (2, 1): 1}.get((layer[0][1], layer[0][2]), 0)  # keep the file's own chroma subsampling
    # re-saving with the file's own tables changes nothing, so use a different quality: 95, or 80 for a file already above it
    t = np.array((getattr(im, "quantization", None) or {0: [16] * 64})[0], float)
    rgb.save(buf, "JPEG", quality=80 if t.mean() < 4 else 95, subsampling=sub)
    again = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
    # luminance only: coloured text leaves a chroma residual on every genuine screenshot
    diff = np.abs(_gray(rgb) - _gray(again))
    a = np.asarray(rgb, np.float32)
    gy = np.abs(np.diff(a, axis=0))[:, :-1].sum(axis=2)
    gx = np.abs(np.diff(a, axis=1))[:-1, :].sum(axis=2)
    edge = np.pad(gy + gx, ((0, 1), (0, 1)))
    cd, ce = _cells(diff), _cells(edge)
    # compare each cell only with cells of similar edge energy, so text is judged against text and flat against flat
    bins = np.quantile(ce, np.linspace(0, 1, 9)[1:-1])
    which = np.digitize(ce, bins)
    z = np.zeros_like(cd)
    for k in range(8):
        m = which == k
        if m.sum() >= 12:
            z[m] = _z(cd[m])
    mask = (z > 6) & (cd > 0.35)
    blob = _largest_blob(mask)
    if len(blob) < 3 or len(blob) > 0.35 * mask.size:
        return None
    return _sig("ela", 0.35 + 0.05 * min(len(blob), 10), f"{len(blob)} connected 16px cells recompress very differently from the rest", _box(blob))


def noise_signal(im: Image.Image) -> dict | None:
    g = _gray(im)
    lap = np.abs(4 * g[1:-1, 1:-1] - g[:-2, 1:-1] - g[2:, 1:-1] - g[1:-1, :-2] - g[1:-1, 2:])
    # noise is read where the image is flat; strong edges are text, not noise
    edge = np.abs(g[1:-1, 2:] - g[1:-1, :-2]) + np.abs(g[2:, 1:-1] - g[:-2, 1:-1])
    flat = edge < 12
    c_lap = _cells(np.where(flat, lap, 0.0))
    c_flat = _cells(flat.astype(np.float32))
    ok = c_flat > 0.6
    if ok.sum() < 30:
        return None
    level = np.where(ok, c_lap / np.maximum(c_flat, 1e-3), np.nan)
    med = float(np.median(level[ok]))
    if med < 0.8:
        return None  # an image that is flat everywhere (a rendered screenshot) has no noise to compare
    blob = _largest_blob(ok & (level < 0.55 * med))
    if len(blob) < 6 or len(blob) > 0.3 * ok.size:
        return None
    return _sig("noise", 0.3 + 0.04 * min(len(blob), 12), f"a patch of {len(blob)} cells is much smoother than the rest of the image", _box(blob))


def duplicate_signal(im: Image.Image) -> dict | None:
    g = _gray(im)
    H, W = g.shape
    B, step = 16, 2
    if H < B * 3 or W < B * 3:
        return None
    ii = np.pad(g, ((1, 0), (1, 0))).cumsum(0).cumsum(1)
    M = (ii[4:, 4:] - ii[:-4, 4:] - ii[4:, :-4] + ii[:-4, :-4]) / 16.0  # mean of the 4x4 square at every pixel
    win = np.lib.stride_tricks.sliding_window_view(M, (13, 13))[::step, ::step][:, :, ::4, ::4]  # (ny, nx, 4, 4)
    ny, nx = win.shape[:2]
    sigs = win.reshape(ny, nx, 16)
    spread = sigs.std(axis=2)
    keep = np.argwhere(spread >= 10)
    if len(keep) < 40:
        return None
    rows = np.round((sigs[keep[:, 0], keep[:, 1]] - sigs[keep[:, 0], keep[:, 1]].mean(axis=1, keepdims=True)) / 12.0).astype(np.int8)
    mix = np.random.default_rng(7).integers(1, 2**31, 16, dtype=np.int64)
    _, inv, counts = np.unique(rows.astype(np.int64) @ mix, return_inverse=True, return_counts=True)
    inv = inv.reshape(-1)
    groups: dict[int, list[int]] = {}
    for i, gid in enumerate(inv):
        if 2 <= counts[gid] <= 6:
            groups.setdefault(int(gid), []).append(i)
    votes: dict[tuple[int, int], list[tuple[int, int]]] = {}
    for idx in groups.values():
        for i in range(len(idx)):
            for j in range(i + 1, len(idx)):
                (y1, x1), (y2, x2) = keep[idx[i]] * step, keep[idx[j]] * step
                dy, dx = int(y2 - y1), int(x2 - x1)
                if abs(dy) + abs(dx) >= 24:
                    votes.setdefault((dy, dx), []).append((int(y1), int(x1)))
    if not votes:
        return None
    shift, pts = max(votes.items(), key=lambda kv: len(kv[1]))
    if len(pts) < 40:
        return None
    ys, xs = [p[0] for p in pts], [p[1] for p in pts]
    area = ((max(xs) - min(xs)) // step + 1) * ((max(ys) - min(ys)) // step + 1)
    if len(pts) / area < 0.08:
        return None  # repeated letters scattered over a page are text, a copied region is a dense patch
    return _sig("duplicate", 0.35 + 0.01 * min(len(pts), 60), f"{len(pts)} textured blocks reappear shifted by {shift[1]},{shift[0]} px",
                [min(xs), min(ys), max(xs) + B, max(ys) + B])


def grid_signal(im: Image.Image, jpeg: bool) -> dict | None:
    if not jpeg:
        return None
    g = _gray(im)
    T = 64
    H, W = (g.shape[0] // T) * T, (g.shape[1] // T) * T
    offs: dict[tuple[int, int], tuple[int, int]] = {}
    for ty in range(H // T):
        for tx in range(W // T):
            t = g[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T]
            dx = np.abs(np.diff(t, axis=1)).mean(axis=0)  # difference between column c and c+1
            dy = np.abs(np.diff(t, axis=0)).mean(axis=1)
            sx = np.array([dx[np.arange(r, 63, 8)].mean() for r in range(8)])
            sy = np.array([dy[np.arange(r, 63, 8)].mean() for r in range(8)])
            if sx.max() - np.median(sx) < 0.4 or sy.max() - np.median(sy) < 0.4:
                continue  # no visible block edges in this tile
            offs[(ty, tx)] = (int(sy.argmax()), int(sx.argmax()))
    if len(offs) < 12:
        return None
    vals = list(offs.values())
    mode = max(set(vals), key=vals.count)
    odd = [k for k, v in offs.items() if v != mode]
    if len(odd) < 3 or len(odd) > 0.4 * len(offs):
        return None
    ys, xs = [k[0] for k in odd], [k[1] for k in odd]
    return _sig("jpeg_grid", 0.3 + 0.03 * min(len(odd), 10), f"{len(odd)} of {len(offs)} tiles sit on a different 8x8 block grid",
                [min(xs) * T, min(ys) * T, (max(xs) + 1) * T, (max(ys) + 1) * T])


def qtable_signal(im: Image.Image, jpeg: bool) -> dict | None:
    q = getattr(im, "quantization", None) if jpeg else None
    if not q or 0 not in q:
        return None
    t = np.array(q[0], float)
    best = 1e9
    for quality in range(1, 101):
        scale = 5000 / quality if quality < 50 else 200 - 2 * quality
        std = np.clip(np.floor((STD_LUMA * scale + 50) / 100), 1, 255)
        best = min(best, float(np.abs(std - t).mean()))
    if best > 1.5:
        return _sig("qtable", 0.15, "the quantisation tables do not match a standard encoder at any quality")
    return None


def analyse(data: bytes) -> dict:
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
    except Exception:
        return {"signals": [], "score": 0.0, "confident": False, "notes": ["not a readable image"]}
    jpeg = (im.format or "").upper() in ("JPEG", "MPO")
    # work on a bounded size so a large photo cannot hold up a request; shrinking would blur the traces, so crop instead
    work = im if max(im.size) <= 1600 else im.crop((0, 0, min(im.width, 1600), min(im.height, 1600)))
    notes = [] if jpeg else ["not a JPEG: compression-history signals were skipped"]
    found = [s for s in (exif_signal(im), ela_signal(work, jpeg), noise_signal(work), duplicate_signal(work), grid_signal(work, jpeg), qtable_signal(im, jpeg)) if s]
    if not jpeg:
        # measured on 40 synthetic PNGs: repeated blocks flagged 20 percent of the clean ones and 15 percent of the pasted ones, so on a
        # lossless screenshot (lists, icons and rows repeat on purpose) the signal cannot tell an edit from a layout. Kept as a weak note.
        for s in found:
            if s["name"] == "duplicate":
                s["strength"] = min(s["strength"], 0.1)
    miss = 1.0
    for s in found:
        miss *= 1 - s["strength"] * 0.8
    score = round(1 - miss, 3)
    strong = [s for s in found if s["strength"] >= 0.55]
    return {"signals": found, "score": score, "confident": len(strong) >= 2, "notes": notes}
