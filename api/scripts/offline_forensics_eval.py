"""Measure the screenshot tamper signals on synthetic images, and say plainly what that does and does not show.

The images are made here: a noisy phone-style background with lines of text, saved as JPEG. Tampered ones get a block of new text
pasted over a region (or a region copied to another place) and are saved again. Real forgeries are more varied, so these numbers
are an upper bound on what the signals do against careless edits, not a promise.

  python scripts/offline_forensics_eval.py --n 40
"""
import argparse
import io
import json
import random
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from checkam import forensics  # noqa: E402

W, H = 540, 960
FONT = ImageFont.load_default(size=22)
BIG = ImageFont.load_default(size=30)


def base(rnd: random.Random, seed: int) -> Image.Image:
    g = np.random.default_rng(seed)
    yy = np.linspace(0, 1, H)[:, None]
    img = 238 + 8 * yy + g.normal(0, 3.0, (H, W))
    im = Image.fromarray(np.clip(img, 0, 255).astype("uint8")).convert("RGB")
    d = ImageDraw.Draw(im)
    y = 80
    for i in range(14):
        d.text((30, y), f"{rnd.choice(['Sent', 'Received', 'Fee', 'Ref'])} {rnd.randint(100000, 999999)} FCFA {rnd.randint(500, 90000)}", fill=(40, 40, 40), font=FONT)
        y += 50
    d.text((30, 820), "Transaction successful", fill=(0, 110, 60), font=BIG)
    return im


def jpeg(im: Image.Image, q: int) -> Image.Image:
    b = io.BytesIO()
    im.save(b, "JPEG", quality=q)
    return Image.open(io.BytesIO(b.getvalue()))


def to_bytes(im: Image.Image, q: int = 85) -> bytes:
    b = io.BytesIO()
    im.convert("RGB").save(b, "JPEG", quality=q)
    return b.getvalue()


def clean(rnd, seed):
    return to_bytes(base(rnd, seed))


def clean_twice(rnd, seed):
    """Forwarded once: compressed at one quality, then again at another, as a chat app would."""
    return to_bytes(jpeg(base(rnd, seed), 92), 75)


def pasted(rnd, seed):
    im = jpeg(base(rnd, seed), 85).convert("RGB")
    x, y = rnd.randint(20, 200) | 1, rnd.randint(300, 700) | 1  # off the 8 px grid on purpose
    patch = Image.new("RGB", (240, 44), (240, 240, 240))
    ImageDraw.Draw(patch).text((6, 6), f"FCFA {rnd.randint(100000, 900000)}", fill=(30, 30, 30), font=BIG)
    im.paste(patch, (x, y))
    return to_bytes(im, 85)


def pasted_fresh_save(rnd, seed):
    """The same paste, then saved at high quality (an editor's default export) and then forwarded at 75."""
    im = jpeg(base(rnd, seed), 85).convert("RGB")
    x, y = rnd.randint(20, 200) | 1, rnd.randint(300, 700) | 1
    patch = Image.new("RGB", (240, 44), (240, 240, 240))
    ImageDraw.Draw(patch).text((6, 6), f"FCFA {rnd.randint(100000, 900000)}", fill=(30, 30, 30), font=BIG)
    im.paste(patch, (x, y))
    return to_bytes(jpeg(im, 95), 75)


def pasted_noisy(rnd, seed):
    """A careful forger: the pasted patch gets the same grain as the background before saving."""
    im = jpeg(base(rnd, seed), 85).convert("RGB")
    x, y = rnd.randint(20, 200) | 1, rnd.randint(300, 700) | 1
    patch = Image.new("RGB", (240, 44), (240, 240, 240))
    ImageDraw.Draw(patch).text((6, 6), f"FCFA {rnd.randint(100000, 900000)}", fill=(30, 30, 30), font=BIG)
    grain = np.random.default_rng(seed + 7).normal(0, 3.0, (44, 240, 1))
    patch = Image.fromarray(np.clip(np.asarray(patch, float) + grain, 0, 255).astype("uint8"))
    im.paste(patch, (x, y))
    return to_bytes(im, 85)


def png_pasted(rnd, seed):
    """A lossless screenshot with a number pasted over: no compression history and no grain to compare."""
    im = base(rnd, seed).convert("L").point(lambda v: 240).convert("RGB")
    d = ImageDraw.Draw(im)
    y = 80
    for i in range(14):
        d.text((30, y), f"{rnd.choice(['Sent', 'Received', 'Fee', 'Ref'])} {rnd.randint(100000, 999999)} FCFA {rnd.randint(500, 90000)}", fill=(40, 40, 40), font=FONT)
        y += 50
    d.rectangle((30, 400, 300, 440), fill=(240, 240, 240))
    d.text((34, 404), f"FCFA {rnd.randint(100000, 900000)}", fill=(30, 30, 30), font=BIG)
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def png_clean(rnd, seed):
    im = Image.new("RGB", (W, H), (240, 240, 240))
    d = ImageDraw.Draw(im)
    y = 80
    for i in range(14):
        d.text((30, y), f"{rnd.choice(['Sent', 'Received', 'Fee', 'Ref'])} {rnd.randint(100000, 999999)} FCFA {rnd.randint(500, 90000)}", fill=(40, 40, 40), font=FONT)
        y += 50
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def copymove(rnd, seed):
    im = jpeg(base(rnd, seed), 85).convert("RGB")
    src = (30, 80, 400, 230)
    reg = im.crop(src)
    im.paste(reg, (30, 430))
    return to_bytes(im, 85)


def edited_tag(rnd, seed):
    im = base(rnd, seed)
    ex = Image.Exif()
    ex[305] = "Adobe Photoshop 25.0"
    b = io.BytesIO()
    im.save(b, "JPEG", quality=85, exif=ex)
    return b.getvalue()


CLASSES = {"clean": (clean, 0), "clean_forwarded": (clean_twice, 0), "pasted": (pasted, 1), "pasted_resaved": (pasted_fresh_save, 1),
           "copy_move": (copymove, 1), "exif_editor": (edited_tag, 1), "pasted_with_matching_grain": (pasted_noisy, 1),
           "png_clean": (png_clean, 0), "png_pasted": (png_pasted, 1)}


def run(n: int, threshold: float = 0.4) -> dict:
    out = {}
    for name, (fn, positive) in CLASSES.items():
        flagged, by = 0, {}
        for i in range(n):
            r = forensics.analyse(fn(random.Random(i), 1000 + i))
            if r["score"] >= threshold:
                flagged += 1
            for s in r["signals"]:
                by[s["name"]] = by.get(s["name"], 0) + 1
        out[name] = {"positive": bool(positive), "n": n, "flagged": flagged, "rate": round(flagged / n, 3), "signals": by}
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=40)
    ap.add_argument("--threshold", type=float, default=0.4)
    a = ap.parse_args()
    print(json.dumps(run(a.n, a.threshold), indent=2))
