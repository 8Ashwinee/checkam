"""Tamper signals on synthetic images. These check that each signal fires on the case it is built for and stays quiet on clean
images of the same kind; they do not show anything about real forgeries (see the module docstring and the worklog numbers)."""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import offline_forensics_eval as gen  # noqa: E402

from checkam import forensics  # noqa: E402

N = 4
T = 0.4


def flagged(fn, n=N):
    hits, names = 0, set()
    for i in range(n):
        r = forensics.analyse(fn(random.Random(i), 500 + i))
        if r["score"] >= T:
            hits += 1
        names |= {s["name"] for s in r["signals"]}
    return hits, names


def test_clean_jpegs_stay_quiet_even_when_forwarded_twice():
    assert flagged(gen.clean)[0] == 0
    assert flagged(gen.clean_twice)[0] == 0


def test_pasted_flat_patch_is_seen_by_the_noise_signal():
    hits, names = flagged(gen.pasted)
    assert hits >= N - 1 and "noise" in names


def test_copied_region_is_seen_by_the_duplicate_signal():
    hits, names = flagged(gen.copymove)
    assert hits >= N - 1 and "duplicate" in names


def test_editor_name_in_exif_is_reported_as_weak_to_medium_evidence():
    r = forensics.analyse(gen.edited_tag(random.Random(1), 3))
    s = [x for x in r["signals"] if x["name"] == "exif_software"]
    assert s and s[0]["strength"] < 0.7
    assert not r["confident"]  # one editor tag alone is never confident


def test_result_shape_and_bounds():
    r = forensics.analyse(gen.pasted(random.Random(2), 9))
    assert set(r) >= {"signals", "score", "confident", "notes"}
    assert 0 <= r["score"] <= 1
    assert all(0 <= s["strength"] <= 1 for s in r["signals"])


def test_png_skips_compression_history_signals_and_says_so():
    r = forensics.analyse(gen.png_clean(random.Random(1), 1))
    assert r["notes"] and "not a JPEG" in r["notes"][0]
    assert not {s["name"] for s in r["signals"]} & {"ela", "jpeg_grid", "qtable"}


def test_garbage_bytes_are_handled():
    r = forensics.analyse(b"not an image")
    assert r["signals"] == [] and r["score"] == 0.0 and not r["confident"]


def test_lossless_png_can_only_raise_the_duplicate_signal():
    # measured: 5 of 25 clean synthetic PNGs trip "duplicate" (repeated UI rows), which is why it is a hint and never a verdict
    _, names = flagged(gen.png_clean)
    assert names <= {"duplicate"}
