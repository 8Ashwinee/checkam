"""The offline hint model: deterministic features, training that learns, and a JS reference that agrees with Python."""
import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import numpy as np
import pytest

from checkam import offline_model as om

SCAM = ["MTN: you won 5000000 FCFA, send 10000 to 677123456 to claim your prize now", "Your account will be suspended, click http://mtn-cm.top/verif now",
        "Felicitations vous avez gagne un telephone, envoyez 5000 FCFA pour la livraison", "Orange Money: wrong transfer, please send back 15000 FCFA urgently",
        "Congratulations you are selected for the job, pay 20000 FCFA registration fee", "Votre compte MoMo est bloque, envoyez votre code PIN au 650000000"]
GENUINE = ["Bonjour, on se voit demain a la maison pour le repas", "See you at church on Sunday, I will bring the plates", "Ton colis est arrive au bureau, passe le prendre",
           "Meeting moved to 3pm, please confirm", "Merci pour hier, c'etait super, a bientot", "Can you buy bread on your way home"]


def test_normalise_rules():
    assert om.normalise("Send 5000 to [PHONE:677-abc] or +237 671 17 24 00!") == " send 0000 to § or §! "
    assert om.normalise("  A\n\tB ") == " a b "


def test_hash_is_fnv1a_32():
    assert om.fnv1a("") == 2166136261
    assert om.fnv1a("a") == 0xE40C292C  # published FNV-1a 32 test vector


def test_features_are_unit_length_and_stable():
    f = om.features("MTN: you won a prize")
    assert abs(sum(x * x for x in f.values()) - 1) < 1e-9
    assert f == om.features("MTN: you won a prize")


def test_training_separates_toy_data_and_is_reproducible():
    rows = [om.features(t, 2048) for t in SCAM + GENUINE]
    y = np.array([1] * len(SCAM) + [0] * len(GENUINE))
    w, b = om.train(rows, y, dim=2048, steps=300, l2=0.1)
    w2, b2 = om.train(rows, y, dim=2048, steps=300, l2=0.1)
    assert np.allclose(w, w2) and b == b2
    p = np.array([om.predict(w, b, f) for f in rows])
    assert p[y == 1].mean() > p[y == 0].mean() + 0.2


def test_hidden_rows_do_not_train():
    rows = [om.features(t, 2048) for t in SCAM + GENUINE]
    y = np.array([1] * len(SCAM) + [0] * len(GENUINE))
    sw = np.ones(len(y))
    sw[0] = 0
    w, b = om.train(rows, y, sample_weight=sw, dim=2048, steps=60)
    w2, b2 = om.train(rows[1:], y[1:], dim=2048, steps=60)
    assert np.allclose(w, w2, atol=1e-6) and abs(b - b2) < 1e-6


def test_export_size_and_python_scoring_from_the_file(tmp_path):
    rows = [om.features(t, om.DIM) for t in SCAM + GENUINE]
    y = np.array([1] * len(SCAM) + [0] * len(GENUINE))
    w, b = om.train(rows, y, steps=60)
    path = tmp_path / "m.json"
    size = om.export(path, w, b, 0.5, {"note": "toy"}, SCAM[:2] + ["Hello éè ☃ [PHONE:1] 1234567"])
    assert size < 300_000
    m = om.load(path)
    for t in m["selftest"]:
        assert abs(om.score(m, t["text"]) - t["p"]) < 1e-3


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_reference_matches_python(tmp_path):
    rows = [om.features(t, om.DIM) for t in SCAM + GENUINE]
    y = np.array([1] * len(SCAM) + [0] * len(GENUINE))
    w, b = om.train(rows, y, steps=60)
    texts = SCAM + GENUINE + ["Hello éè ☃ [PHONE:671-abc] +237 671 17 24 00", "FCFA 12 500 \U0001F600 emoji", "MTN NBSP\tTab"]
    path = tmp_path / "m.json"
    om.export(path, w, b, 0.5, {}, texts)
    js = textwrap.dedent("""
        const fs = require('fs');
        const model = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
        %s
        console.log(JSON.stringify(model.selftest.map(s => offlineScore(model, s.text))));
    """) % om.JS_REFERENCE
    (tmp_path / "t.js").write_text(js, encoding="utf-8")
    out = subprocess.run(["node", str(tmp_path / "t.js"), str(path)], capture_output=True, text=True, check=True).stdout
    got = json.loads(out)
    want = [t["p"] for t in json.loads(path.read_text(encoding="utf-8"))["selftest"]]
    assert len(got) == len(want)
    assert max(abs(a - b) for a, b in zip(got, want)) < 2e-3


def test_shipped_model_if_present_is_small_and_valid():
    p = Path(__file__).resolve().parents[2] / "web" / "public" / "offline-model.json"
    if not p.exists():
        pytest.skip("model not generated yet")
    assert p.stat().st_size < 300_000
    m = om.load(p)
    assert m["dim"] == len(m["weights"]) and 0 < m["threshold"] < 1
    for t in m["selftest"]:
        assert abs(om.score(m, t["text"]) - t["p"]) < 1e-3
