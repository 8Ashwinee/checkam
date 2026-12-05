"""Step 2 of the MindSpore experiment (run with the MindSpore environment): trains a small text classifier with MindSpore on
CPU and measures it by grouped 5-fold cross validation, so a message and its near copies never sit on both sides.
  D:\ms_env\Scripts\python.exe scripts\mindspore_experiment.py"""
import sys
from pathlib import Path

import numpy as np
import mindspore as ms
from mindspore import nn, Tensor

ms.set_context(device_target="CPU")
ROOT = Path(__file__).resolve().parents[2]
D = np.load(ROOT.parent / "_private" / "tmp" / "ms" / "features.npz")
X, y, g = D["X"], D["y"], D["g"]
n, dim = X.shape
print("MindSpore", ms.__version__, "| messages", n, "| features", dim, "| scam", int(y.sum()), "| genuine", int((y == 0).sum()))

rng = np.random.default_rng(7)
ids = np.unique(g)
rng.shuffle(ids)
folds = np.array_split(ids, 5)
score = np.zeros(n)


class Net(nn.Cell):
    def __init__(self):
        super().__init__()
        self.fc = nn.Dense(dim, 2)

    def construct(self, x):
        return self.fc(x)


def train(Xt, yt, epochs=120):
    net = Net()
    loss_fn = nn.CrossEntropyLoss(weight=Tensor(np.array([1.0, (yt == 0).sum() / max((yt == 1).sum(), 1)], dtype=np.float32)))
    opt = nn.Adam(net.trainable_params(), learning_rate=0.01, weight_decay=1e-4)

    def forward(a, b):
        return loss_fn(net(a), b)

    grad = ms.value_and_grad(forward, None, opt.parameters)
    xa, ya = Tensor(Xt, ms.float32), Tensor(yt, ms.int32)
    net.set_train()
    for e in range(epochs):
        loss, gr = grad(xa, ya)
        opt(gr)
    return net


for k, fold in enumerate(folds):
    test = np.isin(g, fold)
    net = train(X[~test], y[~test])
    net.set_train(False)
    p = ms.ops.softmax(net(Tensor(X[test], ms.float32)), axis=1).asnumpy()[:, 1]
    score[test] = p
    print(f"fold {k + 1}/5 done, loss-free check, test messages {int(test.sum())}")

pred = score >= 0.5
tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
fn, tn = int((~pred & (y == 1)).sum()), int((~pred & (y == 0)).sum())
pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
pos, neg = score[y == 1], score[y == 0]
auc = float(((pos[:, None] > neg[None, :]).sum() + 0.5 * (pos[:, None] == neg[None, :]).sum()) / (len(pos) * len(neg)))
print(f"RESULT grouped 5-fold: precision {pr:.3f} recall {rc:.3f} false alarm {fp / max(fp + tn, 1):.3f} AUC {auc:.3f}  (tp {tp} fp {fp} fn {fn} tn {tn})")
