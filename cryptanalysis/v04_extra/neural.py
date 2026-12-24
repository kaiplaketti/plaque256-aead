"""Test 5: Gohr-style neural distinguisher on the reduced V04_Y2 permutation.

Samples: label 1 is (P_R(x), P_R(x ^ D)), label 0 is (P_R(x), P_R(y)) with x, y
independent and uniform; labels are uniform. D is either D_w0 = 0x80000000 in
word 0 or D_w1 = 0x00000001 in word 1. Per (D, R): 1,000,000 training pairs
and 100,000 separate validation pairs.

Network (light residual, after Gohr 2019): input c0, c1 and c0 ^ c1 as
96 bit channels (3 x 32 bits) over the 16 word positions; Conv1d 1x1 to 64
channels, 5 residual blocks (two Conv1d k = 3 + BN + ReLU), dense
1024 -> 128 -> 64 -> 1. BCE loss, Adam lr 1e-3 with cosine decay, weight decay
1e-5, batch 5000, 20 epochs. The reported number is the validation accuracy
of the final-epoch model (no epoch selection).

Locked decision rule: distinguisher found when validation accuracy
> 0.5 + 5 * 0.5 / sqrt(100000) = 0.50791. R = 2 is a positive control.

Seeds: numpy PCG64 seeded with 0x20261224 + 1000 * R + (0 for D_w0, 1 for D_w1)
(+ 500 for the validation set), torch.manual_seed(0x20261224). GPU kernels are
not bit-for-bit deterministic, so a rerun can differ in the last digits.

Run: ~/.venvs/pytorch-cu118/bin/python -P cryptanalysis/v04_extra/neural.py --selftest
     ~/.venvs/pytorch-cu118/bin/python -P cryptanalysis/v04_extra/neural.py --rounds 2,3,4,5
"""
import argparse, json, os, sys, time
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from milp_y2 import permute_np  # noqa: E402  (checked against ref in --selftest)

SEED = 0x20261224
DIFFS = {"w0_msb": (0, 0x80000000), "w1_lsb": (1, 0x00000001)}
N_TRAIN, N_VAL = 1_000_000, 100_000
THRESH = 0.5 + 5 * 0.5 / np.sqrt(N_VAL)


def make_data(R, word, delta, n, seed):
    rng = np.random.default_rng(seed)
    x = rng.integers(0, 2**32, size=(n, 16), dtype=np.uint64).astype(np.uint32)
    y = rng.integers(0, 2**32, size=(n, 16), dtype=np.uint64).astype(np.uint32)
    lab = rng.integers(0, 2, size=n).astype(np.uint8)
    x2 = x.copy()
    x2[:, word] ^= np.uint32(delta)
    second = np.where(lab[:, None] == 1, x2, y)
    c0 = permute_np(x, R)
    c1 = permute_np(second, R)
    return np.concatenate([c0, c1], axis=1), lab


def selftest():
    from struct import pack, unpack
    sys.path.insert(0, "ref")
    import plaque256_ref as ref
    rng = np.random.default_rng(SEED)
    b = rng.integers(0, 2**32, size=(32, 16), dtype=np.uint64).astype(np.uint32)
    ok = True
    for R in range(1, 9):
        got = permute_np(b, R)
        for n in range(32):
            ok &= list(map(int, got[n])) == list(unpack("<16I", ref.permute(pack("<16I", *map(int, b[n])), R)))
    # label-1 pairs must have the input difference D
    for name, (w, d) in DIFFS.items():
        rng = np.random.default_rng(1)
        x = rng.integers(0, 2**32, size=(4, 16), dtype=np.uint64).astype(np.uint32)
        x2 = x.copy(); x2[:, w] ^= np.uint32(d)
        dd = x ^ x2
        ok &= bool(np.all(dd[:, w] == d)) and int(np.count_nonzero(dd)) == 4
    print(f"numpy permutation vs ref.permute (R = 1..8 x 32 blocks) and input differences: {'OK' if ok else 'MISMATCH'}")
    return ok


def train_one(R, dname, epochs, device, log):
    import torch, torch.nn as nn
    word, delta = DIFFS[dname]
    seed = SEED + 1000 * R + (0 if dname == "w0_msb" else 1)
    t0 = time.time()
    Xtr, ytr = make_data(R, word, delta, N_TRAIN, seed)
    Xva, yva = make_data(R, word, delta, N_VAL, seed + 500)
    tgen = time.time() - t0
    torch.manual_seed(SEED)
    Xtr = torch.from_numpy(Xtr.view(np.int32)).to(device)
    Xva = torch.from_numpy(Xva.view(np.int32)).to(device)
    ytr = torch.from_numpy(ytr).float().to(device)
    yva = torch.from_numpy(yva).float().to(device)
    shifts = torch.arange(32, device=device, dtype=torch.int32)

    def feats(w):                       # (B, 32 words) int32 -> (B, 96, 16) float
        c0, c1 = w[:, :16], w[:, 16:]
        out = []
        for v in (c0, c1, c0 ^ c1):
            bits = (v.unsqueeze(1) >> shifts.view(1, 32, 1)) & 1      # (B, 32, 16)
            out.append(bits)
        return torch.cat(out, dim=1).float()

    class Block(nn.Module):
        def __init__(s, ch):
            super().__init__()
            s.f = nn.Sequential(nn.Conv1d(ch, ch, 3, padding=1), nn.BatchNorm1d(ch), nn.ReLU(),
                                nn.Conv1d(ch, ch, 3, padding=1), nn.BatchNorm1d(ch), nn.ReLU())

        def forward(s, x):
            return x + s.f(x)

    net = nn.Sequential(nn.Conv1d(96, 64, 1), nn.BatchNorm1d(64), nn.ReLU(),
                        *[Block(64) for _ in range(5)], nn.Flatten(),
                        nn.Linear(1024, 128), nn.BatchNorm1d(128), nn.ReLU(),
                        nn.Linear(128, 64), nn.BatchNorm1d(64), nn.ReLU(), nn.Linear(64, 1)).to(device)
    bs = 5000
    steps = epochs * (N_TRAIN // bs)
    opt = torch.optim.Adam(net.parameters(), lr=1e-3, weight_decay=1e-5)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, steps)
    lossf = nn.BCEWithLogitsLoss()
    g = torch.Generator(device=device); g.manual_seed(SEED)

    def evaluate(X, y):
        net.eval(); correct = 0
        with torch.no_grad():
            for i in range(0, X.shape[0], 20000):
                p = net(feats(X[i:i + 20000])).squeeze(1)
                correct += ((p > 0).float() == y[i:i + 20000]).sum().item()
        net.train()
        return correct / X.shape[0]

    hist = []
    for ep in range(epochs):
        perm = torch.randperm(N_TRAIN, device=device, generator=g)
        tl = 0.0
        for i in range(0, N_TRAIN, bs):
            idx = perm[i:i + bs]
            opt.zero_grad()
            loss = lossf(net(feats(Xtr[idx])).squeeze(1), ytr[idx])
            loss.backward(); opt.step(); sched.step()
            tl += loss.item()
        va = evaluate(Xva, yva)
        hist.append(round(va, 5))
        print(f"    R={R} {dname} epoch {ep + 1:2d}/{epochs} train_loss {tl / (N_TRAIN // bs):.5f} val_acc {va:.5f}", flush=True)
    tr_acc = evaluate(Xtr[:100000], ytr[:100000])
    res = {"R": R, "diff": dname, "word": word, "delta": f"0x{delta:08x}", "seed": seed,
           "n_train": N_TRAIN, "n_val": N_VAL, "epochs": epochs, "val_acc_final": hist[-1],
           "val_acc_hist": hist, "train_acc_first100k": round(tr_acc, 5), "threshold": round(float(THRESH), 5),
           "z": round((hist[-1] - 0.5) / (0.5 / np.sqrt(N_VAL)), 2),
           "found": bool(hist[-1] > THRESH), "gen_s": round(tgen, 1), "total_s": round(time.time() - t0, 1)}
    print(json.dumps(res), flush=True)
    if log:
        with open(log, "a") as f: f.write(json.dumps(res) + "\n")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--rounds", default="2,3,4,5")
    ap.add_argument("--epochs", type=int, default=20)
    ap.add_argument("--log", default=None)
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    import torch
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"torch {torch.__version__} device {dev} "
          f"{torch.cuda.get_device_name(0) if dev == 'cuda' else ''} seed 0x{SEED:x} threshold {THRESH:.5f}")
    out = []
    for R in [int(r) for r in a.rounds.split(",")]:
        for d in DIFFS:
            out.append(train_one(R, d, a.epochs, dev, a.log))
    print("\nsummary: R diff val_acc z found")
    for r in out:
        print(f"  {r['R']} {r['diff']:7s} {r['val_acc_final']:.5f} {r['z']:+7.2f} {'YES' if r['found'] else 'no'}")


if __name__ == "__main__":
    main()
