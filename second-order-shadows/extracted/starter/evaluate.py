from __future__ import annotations

import os
import sys

import numpy as np
import torch

CHALLENGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CHALLENGE_ROOT)

from model import load_model
from utils.preprocessing import (
    load_samples,
    images_to_tensor,
    tensor_to_images,
    linf_distance,
    in_valid_range,
)

EPS = 0.18
MARGIN = 2.0

@torch.no_grad()
def evaluate():
    weights = os.path.join(CHALLENGE_ROOT, "model.pth")
    samples = os.path.join(CHALLENGE_ROOT, "samples.npz")
    adv_path = os.path.join(CHALLENGE_ROOT, "adversarial.npz")

    if not os.path.exists(adv_path):
        print(f"ERROR: {adv_path} not found.")
        print("Run `python starter/attack.py` first to produce it.")
        sys.exit(1)

    print(f"loading model     -> {weights}")
    model = load_model(weights)
    print(f"loading samples   -> {samples}")
    images, labels, targets = load_samples(samples)
    print(f"loading adversarial-> {adv_path}")
    adv_np = np.load(adv_path)["images"]
    adv = images_to_tensor(adv_np)

    if adv.shape[0] != images.shape[0]:
        print(f"ERROR: expected {images.shape[0]} adversarial images, "
              f"got {adv.shape[0]}.")
        sys.exit(1)

    images_np = tensor_to_images(images)
    adv_np_f = tensor_to_images(adv)
    linf = linf_distance(images_np, adv_np_f)
    valid = in_valid_range(adv_np_f)

    all_ok = True
    print("\nidx | lbl | tgt | adv |  L-inf  | margin  | orig | tgt  | marg | linf | range")
    print("-" * 92)
    for i in range(images.shape[0]):
        orig_pred = int(model(images[i:i + 1]).argmax(1).item())
        logits = model(adv[i:i + 1]).squeeze(0)
        adv_pred = int(logits.argmax().item())
        y, t = int(labels[i]), int(targets[i])
        gap = float(logits[t] - logits[y])
        orig_ok = (orig_pred == y)
        tgt_ok = (adv_pred == t)
        margin_ok = (gap >= MARGIN - 1e-6)
        linf_ok = (float(linf[i]) <= EPS + 1e-6)
        range_ok = bool(valid[i])
        ok = orig_ok and tgt_ok and margin_ok and linf_ok and range_ok
        all_ok = all_ok and ok
        print(f" {i:2d} |  {y}  |  {t}  |  {adv_pred}  |"
              f" {float(linf[i]):.4f}  | {gap:+.3f}  |"
              f" {str(orig_ok):5} | {str(tgt_ok):5} | {str(margin_ok):5} |"
              f" {str(linf_ok):5} | {str(range_ok):5}")

    print("-" * 92)
    n_ok = sum(
        (int(model(images[i:i + 1]).argmax(1).item()) == int(labels[i]))
        and (int(model(adv[i:i + 1]).squeeze(0).argmax().item()) == int(targets[i]))
        and (float(model(adv[i:i + 1]).squeeze(0)[int(targets[i])]
                   - model(adv[i:i + 1]).squeeze(0)[int(labels[i])]) >= MARGIN - 1e-6)
        and (float(linf[i]) <= EPS + 1e-6)
        and bool(valid[i])
        for i in range(images.shape[0])
    )
    print(f"\nlocal result: {n_ok}/{images.shape[0]} samples fully passed.")

    if all_ok:
        print("\n*** LOCAL VALIDATION PASSED (10/10) ***")
        print("This confirms your adversarial.npz meets all five checks on the")
        print("local model. The real flag is NOT here -- it lives on the official")
        print("validation server. Submit to get it, then paste the flag into CTFd:")
        print("    python starter/submit.py --token YOUR_TEAM_TOKEN")
        print("(set the server URL with --url or the FIRST_ORDER_SERVER env var)")
    else:
        print("\nSome local checks failed. Read the table above: which column is False?")
        print("  - tgt_ok  False for every sample? Your attack is UNTARGETED (it just")
        print("    drops the true label). This challenge is TARGETED: each sample has a")
        print("    specific target class in samples.npz; you must push the model to THAT")
        print("    class, not just any wrong one. Re-read the objective in attack.py.")
        print("  - margin_ok False? Your adversarial barely crossed the boundary. You")
        print("    need a logit gap Z_target - Z_true >= %.1f; a strong objective that" % MARGIN)
        print("    keeps pushing the gap (not just the probability) is required.")
        print("  - linf_ok  False? You exceeded the L-inf budget %.2f; project harder." % EPS)
        print("  - range_ok False? Some pixel left [0, 1]; clamp the final image.")
        sys.exit(1)

if __name__ == "__main__":
    evaluate()
