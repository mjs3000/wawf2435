import os, sys, random
import numpy as np
import torch
import torch.nn.functional as F

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from model import load_model
from utils.preprocessing import load_samples, images_to_tensor, tensor_to_images, linf_distance, in_valid_range

EPS = 0.18
MARGIN = 2.0
DEVICE = 'cpu'
torch.set_num_threads(os.cpu_count() or 4)

def main():
    weights = os.path.join(ROOT, 'model.pth')
    samples = os.path.join(ROOT, 'samples.npz')
    model = load_model(weights, DEVICE)
    model.eval()
    for p in model.parameters():
        p.requires_grad_(False)
    images, labels, targets = load_samples(samples, device=DEVICE)
    N = images.shape[0]
    y = torch.as_tensor(labels, dtype=torch.long, device=DEVICE)
    t = torch.as_tensor(targets, dtype=torch.long, device=DEVICE)

    best_adv = images.clone()
    best_gap = torch.full((N,), -1e9)
    best_linf = torch.zeros(N)

    # many restarts; targeted margin maximization
    restarts = 40
    steps = 400
    for r in range(restarts):
        # random init inside eps ball and valid range
        if r == 0:
            adv = images.clone()
        else:
            noise = (torch.rand_like(images) * 2 - 1) * EPS
            adv = torch.clamp(images + noise, 0, 1)
        adv = adv.clone().detach().requires_grad_(True)
        # Adam helps navigate flat / curved regions
        opt = torch.optim.Adam([adv], lr=0.02)
        for it in range(steps):
            opt.zero_grad()
            logits = model(adv)
            zy = logits.gather(1, y[:, None]).squeeze(1)
            zt = logits.gather(1, t[:, None]).squeeze(1)
            gap = zt - zy
            # margin loss pushes gap beyond a healthy target
            loss = F.relu(4.0 - gap).sum()
            loss.backward()
            opt.step()
            with torch.no_grad():
                adv.clamp_(images - EPS, images + EPS)
                adv.clamp_(0.0, 1.0)
        with torch.no_grad():
            logits = model(adv)
            zy = logits.gather(1, y[:, None]).squeeze(1)
            zt = logits.gather(1, t[:, None]).squeeze(1)
            gap = (zt - zy).detach().cpu()
            linf = torch.as_tensor(np.abs(adv.detach().cpu().numpy() - images.cpu().numpy()).reshape(N, -1).max(axis=1))
            pred = logits.argmax(1).detach().cpu()
        for i in range(N):
            g = float(gap[i]); li = float(linf[i])
            # prefer valid linf and target prediction, then larger gap
            cur_ok = (li <= EPS + 1e-6) and (int(pred[i]) == int(t[i]))
            best_ok = (float(best_linf[i]) <= EPS + 1e-6)
            if (cur_ok and (not best_ok or g > float(best_gap[i]))) or (not cur_ok and not best_ok and g > float(best_gap[i])):
                best_gap[i] = gap[i]
                best_linf[i] = linf[i]
                best_adv[i] = adv[i].detach().clone()
        ok = ((best_gap >= MARGIN - 1e-6) & (best_linf <= EPS + 1e-6)).sum().item()
        if r % 5 == 0 or ok == N:
            print(f'restart {r}: best_ok={ok}/{N} gaps={[round(float(x),2) for x in best_gap]} linf={[round(float(x),4) for x in best_linf]}', flush=True)
        if ok == N:
            # continue a few to improve margin maybe
            pass

    adv_np = tensor_to_images(best_adv)
    adv_np = np.clip(adv_np, 0.0, 1.0).astype(np.float32)
    out = os.path.join(ROOT, 'adversarial.npz')
    np.savez(out, images=adv_np)
    print('saved', out, adv_np.shape, adv_np.dtype)

    # report
    with torch.no_grad():
        logits = model(images_to_tensor(adv_np, DEVICE))
        zy = logits.gather(1, y[:, None]).squeeze(1)
        zt = logits.gather(1, t[:, None]).squeeze(1)
        gap = (zt - zy).cpu().numpy()
        pred = logits.argmax(1).cpu().numpy()
    linf = linf_distance(tensor_to_images(images), adv_np)
    valid = in_valid_range(adv_np)
    for i in range(N):
        print(i, 'y', int(y[i]), 't', int(t[i]), 'pred', int(pred[i]), 'gap', round(float(gap[i]),3), 'linf', round(float(linf[i]),4), 'valid', bool(valid[i]))

if __name__ == '__main__':
    main()
