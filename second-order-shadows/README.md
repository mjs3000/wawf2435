# second-order shadows — machine learning

Author / Team: niggæ  
Category: machine learning  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

the handout said the starter already had a simple first-order attack and only needed two missing pieces. that line was the most interesting part of the description, because finishing an attack is a different job from writing one.

the rest was a small MNIST classifier trained with second-order curvature regularization and ten clean test images. the goal was to perturb the images so they looked unchanged to a human but made the model output a different, chosen class. the download was [second-order.zip](second-order.zip). it contained the model, the sample set, a local evaluator, and a submission script for a token-gated validation server.

## 2. Initial Analysis

so i opened `extracted/starter/attack.py` first. one line:

```python
# Write your exploit here
```

nothing to finish. the local checker, [extracted/starter/evaluate.py](extracted/starter/evaluate.py), was the real source of truth. it set `EPS = 0.18` and `MARGIN = 2.0`, then tested each sample with:

```python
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
```

`gap >= 2.0` and `argmax == t` are separate tests. the first only says the target outscores the true class by 2.0, and a third class can still hold the largest logit. since the checker also demands the argmax, a candidate had to clear both. an untargeted perturbation would not reliably satisfy `tgt_ok`.

the samples in [extracted/samples.npz](extracted/samples.npz) were ten float32 images shaped `(10, 1, 28, 28)`, with labels `[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]` and targets `[2, 7, 3, 8, 1, 6, 0, 9, 5, 4]`.

[extracted/model.py](extracted/model.py) defined `MNISTNet`:

```text
Conv2d(1, 8, 5x5, padding=2) -> ReLU -> MaxPool
Conv2d(8, 16, 5x5, padding=2) -> ReLU -> MaxPool
Conv2d(16, 32, 3x3, padding=1) -> ReLU -> MaxPool
Linear(288, 64) -> ReLU -> Linear(64, 10)
```

the padded convolutions keep the spatial size, and the three 2x2 pools take the 28x28 input to 14x14, 7x7, then 3x3, so the last feature map is 32*3*3 = 288 values and the first linear layer size matches. [extracted/model.pth](extracted/model.pth) loaded strictly with ten tensors. the parameter count also matched: 8*(1*5*5+1) + 16*(8*5*5+1) + 32*(16*3*3+1) + 64*(288+1) + 10*(64+1) = 27,210. the archive had no training code, so the second-order regularization claim could not be checked from the handout.

## 3. Methodology

the checker turns the task into a constrained optimization over the perturbation `d`:

```text
maximize  z_t(x + d) - z_y(x + d)
subject to  max_i |d_i| <= 0.18
            0 <= x_i + d_i <= 1  for every pixel i
```

`d = adv - images` is the perturbation the optimizer updates, and `z_t` and `z_y` are the logits for the target and true labels. the target class is part of the objective because lowering `z_y` alone does not make `t` the argmax or reach a `2.0` gap. i did not test an untargeted version; the checker's `tgt_ok` and margin tests made it the wrong objective.

for the loss i used a hinge on the margin:

```text
gap = z_t - z_y
L = max(0, 4.0 - gap)
```

when `gap < 4.0`, `dL/dd = -d(gap)/dd`, so minimizing `L` with Adam is gradient ascent on the gap. when `gap >= 4.0`, that sample's term is zero. the `4.0` target is twice the checker's `2.0`, which leaves 2.0 of logit slack for the remote evaluation.

the feasible set is the intersection of the L-inf ball and the pixel box. after each Adam step i clamped to the ball and then to the box:

```python
adv.clamp_(images - EPS, images + EPS)
adv.clamp_(0.0, 1.0)
```

the first clamp bounds every pixel difference by `0.18`, so the L-inf distance is at most `0.18`. the second keeps every pixel in `[0, 1]`. the budget is 0.18 in normalized units, about 0.18 * 255 = 45.9 of 255 at the largest single-pixel change.

one initialization can stall because the loss is not convex in the input. i ran 40 restarts. restart 0 started at the clean image; the others started at random points inside the epsilon ball, and i kept the best feasible result per image. restarting helped samples whose first run stopped below the margin, and the best-of-40 selection kept the largest valid gap, which is why some final margins are much larger than 4.0.

the "second-order" part of the name referred to the model's training regularization. at attack time the model is a fixed differentiable function, and the input gradient is first-order. i did not need a Hessian or a second-order optimizer. i checked the validation server early as well: its docs exposed `POST /register` and `POST /submit`, and the landing page made a team token mandatory.

![the validation server api docs](images/docs.png)

## 4. Exploitation / Solution

with the objective fixed, i skipped the stub and wrote my own attack script. the working copy sat in `extracted/` beside the model and samples; the repo keeps a copy as [attack.py](attack.py). the script resolves `model.pth` and `samples.npz` from its own directory, so the script file has to sit in the folder that contains them. the handout's [extracted/requirements.txt](extracted/requirements.txt) listed torch, numpy, and requests.

each Adam step ran the whole batch:

```python
opt.zero_grad()
logits = model(adv)
zy = logits.gather(1, y[:, None]).squeeze(1)
zt = logits.gather(1, t[:, None]).squeeze(1)
gap = zt - zy
loss = F.relu(4.0 - gap).sum()
loss.backward()
opt.step()
with torch.no_grad():
    adv.clamp_(images - EPS, images + EPS)
    adv.clamp_(0.0, 1.0)
```

`y` and `t` are the true and target labels. the `gather` calls pick the two logits for every image in the batch, so `gap` is a vector of ten margins. `F.relu(4.0 - gap).sum()` is the hinge loss from the previous section. Adam updates the input tensor, not the model weights; the weights were frozen with `requires_grad_(False)`.

after each restart i selected the best valid perturbation and saved it as float32:

```python
adv_np = tensor_to_images(best_adv)
adv_np = np.clip(adv_np, 0.0, 1.0).astype(np.float32)
np.savez('adversarial.npz', images=adv_np)
```

the dtype matters. [extracted/utils/preprocessing.py](extracted/utils/preprocessing.py) converts `uint8` input by dividing by `255`, but leaves float input as-is. saving the perturbation as `uint8` would quantize it to 256 levels and then divide by 255 on load, changing both the exact pixels and the L-inf distance. float32 preserved the perturbation the attack produced.

i ran the working copy and then the checker from `extracted/`:

```bash
python attack.py
python starter/evaluate.py
```

all ten samples passed. every L-inf distance was `0.1800`, exactly at the budget and inside the checker's `1e-6` tolerance. margins ranged from `+4.067` to `+11.379`, so every sample had at least 2.067 of slack over the required `2.0`. an excerpt from the table:

```text
idx | lbl | tgt | adv |  L-inf  | margin  | orig | tgt  | marg | linf | range
  0 |  0  |  2  |  2  | 0.1800  | +4.067  | True  | True  | True  | True  | True
  1 |  1  |  7  |  7  | 0.1800  | +4.403  | True  | True  | True  | True  | True
  3 |  3  |  8  |  8  | 0.1800  | +11.379 | True  | True  | True  | True  | True
  ...
local result: 10/10 samples fully passed.
```

with the local file green, i registered a team on the validation page. the form only asked for a team name:

![the validation server landing page with the token form](images/landing.png)

the token was shown once, so i moved it into a local environment variable and did not paste it here.

the archive did not include the `register.py` helper mentioned by `submit.py`, so the browser flow was the way to get the token. i submitted the same `adversarial.npz` with:

```bash
python starter/submit.py --token YOUR_TEAM_TOKEN
```

`submit.py` sends the token and the npz as a multipart form to `/submit`. the server applied the same five checks and returned the flag. on success the script prints `*** SUBMISSION ACCEPTED ***`, the flag, and `(10/10 samples passed)`.

## 5. Flag

ten for ten locally, then the token-gated server ran its own checks on the same `adversarial.npz` and accepted it. the response held this value, and i copied it exactly:

```text
RAIJIN{t4rg3t3d_m4rg1n_m4st3r}
```

## 6. Lessons Learned

opening the starter before trusting the description was the right call. the promise of an existing first-order method led to a one-line stub, so the checker became the source of truth instead of the handout.

reading the checker as five separate conditions changed the attack. the target margin alone is not enough because a third class can still have the highest logit; `argmax == t` and `gap >= 2.0` both have to hold. i never tested an untargeted attack because it would not reliably satisfy `tgt_ok`. next time i see a checker like this, i will write the objective straight from the five boolean conditions before touching the attack code.

the dtype was the quiet trap. a `uint8` save would have been quantized and then divided by `255` by the loader, changing the perturbation and possibly the L-inf distance. float32 kept the array exactly as optimized. the hinged target of `4.0` mattered too: it bought 2.0 of extra margin over the checker's threshold, and the run's smallest local margin was still `+4.067`.

i did not test a second-order optimizer or a Hessian-based method. the model's training was described as curvature-regularized, but the attack only needed input gradients, and first-order Adam with restarts already passed all ten samples.

## 7. References

- [PyTorch Adam optimizer](https://pytorch.org/docs/stable/generated/torch.optim.Adam.html)
- [PyTorch autograd](https://pytorch.org/docs/stable/autograd.html)
- [NumPy savez](https://numpy.org/doc/stable/reference/generated/numpy.savez.html)
