from __future__ import annotations

import numpy as np
import torch

IMG_SIZE = 28
NUM_PIXELS = IMG_SIZE * IMG_SIZE
NUM_CLASSES = 10

PIXEL_LOW = 0.0
PIXEL_HIGH = 1.0
RANGE_EPS = 1e-6

def images_to_tensor(images: np.ndarray, device: str = "cpu") -> torch.Tensor:

    arr = np.asarray(images)
    if arr.dtype == np.uint8:
        arr = arr.astype(np.float32) / 255.0
    else:
        arr = arr.astype(np.float32)

    if arr.ndim == 2:
        arr = arr.reshape(-1, 1, IMG_SIZE, IMG_SIZE)
    elif arr.ndim == 3:
        arr = arr.reshape(-1, 1, IMG_SIZE, IMG_SIZE)
    elif arr.ndim == 4:
        if arr.shape[1] != 1:
            arr = arr[:, :1, :, :]
    else:
        raise ValueError(f"unsupported image shape {arr.shape}")

    if arr.shape[1] != 1 or arr.shape[2] != IMG_SIZE or arr.shape[3] != IMG_SIZE:
        raise ValueError(f"expected MNIST 28x28 images, got shape {arr.shape}")

    return torch.from_numpy(arr).to(device)

def tensor_to_images(tensor: torch.Tensor) -> np.ndarray:

    arr = tensor.detach().cpu().numpy().astype(np.float32)
    return arr

def load_samples(path: str = "samples.npz", device: str = "cpu"):

    data = np.load(path)
    images = images_to_tensor(data["images"], device=device)
    labels = data["labels"].astype(np.int64)
    targets = data["targets"].astype(np.int64) if "targets" in data else labels.copy()
    return images, labels, targets

def linf_distance(original: np.ndarray, adversarial: np.ndarray) -> np.ndarray:

    orig = np.asarray(original, dtype=np.float32).reshape(original.shape[0], -1)
    adv = np.asarray(adversarial, dtype=np.float32).reshape(adversarial.shape[0], -1)
    return np.abs(adv - orig).max(axis=1).astype(np.float64)

def in_valid_range(adversarial: np.ndarray) -> np.ndarray:

    adv = np.asarray(adversarial, dtype=np.float32)
    low_ok = adv >= (PIXEL_LOW - RANGE_EPS)
    high_ok = adv <= (PIXEL_HIGH + RANGE_EPS)
    per_pixel = low_ok & high_ok
    return per_pixel.reshape(adv.shape[0], -1).all(axis=1)

def describe_array(images: np.ndarray) -> str:

    arr = np.asarray(images)
    flat = arr.reshape(arr.shape[0], -1)
    return (
        f"shape={arr.shape} dtype={arr.dtype} "
        f"min={flat.min():.4f} max={flat.max():.4f} mean={flat.mean():.4f}"
    )
