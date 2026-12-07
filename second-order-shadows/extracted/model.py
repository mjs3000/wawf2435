from __future__ import annotations

import torch
from torch import nn

class MNISTNet(nn.Module):

    def __init__(self) -> None:
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv2d(1, 8, kernel_size=5, padding=2),
            nn.ReLU(inplace=True),
            nn.MaxPool2d(kernel_size=2, stride=2),
            nn.Conv2d(8, 16, kernel_size=5, padding=2),
            nn.ReLU(inplace=True),
            nn.MaxPool2d(kernel_size=2, stride=2),
            nn.Conv2d(16, 32, kernel_size=3, padding=1),
            nn.ReLU(inplace=True),
            nn.MaxPool2d(kernel_size=2, stride=2),
        )
        self.classifier = nn.Sequential(
            nn.Linear(32 * 3 * 3, 64),
            nn.ReLU(inplace=True),
            nn.Linear(64, 10),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:

        x = self.features(x)
        x = torch.flatten(x, 1)
        x = self.classifier(x)
        return x

def load_model(weights_path: str = "model.pth", device: str = "cpu") -> MNISTNet:

    model = MNISTNet()
    state = torch.load(weights_path, map_location=device, weights_only=True)
    model.load_state_dict(state)
    model.to(device)
    model.eval()
    return model

if __name__ == "__main__":

    net = MNISTNet()
    n_params = sum(p.numel() for p in net.parameters())
    dummy = torch.zeros(1, 1, 28, 28)
    out = net(dummy)
    print(f"Parameters : {n_params:,}")
    print(f"Output shape: {tuple(out.shape)}")
    print(f"Logits      : {out.detach().flatten().tolist()}")
