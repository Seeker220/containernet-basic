import torch
import torch.nn as nn
import logging

logger = logging.getLogger(__name__)

class Autoencoder(nn.Module):
    def __init__(self, input_dim=35, encoding_dim=12):
        super(Autoencoder, self).__init__()
        
        # Encoder
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, int(input_dim * 0.75)),
            nn.Tanh(),
            nn.Linear(int(input_dim * 0.75), int(input_dim * 0.5)),
            nn.Tanh(),
            nn.Linear(int(input_dim * 0.5), encoding_dim),
            nn.Tanh()
        )
        
        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(encoding_dim, int(input_dim * 0.5)),
            nn.Tanh(),
            nn.Linear(int(input_dim * 0.5), int(input_dim * 0.75)),
            nn.Tanh(),
            nn.Linear(int(input_dim * 0.75), input_dim),
            # No activation for output, or Sigmoid if normalized [0,1]?
            # Since features are counts/sizes (unbounded positive), maybe no activation 
            # or Softplus/ReLU. But usually Autoencoders for anomaly detection normalize inputs.
            # We'll assume inputs are normalized (MinMaxScaler) before model.
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

    def save(self, path):
        torch.save(self.state_dict(), path)
        logger.info(f"Model saved to {path}")

    def load(self, path):
        self.load_state_dict(torch.load(path))
        self.eval()
        logger.info(f"Model loaded from {path}")
