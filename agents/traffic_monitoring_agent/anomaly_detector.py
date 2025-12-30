import torch
import numpy as np
import logging
from .model import Autoencoder
from .utils import StreamScaler

logger = logging.getLogger(__name__)

class AnomalyDetector:
    def __init__(self, model_path=None, scaler_path=None, input_dim=25, encoding_dim=12, threshold=0.1):
        self.input_dim = input_dim
        self.threshold = threshold
        self.model = Autoencoder(input_dim, encoding_dim)
        self.scaler = StreamScaler()
        
        if model_path:
            try:
                self.model.load(model_path)
            except FileNotFoundError:
                logger.warning(f"Model file {model_path} not found. Starting with initialized weights.")
        
        if scaler_path:
            try:
                self.scaler.load(scaler_path)
            except FileNotFoundError:
                logger.warning(f"Scaler file {scaler_path} not found. Starting uncalibrated.")

    def detect(self, feature_vector):
        """
        Detect if the feature vector is anomalous.
        Returns: (anomaly_score, is_anomaly)
        """
        # Scale input
        scaled_features = self.scaler.transform(feature_vector)
        
        # Convert to tensor
        input_tensor = torch.FloatTensor(scaled_features)
        
        # Inference
        with torch.no_grad():
            reconstruction = self.model(input_tensor)
            
        # Calculate MSE
        mse = torch.mean((input_tensor - reconstruction) ** 2).item()
        
        is_anomaly = mse > self.threshold
        
        return mse, is_anomaly

    def train_step(self, feature_vector):
        """
        Perform a single training step (for online learning or batch training loop).
        For simplicity, this just returns the tensor for external training loop 
        OR updates the scaler.
        """
        self.scaler.partial_fit(feature_vector)
        return self.scaler.transform(feature_vector)
