import logging
import json
import numpy as np
import os

def setup_logging(log_level=logging.INFO):
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

class StreamScaler:
    """
    MinMax Scaler that supports online updates (optional) and saving/loading state.
    """
    def __init__(self):
        self.min_val = None
        self.max_val = None

    def fit(self, X):
        """Fit scaler on a batch of data."""
        self.min_val = np.min(X, axis=0)
        self.max_val = np.max(X, axis=0)

    def partial_fit(self, x):
        """Update scaler with a single sample (online learning of bounds)."""
        if self.min_val is None:
            self.min_val = x
            self.max_val = x
        else:
            self.min_val = np.minimum(self.min_val, x)
            self.max_val = np.maximum(self.max_val, x)

    def transform(self, x):
        """Scale sample(s) to [0, 1]."""
        if self.min_val is None:
            return x # or raise error
        
        # Avoid division by zero
        range_val = self.max_val - self.min_val
        range_val[range_val == 0] = 1.0
        
        return (x - self.min_val) / range_val

    def save(self, path):
        with open(path, 'w') as f:
            json.dump({
                'min': self.min_val.tolist(),
                'max': self.max_val.tolist()
            }, f)

    def load(self, path):
        with open(path, 'r') as f:
            data = json.load(f)
            self.min_val = np.array(data['min'])
            self.max_val = np.array(data['max'])
