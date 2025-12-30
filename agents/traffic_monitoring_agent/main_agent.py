import argparse
import logging
import time
import queue
import numpy as np
import torch
import signal
import sys
import os

from traffic_monitoring_agent.packet_capture import PacketCapture
from traffic_monitoring_agent.feature_extractor import FlowFeatureExtractor
from traffic_monitoring_agent.model import Autoencoder
from traffic_monitoring_agent.anomaly_detector import AnomalyDetector
from traffic_monitoring_agent.alert_manager import AlertManager
from traffic_monitoring_agent.utils import setup_logging, StreamScaler

logger = logging.getLogger(__name__)

def signal_handler(sig, frame):
    logger.info('You pressed Ctrl+C!')
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)

def train_mode(args, pkt_queue, capture):
    logger.info("Starting TRAINING mode (Flow-based)...")
    flow_extractor = FlowFeatureExtractor()
    scaler = StreamScaler()
    
    # We aggregate all flow features into one training set
    features_buffer = []
    capture.start()
    
    try:
        logger.info(f"Collecting {args.train_samples} samples per flow/total...")
        # Since we have multiple flows, this logic needs a bit of care.
        # We will collect N total feature vectors across all flows.
        
        while len(features_buffer) < args.train_samples:
            try:
                packet = pkt_queue.get(timeout=1)
                key, features = flow_extractor.process_packet(packet)
                
                if features is not None:
                    # Flatten features or use as is? features is 1D array
                    features_buffer.append(features)
                
                if len(features_buffer) % 100 == 0:
                     if len(features_buffer) > 0: # Avoid div by zero
                        logger.info(f"Collected {len(features_buffer)}/{args.train_samples} vectors")
                        
                # Periodic cleanup
                if len(features_buffer) % 1000 == 0:
                    flow_extractor.cleanup()
                    
            except queue.Empty:
                continue
                
        capture.stop()
        
        logger.info("Training data collected. Processing...")
        X_train = np.array(features_buffer)
        
        # Fit scaler
        scaler.fit(X_train)
        X_train_scaled = scaler.transform(X_train)
        
        # Train model
        input_dim = X_train.shape[1]
        model = Autoencoder(input_dim=input_dim)
        optimizer = torch.optim.Adam(model.parameters(), lr=args.learning_rate)
        criterion = torch.nn.MSELoss()
        
        logger.info(f"Training Info: Input Dim: {input_dim}, Epochs: {args.epochs}")
        
        tensor_x = torch.FloatTensor(X_train_scaled)
        
        model.train()
        for epoch in range(args.epochs):
            optimizer.zero_grad()
            outputs = model(tensor_x)
            loss = criterion(outputs, tensor_x)
            loss.backward()
            optimizer.step()
            
            if (epoch+1) % 10 == 0:
                logger.info(f'Epoch [{epoch+1}/{args.epochs}], Loss: {loss.item():.4f}')
        
        # Save artifacts
        if not os.path.exists(args.model_dir):
            os.makedirs(args.model_dir)
            
        model_path = os.path.join(args.model_dir, 'model.pth')
        scaler_path = os.path.join(args.model_dir, 'scaler.json')
        
        model.save(model_path)
        scaler.save(scaler_path)
        logger.info("Training complete. Model and Scaler saved.")
        
    except KeyboardInterrupt:
        capture.stop()
        logger.info("Training interrupted.")

def monitor_mode(args, pkt_queue, capture):
    logger.info("Starting MONITORING mode...")
    
    model_path = os.path.join(args.model_dir, 'model.pth')
    scaler_path = os.path.join(args.model_dir, 'scaler.json')
    
    if not os.path.exists(model_path) or not os.path.exists(scaler_path):
        logger.error("Model or Scaler not found. Please run in 'train' mode first.")
        return

    # We need to load input_dim from model or infer it? 
    # AnomalyDetector loads weights into a model with `input_dim` arg.
    # We should save input_dim metadata or assume default match.
    # For now, we assume the default (35) matches the training. 
    # Ideally, save config.json with input_dim.
    
    detector = AnomalyDetector(
        model_path=model_path, 
        scaler_path=scaler_path, 
        input_dim=35, # Hardcoded new dim for now, or pass as arg
        threshold=args.threshold
    )
    
    flow_extractor = FlowFeatureExtractor()
    alert_manager = AlertManager()
    
    capture.start()
    
    try:
        last_cleanup = time.time()
        
        while True:
            try:
                # Cleanup every minute
                if time.time() - last_cleanup > 60:
                    flow_extractor.cleanup()
                    last_cleanup = time.time()
                
                packet = pkt_queue.get(timeout=1)
                key, features = flow_extractor.process_packet(packet)
                
                if features is not None:
                    mse, is_anomaly = detector.detect(features)
                    
                    if is_anomaly:
                        alert_manager.log_alert(key, mse, detector.threshold, details="High MSE")
                    else:
                        if args.verbose:
                            # Readable key
                            src, dst, sport, dport, proto = key
                            logger.info(f"Flow {src}:{sport} -> {dst}:{dport} | Score: {mse:.4f}")
                            
            except queue.Empty:
                continue
    except KeyboardInterrupt:
        capture.stop()
        logger.info("Monitoring interrupted.")

def main():
    parser = argparse.ArgumentParser(description="Traffic Monitoring & Profiling Agent")
    parser.add_argument('mode', choices=['train', 'monitor'], help="Operation mode")
    parser.add_argument('--interface', required=True, help="Network interface to capture on")
    parser.add_argument('--target-ip', help="Target IP address to monitor (optional filter)")
    parser.add_argument('--model-dir', default='models', help="Directory to save/load models")
    
    # Training args
    parser.add_argument('--train-samples', type=int, default=1000, help="Number of packets to collect for training")
    parser.add_argument('--epochs', type=int, default=50, help="Training epochs")
    parser.add_argument('--learning-rate', type=float, default=0.01, help="Learning rate")
    
    # Monitor args
    parser.add_argument('--threshold', type=float, default=0.1, help="Anomaly threshold (MSE)")
    parser.add_argument('--verbose', action='store_true', help="Verbose output in monitor mode")
    
    args = parser.parse_args()
    
    setup_logging()
    
    pkt_queue = queue.Queue()
    capture = PacketCapture(args.interface, pkt_queue, args.target_ip)
    
    if args.mode == 'train':
        train_mode(args, pkt_queue, capture)
    else:
        monitor_mode(args, pkt_queue, capture)

if __name__ == "__main__":
    main()
