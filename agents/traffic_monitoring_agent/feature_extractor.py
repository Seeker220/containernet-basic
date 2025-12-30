import numpy as np
import time
from scapy.layers.inet import TCP, UDP, IP
from scapy.layers.dns import DNS
# For TLS, scapy's support varies. We will use a heuristic or try import.
# Using standard ports and payload inspection is often faster/safer than full dissection for basic stats.
# But we will try to use scapy layers if possible.

class DampedWindowStats:
    def __init__(self, decay_factor):
        self.decay_factor = decay_factor
        self.last_time = 0
        self.weight = 0
        self.linear_sum = 0
        self.squared_sum = 0
        
    def update(self, value, current_time):
        if self.last_time == 0:
            self.last_time = current_time
            
        time_diff = current_time - self.last_time
        decay = np.power(2, -time_diff / self.decay_factor)
        
        self.weight = decay * self.weight + 1
        self.linear_sum = decay * self.linear_sum + value
        self.squared_sum = decay * self.squared_sum + value**2
        self.last_time = current_time

    def get_mean(self):
        return self.linear_sum / self.weight if self.weight > 0 else 0

    def get_std(self):
        if self.weight == 0:
            return 0
        mean = self.get_mean()
        variance = (self.squared_sum / self.weight) - (mean**2)
        return np.sqrt(max(0, variance))
        
    def get_count(self):
        return self.weight

class FeatureExtractor:
    def __init__(self):
        # Time windows: 100ms, 500ms, 1.5s, 10s, 1min
        self.windows = [0.1, 0.5, 1.5, 10, 60]
        
        # Stats per window for:
        # - Packet Size
        # - Jitter
        # - DNS Query Len
        # - TLS Client Hello (bool/count)
        self.features_list = ['size', 'jitter', 'dns_len', 'tls_hello']
        
        self.stats = {}
        for w in self.windows:
            self.stats[w] = {f: DampedWindowStats(w) for f in self.features_list}
        
        self.last_packet_time = 0

    def process_packet(self, packet, current_time):
        """
        Process a single packet for this flow.
        """
        packet_size = len(packet)
        
        # Jitter
        jitter = 0
        if self.last_packet_time > 0:
            jitter = current_time - self.last_packet_time
        self.last_packet_time = current_time
        
        # DNS & TLS Checks
        dns_len = 0
        is_tls_hello = 0
        
        if packet.haslayer(DNS) and packet[DNS].qr == 0: # Query
             # Approximation: Length of DNS layer
             dns_len = len(packet[DNS])
             
        # Simple heuristic for TLS Client Hello on port 443
        # First byte of TLS record is 0x16 (Handshake), second/third are version,
        # Handshake Type 0x01 is ClientHello.
        if packet.haslayer(TCP):
            if packet[TCP].dport == 443 or packet[TCP].sport == 443:
                 payload = bytes(packet[TCP].payload)
                 if len(payload) > 5 and payload[0] == 0x16 and payload[5] == 0x01:
                     is_tls_hello = 1

        features = []
        for w in self.windows:
            # Update
            self.stats[w]['size'].update(packet_size, current_time)
            self.stats[w]['jitter'].update(jitter, current_time)
            self.stats[w]['dns_len'].update(dns_len, current_time)
            self.stats[w]['tls_hello'].update(is_tls_hello, current_time)
            
            # Extract (4 stats * 3 metrics (count, mean, std) ?? 
            # Original was Count, Mean, Std.
            # For boolean (TLS), Mean = frequency.
            
            # Size
            features.append(self.stats[w]['size'].get_count())
            features.append(self.stats[w]['size'].get_mean())
            features.append(self.stats[w]['size'].get_std())
            # Jitter
            features.append(self.stats[w]['jitter'].get_mean())
            features.append(self.stats[w]['jitter'].get_std())
            # DNS
            features.append(self.stats[w]['dns_len'].get_mean())
            # TLS
            features.append(self.stats[w]['tls_hello'].get_mean()) # Frequency of Hellos
            
        # Total dims = 5 windows * (3+2+1+1 = 7) = 35 features
        return np.array(features)

class FlowFeatureExtractor:
    def __init__(self):
        self.flows = {} # key: scaler/extractor pair or just extractor?
                        # Global scaler or per flow? Typically Global Scaler.
                        # So just storage for FeatureExtractor instances.
        
    def get_flow_key(self, packet):
        """Construct a 5-tuple flow key."""
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            proto = packet[IP].proto
            sport = 0
            dport = 0
            
            if TCP in packet:
                sport = packet[TCP].sport
                dport = packet[TCP].dport
            elif UDP in packet:
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                
            return (src, dst, sport, dport, proto)
        return None

    def process_packet(self, packet):
        """
        Route packet to correct flow extractor.
        Returns: (flow_key, feature_vector) or (None, None)
        """
        key = self.get_flow_key(packet)
        if not key:
            return None, None
            
        if key not in self.flows:
            self.flows[key] = FeatureExtractor()
            
        current_time = packet.time
        features = self.flows[key].process_packet(packet, current_time)
        return key, features

    def cleanup(self, timeout=300):
        """Remove old flows."""
        current_time = time.time()
        keys_to_delete = []
        for k, v in self.flows.items():
            if current_time - v.last_packet_time > timeout:
                keys_to_delete.append(k)
        for k in keys_to_delete:
            del self.flows[k]
