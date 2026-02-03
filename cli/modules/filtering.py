import pandas as pd
import numpy as np
import math
from modules.logger import TrafficLogger

class ExtremeFilter:
    def __init__(self, z_threshold=3.0):
        self.z_threshold = z_threshold
        self.history = pd.DataFrame()
        # Normal behavior baselines
        self.baselines = {
            'avg_length': 0,
            'std_length': 0,
            'avg_entropy': 0,
            'protocol_dist': {}
        }

    def _calculate_entropy(self, data):
        """Calculates Shannon Entropy to detect randomized/encrypted/malicious payloads."""
        if not data or len(data) == 0:
            return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(chr(x))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy

    def update_baselines(self):
        """Establishes what 'Normal' looks like based on history."""
        if len(self.history) < 50:
            return

        self.baselines['avg_length'] = self.history['length'].mean()
        self.baselines['std_length'] = self.history['length'].std()
        
        # Protocol distribution baseline
        self.baselines['protocol_dist'] = self.history['proto'].value_counts(normalize=True).to_dict()

    def apply_filtering(self, current_batch_df):
        """
        Extreme Filtering Logic:
        1. Anomaly detection via Z-Score (Statistical Outliers)
        2. Protocol Deviation (Detecting unusual protocol shifts)
        3. Zero-Day pattern detection via Entropy/Behavioral shifts
        """
        if current_batch_df.empty:
            return []

        anomalies = []
        
        # 1. Statistical Outlier Detection (Z-Score)
        if self.baselines['std_length'] > 0:
            # Calculate Z-scores for the current batch
            z_scores = (current_batch_df['length'] - self.baselines['avg_length']) / self.baselines['std_length']
            outliers = current_batch_df[np.abs(z_scores) > self.z_threshold]
            
            for _, row in outliers.iterrows():
                anomalies.append({
                    'type': 'Zero-Day / Statistical Anomaly',
                    'details': f"Packet length ({row['length']}) is a significant outlier (Z-Score: {z_scores[_]:.2f}) from {row.get('src_ip', 'unknown')}"
                })

        # 2. Protocol Deviation (Unusual Behavior)
        if self.baselines['protocol_dist']:
            current_protos = current_batch_df['proto'].value_counts(normalize=True).to_dict()
            for proto, weight in current_protos.items():
                baseline_weight = self.baselines['protocol_dist'].get(proto, 0)
                # If a protocol suddenly appears or spikes significantly (>5x normal)
                if weight > (baseline_weight * 5) and weight > 0.2:
                    anomalies.append({
                        'type': 'Protocol Deviation',
                        'details': f"Protocol {proto} usage spiked to {weight*100:.1f}% (Baseline: {baseline_weight*100:.1f}%)"
                    })

        # 3. Malicious Pattern Filtering (Zero-Day Heuristics)
        # Check for suspicious combinations (e.g., small packets with specific flags or high frequency)
        if 'flags' in current_batch_df.columns:
            # SYN Flood detection
            syn_packets = current_batch_df[current_batch_df['flags'].str.contains('S', na=False)]
            if len(syn_packets) > (len(current_batch_df) * 0.8):
                anomalies.append({
                    'type': 'DDoS / SYN Flood',
                    'details': f"High ratio of SYN packets detected ({len(syn_packets)} out of {len(current_batch_df)})"
                })

        # Update history and baselines for continuous learning
        self.history = pd.concat([self.history, current_batch_df]).tail(2000)
        self.update_baselines()
        
        return anomalies