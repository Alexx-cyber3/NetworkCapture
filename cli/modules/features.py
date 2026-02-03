import pyshark
import pandas as pd

class FeatureExtractor:
    @staticmethod
    def extract_features(packet):
        """
        Extracts features from a scapy packet.
        """
        features = {'length': len(packet), 'timestamp': packet.time}
        try:
            if 'IP' in packet:
                features['src_ip'] = packet['IP'].src
                features['dst_ip'] = packet['IP'].dst
                features['proto'] = packet['IP'].proto
            elif 'IPv6' in packet:
                features['src_ip'] = packet['IPv6'].src
                features['dst_ip'] = packet['IPv6'].dst
                features['proto'] = packet['IPv6'].nh # Next Header

            if 'TCP' in packet:
                features['src_port'] = packet['TCP'].sport
                features['dst_port'] = packet['TCP'].dport
                features['flags'] = str(packet['TCP'].flags)
            elif 'UDP' in packet:
                features['src_port'] = packet['UDP'].sport
                features['dst_port'] = packet['UDP'].dport
            
        except Exception:
            pass
        return features

    @staticmethod
    def analyze_with_pyshark(interface, packet_count=10):
        """
        Uses pyshark to get more detailed features for a batch of packets.
        """
        capture = pyshark.LiveCapture(interface=interface)
        packets_data = []
        for i, pkt in enumerate(capture.sniff_continuously(packet_count=packet_count)):
            try:
                data = {
                    'timestamp': pkt.sniff_time,
                    'highest_layer': pkt.highest_layer,
                    'length': pkt.length,
                    'src_ip': pkt.ip.src if hasattr(pkt, 'ip') else None,
                    'dst_ip': pkt.ip.dst if hasattr(pkt, 'ip') else None,
                }
                packets_data.append(data)
            except AttributeError:
                continue
        return pd.DataFrame(packets_data)
